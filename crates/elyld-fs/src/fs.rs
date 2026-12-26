//! Filesystem abstraction used by the linker.
//!
//! The main output is exposed as a sized random-access byte buffer because linker writers fill
//! disjoint regions in parallel. Auxiliary outputs are written as complete byte slices.

use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure};
use memmap2::MmapOptions;
use std::fs::File;
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileReplacementMode {
    /// The existing output file, if any, will be unlinked (deleted) and a new file with the same
    /// name put in its place. Any hard links to the file will not be affected.
    UnlinkAndReplace,

    /// The existing output file, if any, will be edited in-place. Any hard links to the file will
    /// update accordingly. If the file is locked due to currently being executed, then our write
    /// will fail.
    UpdateInPlace,

    /// As for `UpdateInPlace`, but unlink and replace if the file is currently being executed
    /// or has hard links.
    UpdateInPlaceWithFallback,
}

#[derive(Debug, Clone, Copy)]
pub enum FileWriteMode {
    Mmap,
    BufferThenWrite,
}

#[derive(Debug, Clone, Copy)]
pub struct OutputOptions {
    pub size: u64,
    pub file_replacement_mode: FileReplacementMode,
    pub write_mode: Option<FileWriteMode>,
    pub fallocate: Option<bool>,
    pub madvise_huge_pages: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    File,
    Directory,
    Other,
}

/// An opened linker input. Implementations own the storage returned by [`InputFileData::bytes`].
pub trait InputFileData: Send + Sync + std::fmt::Debug {
    fn bytes(&self) -> &[u8];

    /// Returns whether the input still has the same identity as when it was opened.
    fn verify_unchanged(&self) -> std::io::Result<bool> {
        Ok(true)
    }

    /// Hint that the file will not be read again.
    fn release_memory(&self) {}
}

/// A sized, random-access linker output.
pub trait OutputFileData: Send {
    /// Returns the complete output buffer for reading.
    fn bytes(&self) -> &[u8];

    /// Returns the output buffer for random-access writing.
    fn bytes_mut(&mut self) -> &mut [u8];

    /// Persist the bytes, release writable mappings and apply final file attributes. Keep failure
    /// cleanup armed until `commit` is called. The byte buffer is no longer used after this call.
    fn finish_writing(&mut self) -> Result;

    /// Keep the finished output after the entire link has succeeded. Implementations that clean up
    /// abandoned outputs on drop should disarm that cleanup here.
    fn commit(self)
    where
        Self: Sized,
    {
    }

    /// Invalidate any OS caches that may have observed partially written output.
    fn invalidate(&mut self, _len: usize) {}
}

/// Filesystem services needed by the core linker.
///
/// # Examples
///
/// ```
/// use elyld_error::error::Context as _;
/// use elyld_fs::fs::{FileSystem, FileType, InputFileData, OutputFileData, OutputOptions};
/// use object::write::{Object, StandardSection, Symbol, SymbolSection};
/// use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};
/// use std::collections::HashMap;
/// use std::fs::File;
/// use std::mem;
/// use std::path::{Path, PathBuf};
/// use std::sync::{Arc, Mutex};
///
/// // A small in-memory filesystem backed by a dictionary of path -> contents.
/// #[derive(Clone, Default)]
/// pub struct InMemoryFileSystem {
///     pub files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
/// }
///
/// #[derive(Debug)]
/// pub struct Input(Vec<u8>);
///
/// impl InputFileData for Input {
///     fn bytes(&self) -> &[u8] {
///         &self.0
///     }
/// }
///
/// pub struct Output {
///     path: PathBuf,
///     bytes: Vec<u8>,
///     files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
/// }
///
/// impl OutputFileData for Output {
///     fn bytes(&self) -> &[u8] {
///         &self.bytes
///     }
///
///     fn bytes_mut(&mut self) -> &mut [u8] {
///         &mut self.bytes
///     }
///
///     fn finish_writing(&mut self) -> elyld_error::error::Result {
///         let data = mem::take(&mut self.bytes);
///         self.files
///             .lock()
///             .unwrap()
///             .insert(self.path.clone(), data);
///         Ok(())
///     }
/// }
///
/// impl FileSystem for InMemoryFileSystem {
///     type Input = Input;
///     type Output = Output;
///
///     fn open_input(
///         &self,
///         path: &Path,
///         _prepopulate_maps: bool,
///     ) -> elyld_error::error::Result<(Self::Input, Option<Arc<File>>)> {
///         let bytes = self
///             .files
///             .lock()
///             .unwrap()
///             .get(&path.to_path_buf())
///             .cloned()
///             .with_context(|| format!("No such in-memory file: {}", path.display()))?;
///         Ok((Input(bytes), None))
///     }
///
///     fn file_type(&self, path: &Path) -> elyld_error::error::Result<FileType> {
///         if self
///             .files
///             .lock()
///             .unwrap()
///             .contains_key(&path.to_path_buf())
///         {
///             Ok(FileType::File)
///         } else {
///             Err(std::io::Error::new(
///                 std::io::ErrorKind::NotFound,
///                 "no such in-memory file",
///             )
///             .into())
///         }
///     }
///
///     fn canonicalize(&self, path: &Path) -> elyld_error::error::Result<PathBuf> {
///         Ok(path.to_path_buf())
///     }
///
///     fn create_output(
///         &self,
///         path: Arc<Path>,
///         options: OutputOptions,
///     ) -> elyld_error::error::Result<Self::Output> {
///         let size = usize::try_from(options.size)
///             .context("output is too large for this platform")?;
///         Ok(Output {
///             path: path.to_path_buf(),
///             bytes: vec![0; size],
///             files: Arc::clone(&self.files),
///         })
///     }
///
///     fn write_auxiliary(&self, path: &Path, bytes: &[u8]) -> elyld_error::error::Result {
///         self.files
///             .lock()
///             .unwrap()
///             .insert(path.to_path_buf(), bytes.to_vec());
///         Ok(())
///     }
/// }
///
/// fn create_main_object() -> object::write::Result<Vec<u8>> {
///     let mut object = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
///     let data = object.section_id(StandardSection::Data);
///     let symbol = object.add_symbol(Symbol {
///         name: b"foo".to_vec(),
///         value: 0,
///         size: 0,
///         kind: SymbolKind::Data,
///         scope: SymbolScope::Dynamic,
///         weak: false,
///         section: SymbolSection::Undefined,
///         flags: SymbolFlags::None,
///     });
///     object.add_symbol_data(symbol, data, &42_u32.to_le_bytes(), 4);
///     object.write()
/// }
///
/// fn run() -> elyld_error::error::Result {
///     let fs = InMemoryFileSystem::default();
///
///     fs.files
///         .lock()
///         .unwrap()
///         .insert(PathBuf::from("main.o"), create_main_object()?);
///
///     let linker = libelyld::Linker::with_file_system(fs.clone());
///     let get_arguments = || {
///         [
///             "elyld",
///             "-flavor",
///             "gnu",
///             "-m",
///             "elf_x86_64",
///             "-shared",
///             "main.o",
///             "-o",
///             "libx.so",
///         ]
///         .into_iter()
///     };
///     let mut args = libelyld::Args::new(get_arguments)?;
///     args.parse(get_arguments)?;
///
///     linker.run(&args)?;
///
///     let output = fs
///         .files
///         .lock()
///         .unwrap()
///         .get(Path::new("libx.so"))
///         .cloned()
///         .context("linker did not create libx.so")?;
///     // std::fs::write("libx.so", &output)?;
///     Ok(())
/// }
/// run().unwrap();
/// ```
pub trait FileSystem: Send + Sync + 'static {
    type Input: InputFileData;
    type Output: OutputFileData;

    /// Opens an input and optionally requests that its pages be populated in advance.
    fn open_input(
        &self,
        path: &Path,
        prepopulate_maps: bool,
    ) -> Result<(Self::Input, Option<Arc<File>>)>;

    /// Reads a complete UTF-8 text file.
    fn read_to_string(&self, path: &Path) -> Result<String> {
        let (input, _) = self.open_input(path, false)?;
        Ok(std::str::from_utf8(input.bytes())?.to_owned())
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.file_type(path).is_ok_and(|t| t == FileType::Directory)
    }

    /// Returns the type of the file at `path`.
    fn file_type(&self, path: &Path) -> Result<FileType>;

    /// Like std::path::absolute. Filesystems without a "working directory" can just use default
    /// no-op implementation.
    fn absolute_path(&self, path: &Path) -> Result<PathBuf> {
        Ok(path.to_owned())
    }

    /// Resolves symbolic links and returns the canonical absolute path.
    fn canonicalize(&self, path: &Path) -> Result<PathBuf>;

    /// Creates the sized random-access output.
    fn create_output(&self, path: Arc<Path>, options: OutputOptions) -> Result<Self::Output>;

    /// Reopens the existing output, preserving its contents. Must be implemented if using
    /// incremental linking.
    fn open_output_for_update(
        &self,
        _path: Arc<Path>,
        _options: OutputOptions,
    ) -> Result<Self::Output> {
        bail!("Incremental linking with custom FileSystem requires open_output_for_update");
    }

    /// Writes a complete auxiliary output.
    fn write_auxiliary(&self, path: &Path, bytes: &[u8]) -> Result;

    /// Returns a function that reports whether an input is the same file as `path`, or false if
    /// that's unknown.
    fn same_file_checker(&self, _path: &Path) -> impl Fn(&Self::Input) -> bool {
        |_| false
    }
}

fn replace_output_for_update<F: FileSystem + ?Sized>(
    fs: &F,
    path: Arc<Path>,
    mut options: OutputOptions,
) -> Result<F::Output> {
    let (input, _) = fs.open_input(&path, false)?;
    check_update_size(&path, input.bytes().len() as u64, options.size)?;
    options.file_replacement_mode = FileReplacementMode::UnlinkAndReplace;
    let mut output = fs.create_output(path, options)?;
    output.bytes_mut().copy_from_slice(input.bytes());
    Ok(output)
}

fn check_update_size(path: &Path, actual: u64, expected: u64) -> Result {
    ensure!(
        actual == expected,
        "Cannot update `{}`: expected {expected} bytes, found {actual}",
        path.display()
    );

    Ok(())
}

/// The normal host operating-system filesystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsFileSystem;

impl OsFileSystem {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[derive(Debug)]
pub struct OsInputFile {
    bytes: InputBytes,
    path: PathBuf,
    /// The modification timestamp of the input file just before we opened it. We expect our input
    /// files not to change while we're running.
    modification_time: std::time::SystemTime,
    metadata: std::fs::Metadata,
}

impl InputFileData for OsInputFile {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn verify_unchanged(&self) -> std::io::Result<bool> {
        match std::fs::metadata(&self.path) {
            Ok(meta) => Ok(meta.modified()? == self.modification_time),
            // LTO plugins often unlink generated objects after we map them. The mmap still
            // holds the original inode; a missing path is not a mid-link rewrite.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
        }
    }

    fn release_memory(&self) {
        release_input_memory(&self.bytes);
    }
}

enum OsOutputBuffer {
    Mmap(memmap2::MmapMut),
    InMemory(Vec<u8>),
}

pub struct OsOutputFile {
    file: Option<File>,
    buffer: OsOutputBuffer,
    path: Arc<Path>,
    cleanup_on_drop: bool,
}

impl OutputFileData for OsOutputFile {
    fn bytes(&self) -> &[u8] {
        match &self.buffer {
            OsOutputBuffer::Mmap(mmap) => mmap,
            OsOutputBuffer::InMemory(bytes) => bytes,
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match &mut self.buffer {
            OsOutputBuffer::Mmap(mmap) => mmap,
            OsOutputBuffer::InMemory(bytes) => bytes,
        }
    }

    fn finish_writing(&mut self) -> Result {
        let buffer = std::mem::replace(&mut self.buffer, OsOutputBuffer::InMemory(Vec::new()));
        if let OsOutputBuffer::InMemory(bytes) = &buffer {
            let file = self.file.as_mut().context("Output file already closed")?;
            file.seek(SeekFrom::Start(0))
                .with_context(|| format!("Failed to rewind {}", self.path.display()))?;
            file.write_all(bytes)
                .with_context(|| format!("Failed to write to {}", self.path.display()))?;
        }

        drop(buffer);

        // Making the file executable is best-effort only. For example if we're writing to a pipe or
        // something, it isn't going to work and that's OK.
        if let Some(file) = self.file.as_ref() {
            let _ = make_executable(file);
        }

        Ok(())
    }

    fn commit(mut self) {
        self.cleanup_on_drop = false;
        // Drop the mmap (if still present) and explicitly close the writable FD before returning so
        // an immediate `execve` of the output cannot observe an open writer (`ETXTBSY`).
        self.buffer = OsOutputBuffer::InMemory(Vec::new());
        drop(self.file.take());
    }

    fn invalidate(&mut self, len: usize) {
        if let OsOutputBuffer::Mmap(output) = &mut self.buffer {
            invalidate_mapped_output(output, len);
        }
    }
}

impl OsOutputFile {
    fn remove_failed_output(&self) -> Result {
        let Some(file) = self.file.as_ref() else {
            return Ok(());
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Ok(());
        }

        match std::fs::symlink_metadata(&self.path) {
            Ok(path_metadata) if path_metadata.is_file() => {
                std::fs::remove_file(&self.path).context("Failed to remove output")?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("Failed to stat output for cleanup"),
        }
        Ok(())
    }
}

impl Drop for OsOutputFile {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            // Ensure any mmap is dropped first.
            self.buffer = OsOutputBuffer::InMemory(Vec::new());

            if let Err(error) = self.remove_failed_output() {
                let _ = writeln!(
                    std::io::stderr(),
                    "elyld: failed to clean up `{}`: {error:?}",
                    self.path.display()
                );
            }
        }
    }
}

impl FileSystem for OsFileSystem {
    type Input = OsInputFile;
    type Output = OsOutputFile;

    fn read_to_string(&self, path: &Path) -> Result<String> {
        Ok(std::fs::read_to_string(path)?)
    }

    fn open_input(
        &self,
        path: &Path,
        prepopulate_maps: bool,
    ) -> Result<(Self::Input, Option<Arc<File>>)> {
        let file = File::open(path)
            .with_context(|| format!("Failed to open input file `{}`", path.display()))?;

        let metadata = file
            .metadata()
            .with_context(|| format!("Failed to stat input file `{}`", path.display()))?;
        let modification_time = metadata.modified().with_context(|| {
            format!("Failed to read file modification time `{}`", path.display())
        })?;

        let bytes = read_input(&file, path, prepopulate_maps)?;

        Ok((
            OsInputFile {
                bytes,
                path: path.to_owned(),
                modification_time,
                metadata,
            },
            Some(Arc::new(file)),
        ))
    }

    fn file_type(&self, path: &Path) -> Result<FileType> {
        let ty = std::fs::metadata(path)?.file_type();
        Ok(if ty.is_file() {
            FileType::File
        } else if ty.is_dir() {
            FileType::Directory
        } else {
            FileType::Other
        })
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf> {
        Ok(std::fs::canonicalize(path)?)
    }

    fn absolute_path(&self, path: &Path) -> Result<PathBuf> {
        Ok(std::path::absolute(path)?)
    }

    fn create_output(&self, path: Arc<Path>, options: OutputOptions) -> Result<Self::Output> {
        // Replacement options apply only to regular files. In particular, never replace a device
        // node or a symlink to one, even when --no-update-in-place was explicitly requested.
        let replacement_mode = if std::fs::metadata(&path).is_ok_and(|meta| !meta.is_file()) {
            FileReplacementMode::UpdateInPlace
        } else {
            options.file_replacement_mode
        };

        let (file, created) = if replacement_mode == FileReplacementMode::UnlinkAndReplace {
            delete_old_output(&path)?;
            (create_new_output(&path)?, true)
        } else {
            match open_output(&path) {
                Ok(opened) => opened,
                Err(error)
                    if error.kind() == ErrorKind::ExecutableFileBusy
                        && replacement_mode == FileReplacementMode::UpdateInPlaceWithFallback =>
                {
                    (unlink_and_recreate(&path)?, true)
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to open `{}`", path.display()));
                }
            }
        };

        let mut output = OsOutputFile {
            file: Some(file),
            buffer: OsOutputBuffer::InMemory(Vec::new()),
            path,
            cleanup_on_drop: created,
        };

        if replacement_mode == FileReplacementMode::UpdateInPlaceWithFallback {
            let metadata = output
                .file
                .as_ref()
                .expect("output file just opened")
                .metadata()
                .with_context(|| format!("Failed to stat output `{}`", output.path.display()))?;
            if metadata.is_file() && may_have_multiple_links(&metadata) {
                output.file = Some(unlink_and_recreate(&output.path)?);
                output.cleanup_on_drop = true;
            }
        }

        let file = output.file.as_ref().expect("output file just opened");
        let path = &output.path;
        let defaults = OutputFileDefaults::for_file(file);

        let fallocate = options.fallocate.unwrap_or(defaults.fallocate);
        let huge_pages_required = options.madvise_huge_pages == Some(true);
        let madvise_huge_pages = options
            .madvise_huge_pages
            .unwrap_or(defaults.madvise_huge_pages);
        let file_write_mode = options.write_mode.unwrap_or(defaults.write_mode);

        if huge_pages_required && matches!(file_write_mode, FileWriteMode::BufferThenWrite) {
            bail!("--madvise-huge-pages requires mmapped output file");
        }

        output.cleanup_on_drop = true;
        let set_len_result = file.set_len(options.size);

        let preserve_existing = matches!(
            options.file_replacement_mode,
            FileReplacementMode::UpdateInPlace | FileReplacementMode::UpdateInPlaceWithFallback
        );

        // fallocate zeros allocated ranges, which would wipe payloads we intend to keep.
        if fallocate
            && !preserve_existing
            && let Err(error) = preallocate(file, options.size)
            && options.fallocate.is_some()
        {
            return Err(error).with_context(|| format!("Failed to fallocate `{}`", path.display()));
        }

        let buffer = match file_write_mode {
            FileWriteMode::Mmap => {
                // For some types of output file (e.g. character devices) we can't mmap, so we try
                // to mmap the file and if it fails, fall back to non-mmapped output.
                // SAFETY: Newly created output file sized by `set_len` above; this linker owns
                // the sole writable mapping until completion.
                match set_len_result {
                    Ok(()) => match unsafe { MmapOptions::new().map_mut(file) } {
                        Ok(mmap) => {
                            if let Err(error) =
                                advise_huge_pages_if_requested(&mmap, madvise_huge_pages)
                                && huge_pages_required
                            {
                                return Err(error).with_context(|| {
                                    format!("madvise huge pages failed for `{}`", path.display())
                                });
                            }
                            OsOutputBuffer::Mmap(mmap)
                        }
                        Err(error) if huge_pages_required => {
                            return Err(error).with_context(|| {
                                format!(
                                    "--madvise-huge-pages requires mmap, but mmap of `{}` failed",
                                    path.display()
                                )
                            });
                        }
                        Err(_) => OsOutputBuffer::InMemory(load_existing_output(
                            file,
                            options.size,
                            preserve_existing,
                        )),
                    },
                    Err(error) if huge_pages_required => {
                        return Err(error).with_context(|| {
                            format!("Failed to set size `{}` for mmap", path.display())
                        });
                    }
                    Err(_) => OsOutputBuffer::InMemory(load_existing_output(
                        file,
                        options.size,
                        preserve_existing,
                    )),
                }
            }
            FileWriteMode::BufferThenWrite => {
                // Preserve existing bytes so incremental skip can leave them. `set_len` has
                // already run; without fallocate the overlapping prefix is still readable.
                let buf = load_existing_output(file, options.size, preserve_existing);
                let _ = set_len_result;
                OsOutputBuffer::InMemory(buf)
            }
        };

        output.buffer = buffer;
        Ok(output)
    }

    fn open_output_for_update(
        &self,
        path: Arc<Path>,
        options: OutputOptions,
    ) -> Result<Self::Output> {
        let file = match File::options().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => {
                return replace_output_for_update(self, path, options);
            }

            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to open output `{}` for updating", path.display())
                });
            }
        };

        let metadata = file.metadata()?;

        ensure!(
            metadata.is_file(),
            "Cannot update a non-regular output file"
        );

        if may_have_multiple_links(&metadata) {
            drop(file);
            return replace_output_for_update(self, path, options);
        }

        check_update_size(&path, metadata.len(), options.size)?;
        // SAFETY: The caller guarantees exclusive modification and releases this mapping before
        // execution.
        let buffer = unsafe { MmapOptions::new().map_mut(&file) }
            .with_context(|| format!("Failed to map output `{}` for updating", path.display()))?;
        advise_huge_pages_if_requested(&buffer, options.madvise_huge_pages == Some(true))?;

        Ok(OsOutputFile {
            file: Some(file),
            buffer: OsOutputBuffer::Mmap(buffer),
            path,
            cleanup_on_drop: false,
        })
    }

    fn write_auxiliary(&self, path: &Path, bytes: &[u8]) -> Result {
        let file = File::create(path)?;
        (&file).write_all(bytes)?;
        Ok(())
    }

    fn same_file_checker(&self, path: &Path) -> impl Fn(&Self::Input) -> bool {
        let output = std::fs::metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_file);
        move |input| {
            output
                .as_ref()
                .is_some_and(|output| is_same_file(output, &input.metadata))
        }
    }
}

/// Load existing output into an in-memory buffer. Used when we cannot mmap but still need to leave
/// unchanged section payloads in place during an incremental update.
fn load_existing_output(mut file: &File, size: u64, preserve: bool) -> Vec<u8> {
    let mut buf = vec![0; size as usize];
    if preserve && size > 0 {
        let _ = file.seek(SeekFrom::Start(0));
        let _ = file.read(&mut buf);
        let _ = file.seek(SeekFrom::Start(0));
    }
    buf
}

/// Unlink an existing output before creating a replacement.
///
/// Upstream deletes large files on a rayon worker. `elyld-fs` does not depend on rayon (that would
/// pull the parallel runtime into every crate that only needs filesystem types), so the unlink is
/// synchronous here.
fn delete_old_output(path: &Path) -> Result {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to remove output `{}`", path.display()))
        }
    }
}

fn open_output(path: &Path) -> std::io::Result<(File, bool)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    match options.create_new(true).open(path) {
        Ok(file) => Ok((file, true)),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            options.create_new(false);
            match options.open(path) {
                Ok(file) => Ok((file, false)),
                // Follow a dangling symlink.
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    options.create(true).open(path).map(|file| (file, true))
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

fn create_new_output(path: &Path) -> Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Failed to create output `{}`", path.display()))
}

fn unlink_and_recreate(path: &Path) -> Result<File> {
    std::fs::remove_file(path)
        .with_context(|| format!("Failed to unlink output `{}`", path.display()))?;
    create_new_output(path)
}

fn advise_huge_pages_if_requested(mmap: &memmap2::MmapMut, requested: bool) -> Result {
    if requested {
        advise_huge_pages(mmap)?;
    } else {
        // Opt the writable output VMA out of transparent huge pages so Linux `khugepaged`
        // cannot hold a transient `get_file(vma->vm_file)` reference on large-folio
        // filesystems (e.g. XFS/ext4) across `munmap`/`close`, which would otherwise defer
        // `put_write_access` to `delayed_fput_work` and trigger `ETXTBSY` on an immediate
        // `execve` of the output binary.
        advise_no_huge_pages(mmap);
    }
    Ok(())
}

struct OutputFileDefaults {
    write_mode: FileWriteMode,
    fallocate: bool,
    madvise_huge_pages: bool,
}

impl OutputFileDefaults {
    fn for_file(file: &std::fs::File) -> Self {
        let mut defaults = Self {
            write_mode: if IS_MACOS {
                FileWriteMode::BufferThenWrite
            } else {
                FileWriteMode::Mmap
            },
            fallocate: false,
            // Do not request `MADV_HUGEPAGE` on writable output mmaps by default: on Linux
            // kernels with large-folio file THP support (XFS/ext4/btrfs), `khugepaged` calls
            // `get_file(vma->vm_file)` before releasing `mmap_lock` and later drops it via
            // `PF_KTHREAD` `delayed_fput_work`, keeping `i_writecount > 0` past `close()` and
            // causing spurious `ETXTBSY` when build tools immediately execute the linked binary.
            madvise_huge_pages: false,
        };

        match filesystem_kind(file) {
            // Multi-threaded mmap write performance on BTRFS is terrible without huge pages;
            // buffering in memory and writing sequentially is substantially faster.
            Some(FilesystemKind::Btrfs) => {
                defaults.write_mode = FileWriteMode::BufferThenWrite;
            }
            // vfat isn't quite as bad as BTRFS in this regard, but it's still at least 4-10% faster
            // if we avoid mmap.
            Some(FilesystemKind::Vfat) => {
                defaults.write_mode = FileWriteMode::BufferThenWrite;
            }
            Some(FilesystemKind::Ext4 | FilesystemKind::Xfs) => {
                defaults.fallocate = true;
            }
            Some(FilesystemKind::Other) | None => {}
        }

        defaults
    }
}

/// Make the the supplied file executable by adding execute permissions for all users that have read
/// permissions. On hosts without execute permissions, this is a no-op.
pub fn make_executable(file: &File) -> Result {
    #[cfg(unix)]
    {
        use std::os::unix::prelude::PermissionsExt as _;
        let mut permissions = file.metadata()?.permissions();
        let mut mode = permissions.mode();
        // Set execute permission wherever we currently have read permission.
        mode |= (mode & 0o444) >> 2;
        permissions.set_mode(mode);
        file.set_permissions(permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// The kinds of filesystem that change the default output strategy.
#[cfg_attr(any(not(target_os = "linux"), target_env = "musl"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilesystemKind {
    Btrfs,
    Vfat,
    /// ext2, ext3 or ext4. They share a superblock magic.
    Ext4,
    Xfs,
    Other,
}

const IS_MACOS: bool = cfg!(target_os = "macos");

pub fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    cfg_select! {
        unix => {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;
            Path::new(OsStr::from_bytes(bytes)).to_path_buf()
        }
        target_os = "wasi" => {
            use std::ffi::OsStr;
            use std::os::wasi::ffi::OsStrExt as _;
            Path::new(OsStr::from_bytes(bytes)).to_path_buf()
        }
        _ => {
            let path = std::str::from_utf8(bytes).expect("Invalid UTF-8 in archive path name");
            PathBuf::from(path)
        }
    }
}

#[cfg(not(target_os = "wasi"))]
type InputBytes = memmap2::Mmap;

#[cfg(target_os = "wasi")]
struct InputBytes(Vec<u8>);

#[cfg(target_os = "wasi")]
impl std::fmt::Debug for InputBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("FileBytes").finish_non_exhaustive()
    }
}

#[cfg(target_os = "wasi")]
impl std::ops::Deref for InputBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

fn read_input(file: &File, path: &Path, prepopulate: bool) -> Result<InputBytes> {
    #[cfg(not(target_os = "wasi"))]
    {
        let mut mmap_options = memmap2::MmapOptions::new();
        if prepopulate {
            mmap_options.populate();
        }
        // SAFETY: mapping an input is only sound if the file is not truncated or rewritten while
        // it is mapped. The linker verifies modification times and accepts this tradeoff because
        // most of an input is never read.
        unsafe { mmap_options.map(file) }
            .with_context(|| format!("Failed to mmap input file `{}`", path.display()))
    }
    #[cfg(target_os = "wasi")]
    {
        let _ = prepopulate;
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)
            .with_context(|| format!("Failed to read file `{}`", path.display()))?;
        Ok(InputBytes(bytes))
    }
}

fn release_input_memory(bytes: &InputBytes) {
    #[cfg(unix)]
    {
        // Safety: read-only file-backed mapping. Discarded pages can be faulted back in.
        let _ = unsafe { bytes.unchecked_advise(memmap2::UncheckedAdvice::DontNeed) };
    }
    #[cfg(not(unix))]
    {
        let _ = bytes;
    }
}

fn invalidate_mapped_output(output: &mut memmap2::MmapMut, len: usize) {
    // SAFETY: `output` is a valid mutable mapping of at least `len` bytes.
    #[cfg(target_os = "macos")]
    unsafe {
        libc::msync(
            output.as_mut_ptr().cast(),
            len,
            libc::MS_INVALIDATE | libc::MS_ASYNC,
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (output, len);
    }
}

#[cfg(unix)]
fn may_have_multiple_links(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    metadata.nlink() > 1
}

#[cfg(not(unix))]
fn may_have_multiple_links(_metadata: &std::fs::Metadata) -> bool {
    // Link counts are unavailable (or unstable) off unix, so assume a hard link and fall back to
    // unlink-and-replace rather than rewriting a file that may have another name.
    true
}

#[cfg(unix)]
fn is_same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn is_same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn preallocate(file: &File, size: u64) -> Result {
    if size > 0 {
        nix::fcntl::fallocate(
            file,
            nix::fcntl::FallocateFlags::empty(),
            0,
            i64::try_from(size).context("Output file is too large for fallocate")?,
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn preallocate(_file: &File, _size: u64) -> Result {
    bail!("fallocate is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn advise_huge_pages(mmap: &memmap2::MmapMut) -> Result {
    mmap.advise(memmap2::Advice::HugePage)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn advise_huge_pages(_mmap: &memmap2::MmapMut) -> Result {
    bail!("MADV_HUGEPAGE is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn advise_no_huge_pages(mmap: &memmap2::MmapMut) {
    let _ = mmap.advise(memmap2::Advice::NoHugePage);
}

#[cfg(not(target_os = "linux"))]
fn advise_no_huge_pages(_mmap: &memmap2::MmapMut) {}

#[cfg(target_os = "linux")]
fn filesystem_kind(file: &File) -> Option<FilesystemKind> {
    use nix::sys::statfs;

    let fs_type = statfs::fstatfs(file).ok()?.filesystem_type();
    Some(match fs_type {
        statfs::BTRFS_SUPER_MAGIC => FilesystemKind::Btrfs,
        statfs::MSDOS_SUPER_MAGIC => FilesystemKind::Vfat,
        // Despite the constant name, this also matches ext2 and ext3.
        statfs::EXT4_SUPER_MAGIC => FilesystemKind::Ext4,
        // statfs doesn't define the XFS constant when the target is musl.
        #[cfg(not(target_env = "musl"))]
        statfs::XFS_SUPER_MAGIC => FilesystemKind::Xfs,
        _ => FilesystemKind::Other,
    })
}

#[cfg(not(target_os = "linux"))]
fn filesystem_kind(_file: &File) -> Option<FilesystemKind> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("elyld-fs-test-{label}-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn output_file_defaults_disable_madvise_huge_pages() {
        let dir = TempTestDir::new("defaults");
        let path = dir.path().join("out.bin");
        let file = create_new_output(&path).expect("create output");
        let defaults = OutputFileDefaults::for_file(&file);
        assert!(
            !defaults.madvise_huge_pages,
            "writable output mmaps must not request MADV_HUGEPAGE by default"
        );
    }

    #[cfg(unix)]
    #[test]
    fn os_output_file_commit_allows_immediate_exec() {
        let dir = TempTestDir::new("exec");
        let fs = OsFileSystem;
        let script = b"#!/bin/sh\nexit 0\n";

        for i in 0..32 {
            let path: Arc<Path> = Arc::from(dir.path().join(format!("tool-{i}")));
            let mut output = fs
                .create_output(
                    Arc::clone(&path),
                    OutputOptions {
                        size: script.len() as u64,
                        file_replacement_mode: FileReplacementMode::UnlinkAndReplace,
                        write_mode: Some(FileWriteMode::Mmap),
                        fallocate: None,
                        madvise_huge_pages: None,
                    },
                )
                .expect("create output");
            output.bytes_mut().copy_from_slice(script);
            output.finish_writing().expect("finish writing");
            output.commit();

            let status = std::process::Command::new(&*path)
                .status()
                .expect("execute committed output immediately without ETXTBSY");
            assert!(status.success(), "output script exited with {status}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writable_mmap_vm_flags_exclude_huge_pages_by_default() {
        fn find_vma_vmflags(addr: usize) -> Option<Vec<String>> {
            let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
            let mut in_target = false;
            for line in smaps.lines() {
                if let Some(range) = line.split_whitespace().next()
                    && let Some((start_hex, end_hex)) = range.split_once('-')
                    && let (Ok(start), Ok(end)) = (
                        usize::from_str_radix(start_hex, 16),
                        usize::from_str_radix(end_hex, 16),
                    )
                {
                    in_target = (start..end).contains(&addr);
                } else if in_target && let Some(rest) = line.strip_prefix("VmFlags:") {
                    return Some(rest.split_whitespace().map(str::to_owned).collect());
                }
            }
            None
        }

        let dir = TempTestDir::new("smaps");
        let fs = OsFileSystem;
        let path: Arc<Path> = Arc::from(dir.path().join("mmap-out.bin"));
        let mut output = fs
            .create_output(
                Arc::clone(&path),
                OutputOptions {
                    size: 8192,
                    file_replacement_mode: FileReplacementMode::UnlinkAndReplace,
                    write_mode: Some(FileWriteMode::Mmap),
                    fallocate: None,
                    madvise_huge_pages: None,
                },
            )
            .expect("create mmapped output");

        // Touch the first page so the mapping is established, and read its VmFlags
        // while the writable mmap is still open.
        output.bytes_mut()[0] = 0x7f;
        let addr = output.bytes().as_ptr() as usize;
        let vm_flags = find_vma_vmflags(addr)
            .expect("writable output VMA must appear in /proc/self/smaps with VmFlags");
        assert!(
            vm_flags.iter().any(|f| f == "nh"),
            "default writable output VMA must set VM_NOHUGEPAGE (nh), got VmFlags={vm_flags:?}"
        );
        assert!(
            !vm_flags.iter().any(|f| f == "hg"),
            "default writable output VMA must not set VM_HUGEPAGE (hg), got VmFlags={vm_flags:?}"
        );

        output.finish_writing().expect("finish writing");
        output.commit();

        // Also check opt-in `--madvise-huge-pages` when the kernel/backing FS supports it.
        let hg_path: Arc<Path> = Arc::from(dir.path().join("mmap-hg.bin"));
        if let Ok(mut hg_output) = fs.create_output(
            Arc::clone(&hg_path),
            OutputOptions {
                size: 8192,
                file_replacement_mode: FileReplacementMode::UnlinkAndReplace,
                write_mode: Some(FileWriteMode::Mmap),
                fallocate: None,
                madvise_huge_pages: Some(true),
            },
        ) {
            hg_output.bytes_mut()[0] = 0x7f;
            let hg_addr = hg_output.bytes().as_ptr() as usize;
            let hg_flags = find_vma_vmflags(hg_addr)
                .expect("hugepage output VMA must appear in /proc/self/smaps");
            assert!(
                hg_flags.iter().any(|f| f == "hg") && !hg_flags.iter().any(|f| f == "nh"),
                "explicit madvise_huge_pages=Some(true) must set hg and clear nh, got {hg_flags:?}"
            );
            hg_output.finish_writing().expect("finish writing");
            hg_output.commit();
        }
    }
}
