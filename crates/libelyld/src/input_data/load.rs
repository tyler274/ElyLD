use super::{
    AuxiliaryFiles, FileLoader, InputFile, InputFileRef, InputLinkerScript, InputPath, InputRef,
    ScriptData,
};
use crate::args::{Input, InputSpec, Modifiers};
use crate::error::{Context as _, Error, Result};
use crate::file_kind::FileKind;
use crate::{FileSystem, InputFileData, bail, timing_phase, verbose_timing_phase};
use elyld_fs::archive::{ArchiveEntry, ArchiveIterator, EntryMeta};
use elyld_layout::EnginePlatform;
use elyld_layout::grouping::{DefinedStubLibrary, LoadedStubLibrary};
use elyld_layout::parsing::ParsedInputObject;
use elyld_layout::symbol_db::LoadedInputs;
use elyld_macho::parse_defined_library;
use elyld_platform as platform;
use elyld_platform::{Args, Platform};
use elyld_scripts::linker_script::LinkerScript;

pub(crate) trait LoadPlatform: EnginePlatform {}
impl<P: EnginePlatform> LoadPlatform for P {}
use colosseum::sync::Arena;
use crossbeam_queue::SegQueue;
use hashbrown::HashMap;
use itertools::Itertools as _;
use rayon::Scope;
use rayon::iter::{
    IndexedParallelIterator, IntoParallelIterator, IntoParallelRefIterator, ParallelIterator,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct TemporaryState<'data, 'paths, P: Platform, F: FileSystem> {
    args: &'data P::Args,
    logical_sysroot: Option<&'paths Path>,
    physical_sysroot: Option<&'paths Path>,

    inputs_by_path: Mutex<HashMap<PathBuf, InputLoadInfo>>,

    next_file_load_index: AtomicUsize,

    files: SegQueue<LoadedFile<'data, P, F::Input>>,

    inputs_arena: &'data Arena<InputFile<F::Input>>,

    herd: &'data elyld_util::arena::Herd,

    file_system: Arc<F>,
}

struct InputLoadInfo {
    index: FileLoadIndex,
    /// True if every request for this path uses --as-needed. Only applied to shared libraries.
    as_needed: bool,
}

struct LoadedFile<'data, P: Platform, I: InputFileData> {
    index: FileLoadIndex,
    state: LoadedFileState<'data, P, I>,
}

enum LoadedFileState<'data, P: Platform, I: InputFileData> {
    Loaded(&'data InputFile<I>, InputRecord<'data, P>),
    Archive(&'data InputFile<I>, Vec<InputRecord<'data, P>>),
    ThinArchive(Vec<ThinMember<'data, P, I>>),
    LinkerScript(&'data InputFile<I>, LoadedLinkerScriptState<'data>),
    StubLibrary(&'data InputFile<I>, DefinedStubLibrary<'data>),
    Error(Error),
}

struct ThinMember<'data, P: Platform, I: InputFileData> {
    file: &'data InputFile<I>,
    name: PathBuf,
    record: InputRecord<'data, P>,
}

enum InputRecord<'data, P: Platform> {
    Object(Result<Box<ParsedInputObject<'data, P>>>),
    LtoInput(Box<UnclaimedLtoInput<'data>>),
}

struct UnclaimedLtoInput<'data> {
    input_ref: InputRef<'data>,
    file: Option<Arc<std::fs::File>>,
    kind: FileKind,
}

struct LoadedLinkerScriptState<'data> {
    /// Files from GNU `STARTUP`. Extracted before other inputs so they are first in the link.
    startup_inputs: Vec<ScriptInput>,
    /// The files requested by the linker script. Some of these may turn out to have been claimed
    /// earlier in the command-line, so we'll only load those that haven't.
    inputs: Vec<ScriptInput>,

    /// The parsed linker script.
    script: InputLinkerScript<'data>,
}

struct ScriptInput {
    index: FileLoadIndex,

    // A script and the command line can use different paths for the same file.
    // EXCLUDE_FILE uses whichever path comes first in input order. Since we load files
    // in parallel, we can't just use the path we opened the file with.
    path: ScriptPath,
}

enum ScriptPath {
    RelativeToScript(PathBuf),
    Resolved(PathBuf),
}

/// A temporary ID for files that we loaded. Files specified on the command-line will have
/// deterministic values. Other files, e.g. those referenced by thin archives or linker scripts will
/// have non-deterministic values.
#[derive(Clone, Copy)]
struct FileLoadIndex(usize);

/// A request for a worker to open the specified input, mmap its contents and identify what type of
/// file it is. If it turns out to be a thin archive, then the referenced files are also loaded.
struct OpenFileRequest {
    file_index: FileLoadIndex,
    paths: InputPath,
    modifiers: Modifiers,

    /// The file that requested this file be opened. e.g. a linker script. In theory, we could have
    /// a chain of files where linker scripts reference linker scripts, but for simplicity, we only
    /// report the last file in the chain.
    referenced_by: Option<PathBuf>,
}

struct LoadedLinkerScript<'data> {
    script: InputLinkerScript<'data>,
    extra_inputs: Vec<Input>,
    startup_inputs: Vec<Input>,
}

pub(crate) fn load_auxiliary_files<'data, F: FileSystem>(
    args: &'data impl platform::Args,
    inputs_arena: &'data Arena<InputFile<F::Input>>,
    file_system: &F,
) -> Result<AuxiliaryFiles<'data>> {
    let resolve_script_path = |path: &Path| -> PathBuf {
        if file_system.file_type(path).is_ok() {
            path.to_owned()
        } else if let Some(found) =
            search_for_file(file_system, args.lib_search_path(), None, &[], path)
        {
            found.path
        } else {
            path.to_owned()
        }
    };

    Ok(AuxiliaryFiles {
        version_script_data: args
            .version_script_path()
            .map(|path| read_auxiliary_data(&resolve_script_path(path), inputs_arena, file_system))
            .transpose()?,
        export_list_data: args
            .export_list_path()
            .map(|path| read_auxiliary_data(&resolve_script_path(path), inputs_arena, file_system))
            .transpose()?,
    })
}

pub(crate) trait FileLoaderExt<'data, F: FileSystem> {
    fn load_inputs<P: LoadPlatform>(
        &mut self,
        inputs: &[Input],
        args: &'data P::Args,
        plugin: &mut Option<P::LinkerPlugin<'data>>,
        herd: &'data elyld_util::arena::Herd,
    ) -> Result<LoadedInputs<'data, P>>;

    fn verify_inputs_unchanged(&self) -> Result;
}

impl<'data, F: FileSystem> FileLoaderExt<'data, F> for FileLoader<'data, F> {
    fn load_inputs<P: LoadPlatform>(
        &mut self,
        inputs: &[Input],
        args: &'data P::Args,
        plugin: &mut Option<P::LinkerPlugin<'data>>,
        herd: &'data elyld_util::arena::Herd,
    ) -> Result<LoadedInputs<'data, P>> {
        timing_phase!("Open input files");

        let logical_sysroot = args.sysroot();
        let physical_sysroot = logical_sysroot.map(|path| {
            self.file_system
                .canonicalize(path)
                .unwrap_or_else(|_| path.to_owned())
        });

        let mut inputs_by_path: HashMap<PathBuf, InputLoadInfo> = HashMap::new();

        let mut initial_work = Vec::with_capacity(inputs.len());
        for input in inputs {
            let path = input_path(input, args, self.file_system.as_ref())?;
            inputs_by_path
                .entry(path.absolute.clone())
                .and_modify(|info| info.as_needed &= input.modifiers.as_needed)
                .or_insert_with(|| {
                    let file_index = FileLoadIndex(initial_work.len());

                    initial_work.push(OpenFileRequest {
                        file_index,
                        paths: path,
                        modifiers: input.modifiers,
                        referenced_by: None,
                    });

                    InputLoadInfo {
                        index: file_index,
                        as_needed: input.modifiers.as_needed,
                    }
                });
        }

        let temporary_state = TemporaryState {
            args,
            logical_sysroot,
            physical_sysroot: physical_sysroot.as_deref(),
            inputs_by_path: Mutex::new(inputs_by_path),
            next_file_load_index: AtomicUsize::new(initial_work.len()),
            files: SegQueue::new(),
            inputs_arena: self.inputs_arena,
            herd,
            file_system: Arc::clone(&self.file_system),
        };

        // Open files, mmap them and identify their type from separate threads.
        rayon::scope(|scope| {
            initial_work.into_par_iter().for_each(|request| {
                temporary_state.process_and_record_open_file_request(request, scope);
            });
        });

        verbose_timing_phase!("Finalise open input files");

        // Put files into a deterministic order. That order will the order we'd find them if we just
        // processed command-line arguments in order, recursively processing any files that those
        // files pulled in.
        let mut files_by_index = Vec::new();
        files_by_index.resize_with(temporary_state.files.len(), || None);
        let inputs_by_path = temporary_state.inputs_by_path.into_inner().unwrap();
        for mut file in temporary_state.files {
            if let LoadedFileState::Loaded(_, InputRecord::Object(Ok(object))) = &mut file.state
                && object.is_dynamic()
            {
                let as_needed = inputs_by_path[object.input.file.filename].as_needed;
                object.modifiers.as_needed = as_needed;
                object.input.file.modifiers.as_needed = as_needed;
            }
            let entry = &mut files_by_index[file.index.0];
            assert!(
                entry.is_none(),
                "Internal error: Multiple files with the same index"
            );
            *entry = Some(file.state);
        }
        let mut loaded = extract_all(self, &mut files_by_index, plugin)?;
        include_synthetic_objects::<P, F>(self, args, &mut loaded, plugin, herd)?;
        Ok(loaded)
    }

    /// Checks that the modification timestamp on all our input files hasn't changed since we opened
    /// them. If they were modified while we were running, then we may fail with a SIGBUS if we try
    /// to access part of the file that's no longer there, however if we don't, then we may have
    /// read inconsistent data from the changed object, so we want to fail the link.
    fn verify_inputs_unchanged(&self) -> Result {
        timing_phase!("Verify inputs unchanged");

        self.loaded_files
            .par_iter()
            .enumerate()
            .try_for_each(|(index, file)| {
                // The output replaced these, so they're expected to have changed.
                if self.inputs_replaced_by_output.contains(&index) {
                    return Ok(());
                }
                let Some(data) = file.data.as_ref() else {
                    return Ok(());
                };
                if !data.verify_unchanged().with_context(|| {
                    format!("Failed to verify input `{}`", file.filename.display())
                })? {
                    bail!(
                        "The file `{}` was changed while we were running",
                        file.filename.display()
                    );
                }

                Ok(())
            })
    }
}

/// Extract all files and linker scripts from `files`. Extraction order is the same as the order
/// on the original command-line. This is roughly FileLoadIndex order, except that (a) if a file
/// is loaded multiple times, it will only appear the first time it's encountered and (b) when a
/// linker script is loaded, its files appear at the point at which the linker script appeared
/// on the command-line, even though the FileLoadIndex for files loaded by linker scripts is
/// later. GNU `STARTUP` files are extracted first so they are the first inputs of the link.
fn extract_all<'data, P: LoadPlatform, F: FileSystem>(
    loader: &mut FileLoader<'data, F>,
    files: &mut [Option<LoadedFileState<'data, P, F::Input>>],
    plugin: &mut Option<P::LinkerPlugin<'data>>,
) -> Result<LoadedInputs<'data, P>> {
    let mut loaded = LoadedInputs {
        objects: Vec::with_capacity(files.len()),
        linker_scripts: Vec::new(),
        stub_libraries: Vec::new(),
        lto_objects: Vec::new(),
        objects_before_first_lto: None,
    };

    let mut startup_indexes = Vec::new();
    for file in files.iter().flatten() {
        if let LoadedFileState::LinkerScript(_, state) = file {
            startup_indexes.extend(state.startup_inputs.iter().map(|input| input.index));
        }
    }
    for index in startup_indexes {
        extract_file(loader, index, None, files, &mut loaded, plugin)?;
    }

    for i in 0..files.len() {
        extract_file(loader, FileLoadIndex(i), None, files, &mut loaded, plugin)?;
    }

    Ok(loaded)
}

fn extract_file<'data, P: LoadPlatform, F: FileSystem>(
    loader: &mut FileLoader<'data, F>,
    index: FileLoadIndex,
    script_path: Option<&'data Path>,
    files: &mut [Option<LoadedFileState<'data, P, F::Input>>],
    loaded: &mut LoadedInputs<'data, P>,
    plugin: &mut Option<P::LinkerPlugin<'data>>,
) -> Result {
    match core::mem::take(&mut files[index.0]) {
        None => {}
        Some(LoadedFileState::Loaded(input_file, mut parse_result)) => {
            if let Some(path) = script_path {
                parse_result.set_script_path(path, None);
            }

            if parse_result.is_dynamic_object() {
                loader.has_dynamic = true;
            }
            add_record(loaded, parse_result, plugin);
            loader.loaded_files.push(input_file);
        }
        Some(LoadedFileState::Archive(input_file, parsed_parts)) => {
            for mut part in parsed_parts {
                if let Some(path) = script_path {
                    part.set_script_path(path, None);
                }

                add_record(loaded, part, plugin);
            }

            loader.loaded_files.push(input_file);
        }
        Some(LoadedFileState::ThinArchive(members)) => {
            for mut member in members {
                if let Some(archive) = script_path {
                    let path = loader
                        .script_paths
                        .alloc(archive.parent().unwrap().join(&member.name));
                    member.record.set_script_path(path, Some(archive));
                }

                add_record(loaded, member.record, plugin);
                loader.loaded_files.push(member.file);
            }
        }
        Some(LoadedFileState::LinkerScript(input_file, loaded_linker_script_state)) => {
            loader.loaded_files.push(input_file);

            let LoadedLinkerScriptState {
                mut script, inputs, ..
            } = loaded_linker_script_state;
            if let Some(path) = script_path {
                script.input_file.script_filename = path;
            }
            let dir = script.input_file.script_filename.parent().unwrap();
            loaded.linker_scripts.push(script);

            for input in inputs {
                if files[input.index.0].is_none() {
                    continue;
                }

                let path = match input.path {
                    ScriptPath::RelativeToScript(name) => dir.join(name),
                    ScriptPath::Resolved(path) => path,
                };

                let path = loader.script_paths.alloc(path);
                extract_file(loader, input.index, Some(path), files, loaded, plugin)?;
            }
        }
        Some(LoadedFileState::StubLibrary(input_file, defined_stub_library)) => {
            loader.has_dynamic = true;
            loaded.stub_libraries.push(LoadedStubLibrary {
                input: InputRef {
                    file: input_file.as_ref(),
                    data: input_file.data(),
                    entry: None,
                },
                defined_symbols: defined_stub_library,
            });
            loader.loaded_files.push(input_file);
        }
        Some(LoadedFileState::Error(error)) => {
            // For now, we just report the first error that we come to.
            return Err(error);
        }
    }

    Ok(())
}

/// Objects invented by argument parsing (Mach-O `-sectcreate`). They are not on the command line
/// and have no file to open, so they are parsed from the bytes the args already hold.
fn include_synthetic_objects<'data, P: LoadPlatform, F: FileSystem>(
    loader: &mut FileLoader<'data, F>,
    args: &'data P::Args,
    loaded: &mut LoadedInputs<'data, P>,
    plugin: &mut Option<P::LinkerPlugin<'data>>,
    _herd: &'data elyld_util::arena::Herd,
) -> Result {
    for (path, bytes) in args.synthetic_objects() {
        let input_file = &*loader.inputs_arena.alloc(InputFile {
            filename: path.to_owned(),
            original_filename: path.to_owned(),
            searched_filename: None,
            modifiers: Modifiers {
                temporary: true,
                ..Default::default()
            },
            data: None,
        });
        let input_ref = InputRef {
            file: input_file.as_ref(),
            data: bytes,
            entry: None,
        };
        let kind = crate::file_kind::identify_bytes(bytes)
            .with_context(|| format!("Failed to identify {input_ref}"))?;
        let record = InputRecord::Object(ParsedInputObject::new(
            input_ref,
            bytes,
            input_file.modifiers,
            kind.is_dynamic(),
            args,
        ));
        add_record(loaded, record, plugin);
        loader.loaded_files.push(input_file);
    }
    Ok(())
}

fn process_linker_script<'data, F: FileSystem>(
    input_file: &'data InputFile<F::Input>,
    args: &impl platform::Args,
    file_system: &F,
    inputs_arena: &'data Arena<InputFile<F::Input>>,
    logical_sysroot: Option<&Path>,
    physical_sysroot: Option<&Path>,
) -> Result<LoadedLinkerScript<'data>> {
    let bytes = input_file.data();
    let mut script = LinkerScript::parse(bytes, &input_file.filename)?;

    let script_path = file_system.canonicalize(&input_file.filename)?;
    let directory = script_path.parent().expect("expected an absolute path");
    let script_is_in_sysroot =
        physical_sysroot.is_some_and(|sysroot| script_path.starts_with(sysroot));

    script.expand_includes(&mut |include_path, search_dirs| {
        load_included_linker_script(
            include_path,
            search_dirs,
            directory,
            args,
            file_system,
            inputs_arena,
        )
    })?;

    let mut extra_search_dirs = Vec::new();
    for path in script.search_dirs() {
        extra_search_dirs.push(resolve_search_dir(path, args.sysroot())?);
    }

    let mut extra_inputs = Vec::new();
    let mut startup_inputs = Vec::new();

    script.foreach_input(input_file.modifiers, |mut input| {
        input.search_first = Some(directory.to_owned());
        input.extra_search_dirs.clone_from(&extra_search_dirs);

        if let (Some(sysroot), InputSpec::File(file)) = (logical_sysroot, &mut input.spec) {
            let new_file = if script_is_in_sysroot {
                file.strip_prefix("/")
                    .ok()
                    .map(|rel| Box::<Path>::from(sysroot.join(rel)))
                    .or_else(|| {
                        elyld_scripts::linker_script::maybe_forced_sysroot(file, Some(sysroot))
                    })
            } else {
                elyld_scripts::linker_script::maybe_forced_sysroot(file, Some(sysroot))
            };
            if let Some(new_file) = new_file {
                *file = new_file;
            }
        }

        if input.startup {
            startup_inputs.push(input);
        } else {
            extra_inputs.push(input);
        }

        Ok(())
    })?;

    Ok(LoadedLinkerScript {
        script: InputLinkerScript {
            script,
            input_file: input_file.as_ref(),
            script_bytes: bytes,
        },
        extra_inputs,
        startup_inputs,
    })
}

fn resolve_search_dir(path: &[u8], sysroot: Option<&Path>) -> Result<PathBuf> {
    let path_str = std::str::from_utf8(path)
        .with_context(|| format!("Expected UTF-8, found `{}`", String::from_utf8_lossy(path)))?;
    let path = Path::new(path_str);
    if let Some(new_path) = elyld_scripts::linker_script::maybe_forced_sysroot(path, sysroot) {
        return Ok(new_path.into_path_buf());
    }
    Ok(path.to_path_buf())
}

fn load_included_linker_script<'data, F: FileSystem>(
    include_path: &[u8],
    search_dirs: &[&[u8]],
    directory: &Path,
    args: &impl platform::Args,
    file_system: &F,
    inputs_arena: &'data Arena<InputFile<F::Input>>,
) -> Result<&'data [u8]> {
    let path_str = String::from_utf8_lossy(include_path);
    let path = Path::new(path_str.as_ref());

    let mut candidates = Vec::new();
    if path.is_absolute() {
        candidates.push(path.to_path_buf());
    } else {
        candidates.push(directory.join(path));
        candidates.push(path.to_path_buf());
        for search in args.lib_search_path() {
            candidates.push(search.join(path));
        }
        for dir in search_dirs {
            candidates.push(resolve_search_dir(dir, args.sysroot())?.join(path));
        }
        if let Some(sysroot) = args.sysroot() {
            candidates.push(sysroot.join(path));
        }
    }

    for candidate in &candidates {
        if file_system.file_type(candidate).is_ok() {
            let (data, _) = file_system
                .open_input(candidate, args.prepopulate_maps())
                .with_context(|| {
                    format!("Failed to read INCLUDE file `{}`", candidate.display())
                })?;
            let file = inputs_arena.alloc(InputFile {
                filename: candidate.clone(),
                original_filename: candidate.clone(),
                searched_filename: None,
                modifiers: Default::default(),
                data: Some(data),
            });
            return Ok(file.data());
        }
    }

    crate::bail!("cannot open INCLUDE file `{}`", path.display())
}

fn process_archive<'data, P: LoadPlatform, F: FileSystem>(
    opened: &'data InputFile<F::Input>,
    input_ref: &InputRef<'data>,
    file: Option<&Arc<std::fs::File>>,
    state: &TemporaryState<'data, '_, P, F>,
) -> Result<LoadedFileState<'data, P, F::Input>> {
    let archive_data = input_ref.data();
    let parent_file = input_ref.file;
    let mut members = Vec::new();

    for entry in ArchiveIterator::from_archive_bytes(archive_data)? {
        let entry = entry?;
        match entry {
            ArchiveEntry::Regular(archive_entry) => {
                let start_offset = archive_entry.data_offset;
                let end_offset = archive_entry.data_offset + archive_entry.entry_data.len();
                let member_data = &archive_data[start_offset..end_offset];
                let kind = crate::file_kind::identify_bytes(member_data).with_context(|| {
                    format!(
                        "Failed process input `{}` in archive `{}`",
                        archive_entry.ident.as_path().display(),
                        parent_file.filename.display()
                    )
                })?;
                members.push((start_offset, end_offset, archive_entry.ident, kind));
            }
            ArchiveEntry::Thin(_) => unreachable!(),
        }
    }

    let outputs = members
        .into_par_iter()
        .map(|(start_offset, end_offset, ident, kind)| {
            let member_ref = InputRef {
                file: parent_file,
                data: &archive_data[start_offset..end_offset],
                entry: Some(EntryMeta {
                    identifier: ident,
                    start_offset,
                    end_offset,
                }),
            };
            state.process_input(member_ref, file, kind)
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(LoadedFileState::Archive(opened, outputs))
}

fn process_thin_archive<'data, P: LoadPlatform, F: FileSystem>(
    input_file: &'data InputFile<F::Input>,
    state: &TemporaryState<'data, '_, P, F>,
) -> Result<LoadedFileState<'data, P, F::Input>> {
    let input_path = &input_file.filename;
    let parent_path = input_path.parent().unwrap();
    let modifiers = input_file.modifiers;
    let archive_display = input_path.display().to_string();

    let mut member_names = Vec::new();
    for entry in ArchiveIterator::from_archive_bytes(input_file.data())? {
        match entry? {
            ArchiveEntry::Thin(entry) => {
                member_names.push(entry.ident.as_path());
            }
            ArchiveEntry::Regular(_) => {}
        }
    }

    let results = member_names
        .into_par_iter()
        .map(|name| {
            let entry_path = state.file_system.absolute_path(&parent_path.join(&name))?;
            let (input, file) = state
                .file_system
                .open_input(&entry_path, state.args.prepopulate_maps())
                .with_context(|| {
                    format!("Failed to open file referenced by thin archive `{archive_display}`")
                })?;

            let original_filename = input_file.original_filename.parent().unwrap().join(&name);
            let searched_filename = input_file
                .searched_filename
                .as_ref()
                .map(|path| path.parent().unwrap().join(&name));

            let member_file = InputFile {
                filename: entry_path,
                original_filename,
                searched_filename,
                modifiers: Modifiers {
                    archive_semantics: true,
                    ..modifiers
                },
                data: Some(input),
            };

            let member_file = &*state.inputs_arena.alloc(member_file);

            let input_ref = InputRef {
                file: InputFileRef {
                    thin_archive_filename: Some(input_file.script_filename()),
                    ..member_file.as_ref()
                },
                data: member_file.data(),
                entry: None,
            };

            let kind = crate::file_kind::identify_bytes(input_ref.data())
                .with_context(|| format!("Failed process input `{input_ref}`"))?;

            let parsed = state.process_input(input_ref, file.as_ref(), kind)?;
            Ok::<_, Error>(ThinMember {
                file: member_file,
                name,
                record: parsed,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(LoadedFileState::ThinArchive(results))
}

fn process_fat_macho_object<'data, P: LoadPlatform, F: FileSystem>(
    file: &'data InputFile<F::Input>,
    input_ref: InputRef<'data>,
    native_file: Option<&Arc<std::fs::File>>,
    state: &TemporaryState<'data, '_, P, F>,
) -> Result<LoadedFileState<'data, P, F::Input>> {
    let data = select_fat_entry_for_cpu_type(input_ref.data(), object::macho::CPU_TYPE_ARM64)
        .with_context(|| format!("Failed to parse FAT object {input_ref}"))?;

    let kind = crate::file_kind::identify_bytes(data).context("Unrecognised entry in FAT file")?;

    let input_ref = InputRef {
        file: input_ref.file,
        data,
        entry: None,
    };

    match kind {
        FileKind::Archive => process_archive(file, &input_ref, native_file, state),
        FileKind::MachOObject | FileKind::MachODylib => {
            let parsed = state.process_input(input_ref, native_file, kind)?;
            Ok(LoadedFileState::Loaded(file, parsed))
        }
        _ => bail!("Unsupported file type {kind} found in FAT object"),
    }
}

impl<'data, P: LoadPlatform, F: FileSystem> TemporaryState<'data, '_, P, F> {
    fn process_and_record_open_file_request<'scope>(
        &'scope self,
        request: OpenFileRequest,
        scope: &Scope<'scope>,
    ) {
        let file_index = request.file_index;
        let loaded_state = self
            .process_open_file_request(request, scope)
            .unwrap_or_else(LoadedFileState::Error);
        self.files.push(LoadedFile {
            index: file_index,
            state: loaded_state,
        });
    }

    fn process_open_file_request<'scope>(
        &'scope self,
        request: OpenFileRequest,
        scope: &Scope<'scope>,
    ) -> Result<LoadedFileState<'data, P, F::Input>> {
        let input_path = &request.paths.absolute;
        verbose_timing_phase!("Open file", path = input_path.to_string_lossy().to_string());

        let result = self
            .file_system
            .open_input(input_path.as_path(), self.args.prepopulate_maps());
        let (data, file) = match request.referenced_by.as_ref() {
            Some(referenced_by) => {
                result.with_context(|| format!("Failed to process `{}`", referenced_by.display()))
            }
            None => result,
        }?;

        let mut modifiers = request.modifiers;
        if modifiers.binary_input {
            // The on-disk file is raw binary rather than an ELF object; mark it
            // temporary so layout consumers (linker-diff) do not try to parse the
            // raw file as an ELF input.
            modifiers.temporary = true;
        }

        let input_file = self.inputs_arena.alloc(InputFile {
            filename: input_path.to_owned(),
            original_filename: request.paths.original,
            searched_filename: request.paths.searched,
            modifiers,
            data: Some(data),
        });

        if request.modifiers.binary_input {
            verbose_timing_phase!(
                "Synthesize binary input",
                path = input_path.to_string_lossy().to_string()
            );
            let elf_bytes = P::synthesize_binary_input_object(
                &input_file.original_filename,
                input_file.data(),
                self.args,
            )?;
            let arena_bytes = self.herd.get().alloc_slice_copy(&elf_bytes);
            let input_ref = InputRef {
                file: input_file.as_ref(),
                data: arena_bytes,
                entry: None,
            };
            let parsed = self.process_input(input_ref, None, FileKind::ElfObject)?;
            return Ok(LoadedFileState::Loaded(input_file, parsed));
        }

        let input_ref = InputRef {
            file: input_file.as_ref(),
            data: input_file.data(),
            entry: None,
        };

        let kind = crate::file_kind::identify_bytes(input_ref.data())
            .with_context(|| format!("Failed to identify {input_ref}"))?;

        match kind {
            FileKind::Archive => process_archive(input_file, &input_ref, file.as_ref(), self),
            FileKind::ThinArchive => process_thin_archive(input_file, self),
            FileKind::Text => {
                let script = process_linker_script(
                    input_file,
                    self.args,
                    self.file_system.as_ref(),
                    self.inputs_arena,
                    self.logical_sysroot,
                    self.physical_sysroot,
                )?;

                let referenced_by = Some(script.script.input_file.filename.to_owned());
                let load_extras = |inputs: Vec<Input>| -> Result<Vec<ScriptInput>> {
                    inputs
                        .into_iter()
                        .map(|input| self.load_script_input(&input, scope, referenced_by.clone()))
                        .collect()
                };

                let startup_inputs = load_extras(script.startup_inputs)?;
                let inputs = load_extras(script.extra_inputs)?;

                Ok(LoadedFileState::LinkerScript(
                    input_file,
                    LoadedLinkerScriptState {
                        startup_inputs,
                        inputs,
                        script: script.script,
                    },
                ))
            }
            FileKind::MachOStubLibrary => {
                let defined_library = parse_defined_library(str::from_utf8(input_file.data())?)
                    .with_context(|| format!("Failed to process `{}`", input_path.display()))?;
                tracing::debug!(file = ?input_file.filename, symbols = defined_library.symbols.len(),
                    weak_symbols = defined_library.weak_symbols.len(), "loaded TBD library");
                Ok(LoadedFileState::StubLibrary(input_file, defined_library))
            }
            FileKind::FatMachOObject => {
                process_fat_macho_object(input_file, input_ref, file.as_ref(), self)
            }
            _ => {
                verbose_timing_phase!(
                    "Process input",
                    path = input_path.to_string_lossy().to_string()
                );
                let parsed = self.process_input(input_ref, file.as_ref(), kind)?;
                Ok(LoadedFileState::Loaded(input_file, parsed))
            }
        }
    }

    /// Sends a request to load `input`, which was named by a linker script, unless it has already
    /// been requested. In either case, return the index for `input` in our files Vec.
    fn load_script_input<'scope>(
        &'scope self,
        input: &Input,
        scope: &Scope<'scope>,
        referenced_by: Option<PathBuf>,
    ) -> Result<ScriptInput> {
        let mut paths = input_path(input, self.args, self.file_system.as_ref())?;

        let path = match paths.searched.take() {
            Some(path) => ScriptPath::Resolved(path),
            None => ScriptPath::RelativeToScript(paths.original.clone()),
        };

        let mut inputs_by_path = self.inputs_by_path.lock().unwrap();
        let index = match inputs_by_path.entry(paths.absolute.clone()) {
            hashbrown::hash_map::Entry::Occupied(mut e) => {
                let info = e.get_mut();
                info.as_needed &= input.modifiers.as_needed;
                info.index
            }
            hashbrown::hash_map::Entry::Vacant(e) => {
                let new_index =
                    FileLoadIndex(self.next_file_load_index.fetch_add(1, Ordering::Relaxed));
                e.insert(InputLoadInfo {
                    index: new_index,
                    as_needed: input.modifiers.as_needed,
                });

                drop(inputs_by_path);

                let request = OpenFileRequest {
                    file_index: new_index,
                    paths,
                    modifiers: input.modifiers,
                    referenced_by,
                };

                scope.spawn(|scope| {
                    self.process_and_record_open_file_request(request, scope);
                });

                new_index
            }
        };

        Ok(ScriptInput { index, path })
    }

    fn process_input(
        &self,
        input_ref: InputRef<'data>,
        file: Option<&Arc<std::fs::File>>,
        mut kind: FileKind,
    ) -> Result<InputRecord<'data, P>> {
        let data = input_ref.data();

        if kind.is_compiler_ir()
            && !self.args.has_linker_plugin()
            && crate::file_kind::is_fat_lto_object(data, kind)
        {
            // GNU ld uses the native ELF in `-ffat-lto-objects` files when the
            // driver omits `--plugin` (`gcc -fno-lto`, CPython `_bootstrap_python`).
            kind = FileKind::ElfObject;
        }

        // The plugin API docs say to pass files to the plugin before the linker tries to identify
        // the them. Unfortunately the plugin API doesn't provide a fast way to identify files. The
        // plugin API doesn't say anything about thread-safety and although the GCC plugin appears
        // to be threadsafe, the clang plugin definitely isn't. This means that using the API to
        // identify files is much too slow, so we do our own file identification and only pass files
        // to the plugin if we think it can handle them. We can't rely on a plugin only being
        // supplied when actually needed, since GCC seems to pretty much always pass a plugin to the
        // linker.
        if kind.is_compiler_ir() {
            return Ok(InputRecord::LtoInput(Box::new(UnclaimedLtoInput {
                input_ref,
                file: file.cloned(),
                kind,
            })));
        }

        if input_ref.is_archive_entry() && !P::is_allowed_in_archive(kind) {
            bail!("Unexpected archive member of kind {kind:?}: {input_ref}");
        }

        let object = InputRecord::Object(ParsedInputObject::new(
            input_ref,
            data,
            input_ref.file.modifiers,
            kind.is_dynamic(),
            self.args,
        ));

        if object.is_dynamic_object() && !input_ref.file.modifiers.allow_shared {
            bail!(
                "Attempted static link of dynamic object {}",
                input_ref.file.filename.display()
            );
        }

        Ok(object)
    }
}

fn select_fat_entry_for_cpu_type(
    data: &[u8],
    target_cpu_type: object::macho::CpuType,
) -> Result<&[u8]> {
    if data.starts_with(&object::macho::FAT_MAGIC_64.to_be_bytes()) {
        select_fat_entry_for_cpu_type_arch::<object::read::macho::FatArch64>(data, target_cpu_type)
    } else {
        select_fat_entry_for_cpu_type_arch::<object::read::macho::FatArch32>(data, target_cpu_type)
    }
}

fn select_fat_entry_for_cpu_type_arch<A: object::read::macho::FatArch>(
    data: &[u8],
    target_cpu_type: object::macho::CpuType,
) -> Result<&[u8]> {
    let parsed = object::read::macho::MachOFatFile::<A>::parse(data)?;

    let fat = parsed
        .arches()
        .iter()
        .find(|arch| arch.cputype() == target_cpu_type)
        .with_context(|| {
            format!(
                "Mach-O fat object didn't contain suitable architecture. Found {}",
                parsed
                    .arches()
                    .iter()
                    .map(|a| a.cpusubtype().to_string())
                    .join(", ")
            )
        })?;

    let offset = fat.offset().into() as usize;
    let size = fat.size().into() as usize;
    Ok(&data[offset..offset + size])
}

fn read_auxiliary_data<'data, F: FileSystem>(
    path: &Path,
    inputs_arena: &'data Arena<InputFile<F::Input>>,
    file_system: &F,
) -> Result<ScriptData<'data>> {
    let (input, _) = file_system
        .open_input(path, false)
        .with_context(|| format!("Failed to read {}", path.display()))?;

    let file = inputs_arena.alloc(InputFile {
        filename: path.to_owned(),
        original_filename: path.to_owned(),
        searched_filename: None,
        modifiers: Default::default(),
        data: Some(input),
    });

    Ok(ScriptData { raw: file.data() })
}

fn input_path(
    input: &Input,
    args: &impl platform::Args,
    file_system: &impl FileSystem,
) -> Result<InputPath> {
    match &input.spec {
        InputSpec::File(p) => {
            if let Some(dir) = &input.search_first {
                let path = dir.join(p);
                if file_system.file_type(&path).is_ok() {
                    return Ok(InputPath {
                        absolute: file_system.absolute_path(&path)?,
                        original: p.as_ref().to_owned(),
                        searched: None,
                    });
                }

                if file_system.file_type(p).is_ok() {
                    return Ok(InputPath {
                        absolute: file_system.absolute_path(p)?,
                        original: p.as_ref().to_owned(),
                        searched: Some(p.as_ref().to_owned()),
                    });
                }
            }

            if (input.search_first.is_some() || !input.extra_search_dirs.is_empty())
                && let Some(path) = search_for_file(
                    file_system,
                    args.lib_search_path(),
                    None,
                    &input.extra_search_dirs,
                    p.as_ref(),
                )
            {
                return path.into_input_path(p.as_ref().to_owned(), file_system);
            }
            Ok(InputPath {
                absolute: file_system.absolute_path(p)?,
                original: p.as_ref().to_owned(),
                searched: None,
            })
        }
        InputSpec::Lib(lib_name) => {
            let mut filenames = Vec::new();
            if input.modifiers.allow_shared {
                filenames.push(PathBuf::from(format!("lib{lib_name}.so")));
            }
            filenames.push(PathBuf::from(format!("lib{lib_name}.a")));
            if let Some((path, filename_index)) = search_for_files(
                file_system,
                args.lib_search_path(),
                None,
                &input.extra_search_dirs,
                &filenames,
            ) {
                return path.into_input_path(filenames[filename_index].clone(), file_system);
            }
            let filename = format!("lib{lib_name}.tbd");
            if let Some(path) = search_for_file(
                file_system,
                args.lib_search_path(),
                None,
                &input.extra_search_dirs,
                &filename,
            ) {
                return path.into_input_path(PathBuf::from(filename), file_system);
            }
            bail!("Couldn't find library `{lib_name}` on library search path");
        }
        InputSpec::Search(filename) => {
            if let Some(path) = search_for_file(
                file_system,
                args.lib_search_path(),
                None,
                &input.extra_search_dirs,
                filename.as_ref(),
            ) {
                return path.into_input_path(PathBuf::from(filename.as_ref()), file_system);
            }
            bail!("Couldn't find library `{filename}` on library search path");
        }
        InputSpec::Framework(framework_name) => {
            let framework = format!("{framework_name}.framework/{framework_name}");
            let filenames = [
                PathBuf::from(format!("{framework}.tbd")),
                PathBuf::from(framework),
            ];
            let search_path = args.framework_search_path(file_system);
            if let Some((path, filename_index)) = search_for_files(
                file_system,
                &search_path,
                None,
                &input.extra_search_dirs,
                &filenames,
            ) {
                return path.into_input_path(filenames[filename_index].clone(), file_system);
            }
            bail!("Couldn't find framework `{framework_name}` on framework search path");
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SearchedPath {
    path: PathBuf,
    /// Whether the file was found in the directory of the linker script that named it. Such paths
    /// are worked out later, once we know which path to use for the script.
    relative_to_script: bool,
}

impl SearchedPath {
    fn into_input_path(
        self,
        original: PathBuf,
        file_system: &impl FileSystem,
    ) -> Result<InputPath> {
        Ok(InputPath {
            absolute: file_system.absolute_path(&self.path)?,
            original,
            searched: (!self.relative_to_script).then_some(self.path),
        })
    }
}

fn search_for_file(
    file_system: &impl FileSystem,
    lib_search_path: &[Box<Path>],
    search_first: Option<&PathBuf>,
    extra_search_dirs: &[PathBuf],
    filename: impl AsRef<Path>,
) -> Option<SearchedPath> {
    search_for_files(
        file_system,
        lib_search_path,
        search_first,
        extra_search_dirs,
        &[filename],
    )
    .map(|(path, _)| path)
}

fn search_for_files(
    file_system: &impl FileSystem,
    lib_search_path: &[Box<Path>],
    search_first: Option<&PathBuf>,
    extra_search_dirs: &[PathBuf],
    filenames: &[impl AsRef<Path>],
) -> Option<(SearchedPath, usize)> {
    let script_candidates = search_first.into_iter().flat_map(|directory| {
        filenames.iter().enumerate().map(|(index, filename)| {
            (
                index,
                SearchedPath {
                    path: directory.join(filename),
                    relative_to_script: true,
                },
            )
        })
    });
    let library_candidates = extra_search_dirs
        .iter()
        .map(PathBuf::as_path)
        .chain(lib_search_path.iter().map(|path| path.as_ref()))
        .flat_map(|directory| {
            filenames.iter().enumerate().map(|(index, filename)| {
                (
                    index,
                    SearchedPath {
                        path: directory.join(filename),
                        relative_to_script: false,
                    },
                )
            })
        });

    script_candidates
        .chain(library_candidates)
        .find_map(|(index, path)| {
            file_system
                .file_type(&path.path)
                .is_ok()
                .then_some((path, index))
        })
}

fn add_record<'data, P: LoadPlatform>(
    loaded: &mut LoadedInputs<'data, P>,
    record: InputRecord<'data, P>,
    plugin: &mut Option<P::LinkerPlugin<'data>>,
) {
    match record {
        InputRecord::Object(obj) => loaded.objects.push(obj),
        InputRecord::LtoInput(obj) => {
            let objects_before = loaded.objects.len();
            if loaded.objects_before_first_lto.is_none() {
                loaded.objects_before_first_lto = Some(objects_before);
            }
            let UnclaimedLtoInput {
                input_ref,
                file,
                kind,
            } = *obj;
            let plugin_result = plugin
                .as_mut()
                .with_context(|| {
                    format!(
                        "Input file {input_ref} contains {kind}, but linker plugin was not supplied"
                    )
                })
                .and_then(|plugin| {
                    let file = file
                        .as_deref()
                        .context("Linker plugins require a native filesystem input")?;
                    P::process_plugin_input(plugin, input_ref, file, kind)
                });
            match plugin_result {
                Ok(Some(info)) => loaded
                    .lto_objects
                    .push((objects_before, Ok(Box::new(info)))),
                Ok(None) => {} // Skipped, e.g. unclaimed IR member inside an archive
                Err(e) => loaded.lto_objects.push((objects_before, Err(e))),
            }
        }
    }
}

impl<'data, P: LoadPlatform> InputRecord<'data, P> {
    fn set_script_path(&mut self, path: &'data Path, archive: Option<&'data Path>) {
        let input = match self {
            Self::Object(Ok(object)) => &mut object.input,
            Self::Object(Err(_)) => return,
            Self::LtoInput(object) => &mut object.input_ref,
        };

        input.file.script_filename = path;
        input.file.thin_archive_filename = archive;
    }

    fn is_dynamic_object(&self) -> bool {
        match self {
            InputRecord::Object(Ok(obj)) => obj.is_dynamic(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Input, InputSpec, input_path};
    use crate::args::elf::ElfArgs;
    use crate::error::Result;
    use elyld_fs::fs::{FileSystem, FileType, OsInputFile, OsOutputFile, OutputOptions};
    use hashbrown::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    struct MemoryFileSystem {
        entries: HashMap<PathBuf, FileType>,
    }

    impl FileSystem for MemoryFileSystem {
        type Input = OsInputFile;
        type Output = OsOutputFile;

        fn open_input(
            &self,
            _path: &Path,
            _prepopulate_maps: bool,
        ) -> Result<(Self::Input, Option<Arc<std::fs::File>>)> {
            unreachable!()
        }

        fn file_type(&self, path: &Path) -> Result<FileType> {
            self.entries
                .get(path)
                .copied()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound).into())
        }

        fn canonicalize(&self, path: &Path) -> Result<PathBuf> {
            Ok(path.to_owned())
        }

        fn create_output(&self, _path: Arc<Path>, _options: OutputOptions) -> Result<Self::Output> {
            unreachable!()
        }

        fn write_auxiliary(&self, _path: &Path, _bytes: &[u8]) -> Result {
            unreachable!()
        }
    }

    #[test]
    fn input_paths_use_file_system_namespace() {
        let mut args = ElfArgs::default();
        args.lib_search_path = vec![Path::new("libs").into()];
        for (spec, search_first, filename) in [
            (
                InputSpec::File(Path::new("main.o").into()),
                Some(PathBuf::from("libs")),
                "main.o",
            ),
            (InputSpec::Lib("foo".into()), None, "libfoo.so"),
            (InputSpec::Lib("foo".into()), None, "libfoo.a"),
            (InputSpec::Lib("foo".into()), None, "libfoo.tbd"),
            (InputSpec::Search("foo.o".into()), None, "foo.o"),
        ] {
            let path = Path::new("libs").join(filename);
            let file_system = MemoryFileSystem {
                entries: [(path.clone(), FileType::File)].into(),
            };

            let input = Input {
                spec,
                search_first,
                modifiers: Default::default(),
                extra_search_dirs: Vec::new(),
                startup: false,
            };

            let resolved = input_path(&input, &args, &file_system).unwrap();
            assert_eq!(resolved.absolute, path, "{input:?}");
            assert_eq!(resolved.original, Path::new(filename));

            let direct = Input {
                spec: InputSpec::File(path.clone().into()),
                search_first: None,
                modifiers: Default::default(),
                extra_search_dirs: Vec::new(),
                startup: false,
            };

            assert_eq!(
                input_path(&direct, &args, &file_system).unwrap().absolute,
                resolved.absolute
            );

            let os_path = input_path(&direct, &args, &elyld_fs::fs::OsFileSystem).unwrap();

            assert_eq!(os_path.absolute, std::path::absolute(&path).unwrap());

            let absolute = Input {
                spec: InputSpec::File(os_path.absolute.clone().into()),
                search_first: None,
                modifiers: Default::default(),
                extra_search_dirs: Vec::new(),
                startup: false,
            };

            assert_eq!(
                input_path(&absolute, &args, &elyld_fs::fs::OsFileSystem)
                    .unwrap()
                    .absolute,
                os_path.absolute
            );
        }
    }

    #[test]
    fn script_search_directories_precede_library_directories() {
        let file_system = MemoryFileSystem {
            entries: [
                (PathBuf::from("script/libfoo.a"), FileType::File),
                (PathBuf::from("libs/libfoo.so"), FileType::File),
            ]
            .into(),
        };
        let result = super::search_for_files(
            &file_system,
            &[Path::new("libs").into()],
            None,
            &[PathBuf::from("script")],
            &[PathBuf::from("libfoo.so"), PathBuf::from("libfoo.a")],
        )
        .unwrap();
        assert_eq!(
            result,
            (
                super::SearchedPath {
                    path: PathBuf::from("script/libfoo.a"),
                    relative_to_script: false,
                },
                1
            )
        );
    }
}
