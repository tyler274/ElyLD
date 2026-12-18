//! Input-file records and the loader handle. Loading (sniffing, archives, plugins) stays in
//! libelyld so this crate does not depend on format parsers.

use colosseum::sync::Arena;
use elyld_args::{InputFileRef, InputRef, Modifiers};
use elyld_fs::fs::{FileSystem, InputFileData};
use elyld_scripts::ScriptData;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct FileLoader<'data, F: FileSystem> {
    /// The files that we've loaded so far.
    pub loaded_files: Vec<&'data InputFile<F::Input>>,

    /// Indices into `loaded_files` of inputs that are the same file as the output.
    pub inputs_replaced_by_output: Vec<usize>,

    /// Whether we have at least one input file that is a dynamic object.
    pub has_dynamic: bool,

    pub inputs_arena: &'data Arena<InputFile<F::Input>>,

    /// Paths computed while loading for linker-script `EXCLUDE_FILE` matching.
    pub script_paths: &'data Arena<PathBuf>,

    pub file_system: Arc<F>,
}

impl<'data, F: FileSystem> FileLoader<'data, F> {
    pub fn new(
        inputs_arena: &'data Arena<InputFile<F::Input>>,
        script_paths: &'data Arena<PathBuf>,
        file_system: Arc<F>,
    ) -> Self {
        Self {
            loaded_files: Vec::new(),
            inputs_replaced_by_output: Vec::new(),
            inputs_arena,
            script_paths,
            file_system,
            has_dynamic: false,
        }
    }

    /// Must be called before the output is created, since that replaces these inputs.
    pub fn find_inputs_that_are_output(&mut self, output: &Path) -> Option<&'data Path> {
        let is_output = self.file_system.same_file_checker(output);
        self.inputs_replaced_by_output = self
            .loaded_files
            .iter()
            .enumerate()
            .filter(|(_, file)| file.data.as_ref().is_some_and(&is_output))
            .map(|(index, _)| index)
            .collect();
        self.inputs_replaced_by_output
            .first()
            .map(|&index| self.loaded_files[index].filename.as_path())
    }
}

#[derive(Debug)]
pub struct InputFile<D: InputFileData> {
    pub filename: PathBuf,

    /// The filename prior to path search. If this is absolute, then `filename` will be the same.
    pub original_filename: PathBuf,

    /// The path found by library search, retained for linker-script matching.
    pub searched_filename: Option<PathBuf>,

    pub modifiers: Modifiers,

    pub data: Option<D>,
}

impl<I: InputFileData> InputFile<I> {
    pub fn replacement(filename: PathBuf, data: I, modifiers: Modifiers) -> Self {
        Self {
            original_filename: filename.clone(),
            searched_filename: None,
            filename,
            modifiers,
            data: Some(data),
        }
    }

    pub fn input_ref(&self) -> InputRef<'_> {
        InputRef {
            file: self.as_ref(),
            data: self.data(),
            entry: None,
        }
    }

    pub fn data(&self) -> &[u8] {
        self.data.as_ref().map_or(&[], InputFileData::bytes)
    }

    pub fn storage(&self) -> Option<&I> {
        self.data.as_ref()
    }

    pub fn script_filename(&self) -> &Path {
        self.searched_filename
            .as_deref()
            .unwrap_or(&self.original_filename)
    }

    pub fn as_ref(&self) -> InputFileRef<'_> {
        InputFileRef {
            filename: &self.filename,
            original_filename: &self.original_filename,
            script_filename: self.script_filename(),
            thin_archive_filename: None,
            modifiers: self.modifiers,
        }
    }
}

#[derive(Debug)]
pub struct InputPath {
    /// An absolute path to the file.
    pub absolute: PathBuf,

    /// The file as specified on the command line. In the case of an argument like -lfoo, this will
    /// be "libfoo.so".
    pub original: PathBuf,

    /// The path we found by searching. For files next to a linker script, we leave this
    /// unset and work out the path later, once we know which path to use for the script.
    pub searched: Option<PathBuf>,
}

pub struct AuxiliaryFiles<'data> {
    pub version_script_data: Option<ScriptData<'data>>,
    pub export_list_data: Option<ScriptData<'data>>,
}
