use std::path::{Path, PathBuf};

#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub struct Modifiers {
    /// Whether shared objects should only be linked if they're referenced.
    pub as_needed: bool,

    /// Whether we're currently allowed to link against shared libraries.
    pub allow_shared: bool,

    /// Whether object files in archives should be linked even if they do not contain symbols that
    /// are referenced.
    pub whole_archive: bool,

    /// Whether archive semantics should be applied even for regular objects.
    pub archive_semantics: bool,

    /// Whether the file is known to be a temporary file that will be deleted when the linker
    /// exits, e.g. an output file from a linker plugin. This doesn't affect linking, but is
    /// stored in the layout file if written so that linker-diff knows not to error if the file
    /// is missing.
    pub temporary: bool,

    /// The file was passed with `-T` / `--script`, which replaces the built-in linker script.
    /// A script named as an ordinary input only augments it.
    pub command_script: bool,

    /// Input files read while `-b binary` / `--format=binary` is active are wrapped as raw
    /// binary data in `.data` with `_binary_<path>_{start,end,size}` symbols.
    pub binary_input: bool,
}

impl Default for Modifiers {
    fn default() -> Self {
        Self {
            as_needed: false,
            allow_shared: true,
            whole_archive: false,
            archive_semantics: false,
            temporary: false,
            command_script: false,
            binary_input: false,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Input {
    pub spec: InputSpec,
    /// A directory to search first. Only present when the input came from a linker script, in
    /// which case this is the directory containing the linker script.
    pub search_first: Option<PathBuf>,
    /// Extra directories from GNU `SEARCH_DIR` in the same linker script (like `-L`).
    pub extra_search_dirs: Vec<PathBuf>,
    pub modifiers: Modifiers,
    /// GNU `STARTUP`: this file is the first input of the link.
    pub startup: bool,
}

impl Input {
    pub fn new(spec: InputSpec, modifiers: Modifiers) -> Self {
        Self {
            spec,
            search_first: None,
            extra_search_dirs: Vec::new(),
            modifiers,
            startup: false,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Clone)]
pub enum InputSpec {
    /// Path (possibly just a filename) to the file.
    File(Box<Path>),
    /// Name of the library, without prefix and suffix.
    Lib(Box<str>),
    /// Name of the library, including prefix and suffix.
    Search(Box<str>),
    /// Mach-O framework name, without the `.framework` suffix.
    Framework(Box<str>),
}

impl InputSpec {
    /// Parses the value of `-l`, where `-l:filename` searches for `filename` as-is.
    #[must_use]
    pub fn from_library_arg(value: &str) -> Self {
        if let Some(filename) = value.strip_prefix(':') {
            Self::Search(Box::from(filename))
        } else {
            Self::Lib(Box::from(value))
        }
    }
}
