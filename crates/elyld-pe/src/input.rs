//! COFF `.obj`/`.o` (standard & BigObj) and `.rlib`/`.lib`/`.a` archive input parsing.

use elyld_args::InputSpec;
use elyld_args::coff::{CoffArgs, CoffMachine};
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure};
use elyld_fs::fs::{FileSystem, InputFileData};
use hashbrown::HashMap;
use object::read::archive::{ArchiveFile, ArchiveMember};
use object::read::coff::{CoffBigFile, CoffFile, CoffHeader, SectionTable, Symbol as _};
use object::{LittleEndian as LE, Object as _, ObjectSection as _, pe};
use std::path::{Path, PathBuf};

/// Supported PE/COFF machine architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeMachine {
    X86_64,
    AArch64,
    Riscv64,
}

impl PeMachine {
    #[must_use]
    pub const fn from_coff_machine(machine: CoffMachine) -> Self {
        match machine {
            CoffMachine::X86_64 => Self::X86_64,
            CoffMachine::AArch64 => Self::AArch64,
            CoffMachine::RiscV64 => Self::Riscv64,
        }
    }

    #[must_use]
    pub const fn from_pe_machine_id(id: u16) -> Option<Self> {
        if id == pe::IMAGE_FILE_MACHINE_AMD64.0 {
            Some(Self::X86_64)
        } else if id == pe::IMAGE_FILE_MACHINE_ARM64.0 {
            Some(Self::AArch64)
        } else if id == pe::IMAGE_FILE_MACHINE_RISCV64.0 {
            Some(Self::Riscv64)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn pe_machine_id(self) -> u16 {
        match self {
            Self::X86_64 => pe::IMAGE_FILE_MACHINE_AMD64.0,
            Self::AArch64 => pe::IMAGE_FILE_MACHINE_ARM64.0,
            Self::Riscv64 => pe::IMAGE_FILE_MACHINE_RISCV64.0,
        }
    }
}

/// COFF COMDAT selection rule from `ImageAuxSymbolSection::selection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComdatSelection {
    NoDuplicates,
    Any,
    SameSize,
    ExactMatch,
    /// Associated with 1-based section number `parent_section` in the same object.
    Associative {
        parent_section: usize,
    },
    Largest,
}

/// Parsed COFF input section.
#[derive(Debug, Clone)]
pub struct InputSection {
    /// Full COFF section name (including any `$suffix`).
    pub name: String,
    /// Raw file bytes (empty for `IMAGE_SCN_CNT_UNINITIALIZED_DATA` / `.bss`).
    pub data: Vec<u8>,
    /// Byte size in memory (`SizeOfRawData`, or `VirtualSize` if larger for `.bss`).
    pub size: u32,
    /// Required alignment in bytes (power of two, >= 1).
    pub align: u32,
    /// Raw COFF `Characteristics` flags.
    pub characteristics: u32,
    /// Relocations targeting offsets inside this section.
    pub relocations: Vec<InputRelocation>,
    /// Optional COMDAT selection metadata extracted from the section's auxiliary symbol.
    pub comdat: Option<ComdatSelection>,
    /// Whether this section should be excluded from PE image output (debug/metadata/remove).
    pub discard: bool,
}

impl InputSection {
    #[must_use]
    pub fn is_bss(&self) -> bool {
        (self.characteristics & pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA.0) != 0
            && (self.characteristics & pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0) == 0
            && (self.characteristics & pe::IMAGE_SCN_CNT_CODE.0) == 0
    }

    /// Returns true if the COFF section carries `IMAGE_SCN_LNK_COMDAT` (eligible for `/OPT:REF`
    /// dead-section garbage collection; non-COMDAT sections such as `.sbat` or UKI metadata are
    /// always retained as GC roots, matching `lld-link`).
    #[must_use]
    pub const fn is_comdat(&self) -> bool {
        (self.characteristics & pe::IMAGE_SCN_LNK_COMDAT.0) != 0
    }

    /// Splits `name` at the first `$` into `(output_base_name, sort_suffix)`.
    #[must_use]
    pub fn split_group_name(&self) -> (&str, &str) {
        self.name
            .split_once('$')
            .map_or((self.name.as_str(), ""), |(base, suffix)| (base, suffix))
    }
}

/// Parsed COFF relocation entry.
#[derive(Debug, Clone, Copy)]
pub struct InputRelocation {
    pub offset: u32,
    pub symbol_index: usize,
    pub typ: u16,
}

/// Parsed COFF symbol entry, indexed by its original COFF symbol table index.
#[derive(Debug, Clone)]
pub enum InputSymbol {
    /// Auxiliary symbol slot (occupies a COFF symbol index; never referenced directly).
    Auxiliary,
    /// Concrete symbol entry.
    Defined(SymbolRecord),
}

#[derive(Debug, Clone)]
pub struct SymbolRecord {
    pub name: String,
    pub value: u32,
    /// 1-based section index, `0` = undefined/common, `-1` = absolute, `-2` = debug.
    pub section_number: i32,
    pub storage_class: u8,
    pub typ: u16,
    /// For `IMAGE_SYM_CLASS_WEAK_EXTERNAL`, the symbol index of the default/fallback symbol.
    pub weak_default_sym: Option<usize>,
}

impl SymbolRecord {
    #[must_use]
    pub const fn is_external(&self) -> bool {
        self.storage_class == pe::IMAGE_SYM_CLASS_EXTERNAL.0
    }

    #[must_use]
    pub const fn is_weak_external(&self) -> bool {
        self.storage_class == pe::IMAGE_SYM_CLASS_WEAK_EXTERNAL.0
    }

    #[must_use]
    pub const fn is_defined_in_section(&self) -> bool {
        self.section_number > 0
    }

    #[must_use]
    pub const fn is_undefined(&self) -> bool {
        self.section_number == 0 && self.value == 0
    }

    #[must_use]
    pub const fn is_common(&self) -> bool {
        self.section_number == 0 && self.value > 0 && self.is_external()
    }

    #[must_use]
    pub const fn is_absolute(&self) -> bool {
        self.section_number == pe::IMAGE_SYM_ABSOLUTE.0
    }

    /// 0-based index into `ParsedObject::sections`, if defined in a section.
    #[must_use]
    pub fn section_idx(&self) -> Option<usize> {
        if self.section_number > 0 {
            Some((self.section_number - 1) as usize)
        } else {
            None
        }
    }
}

/// A parsed COFF object file (either direct input or extracted archive member).
#[derive(Debug, Clone)]
pub struct ParsedObject {
    pub name: String,
    pub sections: Vec<InputSection>,
    /// Indexed by raw COFF symbol table index (so relocations index directly into this vec).
    pub symbols: Vec<InputSymbol>,
    /// Symbols requested as GC roots via `/INCLUDE:<sym>` directives inside `.drectve`.
    pub include_directives: Vec<String>,
}

/// An opened archive (`.rlib` / `.lib` / `.a`) ready for lazy member extraction.
#[derive(Debug)]
pub struct LazyArchive {
    pub path: PathBuf,
    /// Raw owned archive bytes.
    data: Vec<u8>,
    /// Maps defined external symbol name -> list of `(member_offset, member_size, member_name)`.
    pub symbol_index: HashMap<String, Vec<ArchiveMemberLoc>>,
    /// Tracks which member offsets have already been extracted.
    pub extracted: hashbrown::HashSet<u64>,
}

#[derive(Debug, Clone)]
pub struct ArchiveMemberLoc {
    pub offset: u64,
    pub size: u64,
    pub name: String,
}

impl LazyArchive {
    /// Extracts and parses a COFF member at `loc` if it has not been extracted yet.
    pub fn extract_member(
        &mut self,
        loc: &ArchiveMemberLoc,
        expected_machine: PeMachine,
    ) -> Result<Option<ParsedObject>> {
        if !self.extracted.insert(loc.offset) {
            return Ok(None);
        }
        let start = usize::try_from(loc.offset).with_context(|| {
            format!("archive member offset overflow in {}", self.path.display())
        })?;
        let end = start
            .checked_add(usize::try_from(loc.size).unwrap_or(usize::MAX))
            .filter(|&e| e <= self.data.len())
            .with_context(|| {
                format!(
                    "archive member `{}` out of bounds in {}",
                    loc.name,
                    self.path.display()
                )
            })?;
        let slice = &self.data[start..end];
        let display_name = format!("{}({})", self.path.display(), loc.name);
        let obj = parse_coff_bytes(slice, &display_name, expected_machine)?;
        Ok(Some(obj))
    }
}

/// All direct objects and lazy archives loaded from CLI arguments.
#[derive(Debug)]
pub struct LoadedInputs {
    pub machine: PeMachine,
    pub objects: Vec<ParsedObject>,
    pub archives: Vec<LazyArchive>,
}

/// Opens all input files specified on the command line, parsing direct COFF objects eagerly
/// and indexing `.rlib`/`.lib`/`.a` archives for lazy extraction.
pub fn load_inputs<F: FileSystem>(args: &CoffArgs, file_system: &F) -> Result<LoadedInputs> {
    let _span = tracing::info_span!("Load PE/COFF inputs").entered();

    let mut raw_inputs: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(args.common.inputs.len());
    for input in &args.common.inputs {
        let path = match &input.spec {
            InputSpec::File(p) => resolve_input_path(p, &args.lib_search_path, file_system)?,
            InputSpec::Lib(name) => {
                resolve_input_path(Path::new(name.as_ref()), &args.lib_search_path, file_system)?
            }
            InputSpec::Search(name) => {
                resolve_input_path(Path::new(name.as_ref()), &args.lib_search_path, file_system)?
            }
            InputSpec::Framework(name) => {
                bail!("macOS framework `{name}` is not valid for PE/COFF linking");
            }
        };

        let (file_data, _handle) = file_system
            .open_input(&path, false)
            .with_context(|| format!("Failed to open PE/COFF input `{}`", path.display()))?;
        raw_inputs.push((path, file_data.bytes().to_vec()));
    }

    // Use explicit `/MACHINE:` if provided; otherwise infer machine from the first COFF object.
    let machine = if args.machine_explicit {
        PeMachine::from_coff_machine(args.machine)
    } else {
        raw_inputs
            .iter()
            .filter(|(_, bytes)| !is_archive(bytes))
            .find_map(|(_, bytes)| sniff_coff_machine(bytes))
            .unwrap_or_else(|| PeMachine::from_coff_machine(args.machine))
    };

    let mut objects = Vec::new();
    let mut archives = Vec::new();

    for (path, bytes) in raw_inputs {
        if is_archive(&bytes) {
            let archive = index_archive(&path, &bytes, machine)?;
            archives.push(archive);
        } else {
            let obj = parse_coff_bytes(&bytes, &path.display().to_string(), machine)?;
            objects.push(obj);
        }
    }

    Ok(LoadedInputs {
        machine,
        objects,
        archives,
    })
}

fn sniff_coff_machine(bytes: &[u8]) -> Option<PeMachine> {
    if bytes.len() < 20 {
        return None;
    }
    let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
    if let Some(m) = PeMachine::from_pe_machine_id(machine) {
        return Some(m);
    }
    if bytes.len() >= 56 && machine == 0 {
        let sig2 = u16::from_le_bytes([bytes[2], bytes[3]]);
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let big_machine = u16::from_le_bytes([bytes[6], bytes[7]]);
        if sig2 == 0xFFFF && version >= 2 {
            return PeMachine::from_pe_machine_id(big_machine);
        }
    }
    None
}

fn resolve_input_path<F: FileSystem>(
    path: &Path,
    lib_search_path: &[Box<Path>],
    file_system: &F,
) -> Result<PathBuf> {
    if file_system.file_type(path).is_ok() {
        return Ok(path.to_path_buf());
    }
    if path.is_relative() {
        for dir in lib_search_path {
            let candidate = dir.join(path);
            if file_system.file_type(&candidate).is_ok() {
                return Ok(candidate);
            }
        }
    }
    bail!("Cannot find input file `{}`", path.display())
}

#[must_use]
fn is_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n")
}

/// Checks whether a byte slice looks like a standard COFF object or BigObj COFF file.
#[must_use]
fn looks_like_coff(bytes: &[u8], expected_machine: PeMachine) -> bool {
    if bytes.len() < 20 {
        return false;
    }
    let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
    if machine == expected_machine.pe_machine_id() {
        return true;
    }
    // Check for COFF BigObj (`sig1 == 0, sig2 == 0xFFFF, version >= 2`).
    if bytes.len() >= 56 && machine == 0 {
        let sig2 = u16::from_le_bytes([bytes[2], bytes[3]]);
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let big_machine = u16::from_le_bytes([bytes[6], bytes[7]]);
        if sig2 == 0xFFFF && version >= 2 && big_machine == expected_machine.pe_machine_id() {
            return true;
        }
    }
    false
}

/// Parses a standard COFF or BigObj COFF byte slice into a [`ParsedObject`].
pub fn parse_coff_bytes(
    bytes: &[u8],
    name: &str,
    expected_machine: PeMachine,
) -> Result<ParsedObject> {
    if bytes.len() >= 56
        && u16::from_le_bytes([bytes[0], bytes[1]]) == 0
        && u16::from_le_bytes([bytes[2], bytes[3]]) == 0xFFFF
    {
        let coff = CoffBigFile::parse(bytes)
            .with_context(|| format!("Failed to parse BigObj COFF `{name}`"))?;
        parse_coff_generic(&coff, bytes.len() as u64, 0, name, expected_machine)
    } else {
        let coff = CoffFile::<&[u8], pe::ImageFileHeader>::parse(bytes)
            .with_context(|| format!("Failed to parse COFF object `{name}`"))?;
        let opt_size = coff.coff_header().size_of_optional_header.get(LE);
        parse_coff_generic(&coff, bytes.len() as u64, opt_size, name, expected_machine)
    }
}

fn parse_coff_generic<'data, H: CoffHeader>(
    coff: &CoffFile<'data, &'data [u8], H>,
    file_len: u64,
    size_of_optional_header: u16,
    name: &str,
    expected_machine: PeMachine,
) -> Result<ParsedObject> {
    let actual_machine = coff.coff_header().machine().0;
    ensure!(
        actual_machine == expected_machine.pe_machine_id(),
        "COFF object `{name}` has machine 0x{actual_machine:04x}, expected 0x{:04x}",
        expected_machine.pe_machine_id()
    );
    crate::bounds::validate_coff_header_bounds(
        file_len,
        size_of::<H>() as u64,
        size_of_optional_header,
        coff.coff_header()
            .number_of_sections()
            .min(u32::from(u16::MAX)) as u16,
    )
    .map_err(|e| elyld_error::error!("COFF object `{name}` header bounds invalid: {e:?}"))?;

    let symtab = coff.coff_symbol_table();
    let num_syms = symtab.len();
    let mut symbols: Vec<InputSymbol> = vec![InputSymbol::Auxiliary; num_syms];

    let mut comdat_by_section: HashMap<usize, ComdatSelection> = HashMap::new();

    for (sym_idx, sym) in symtab.iter() {
        let idx = sym_idx.0;
        let sym_name = sym
            .name(symtab.strings())
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let section_number = sym.section_number().0;
        let storage_class = sym.storage_class().0;

        let weak_default_sym = if storage_class == pe::IMAGE_SYM_CLASS_WEAK_EXTERNAL.0
            && sym.number_of_aux_symbols() > 0
        {
            symtab
                .aux_weak_external(sym_idx)
                .ok()
                .map(|aux| aux.weak_default_sym_index.get(LE) as usize)
        } else {
            None
        };

        // Extract COMDAT metadata from auxiliary section definitions (storage class STATIC,
        // section_number > 0, value == 0, aux symbols >= 1).
        if storage_class == pe::IMAGE_SYM_CLASS_STATIC.0
            && section_number > 0
            && sym.value() == 0
            && sym.number_of_aux_symbols() > 0
            && let Ok(aux) = symtab.aux_section(sym_idx)
        {
            let sec_zero_based = (section_number - 1) as usize;
            let comdat = match aux.selection {
                pe::IMAGE_COMDAT_SELECT_NODUPLICATES => Some(ComdatSelection::NoDuplicates),
                pe::IMAGE_COMDAT_SELECT_ANY => Some(ComdatSelection::Any),
                pe::IMAGE_COMDAT_SELECT_SAME_SIZE => Some(ComdatSelection::SameSize),
                pe::IMAGE_COMDAT_SELECT_EXACT_MATCH => Some(ComdatSelection::ExactMatch),
                pe::IMAGE_COMDAT_SELECT_ASSOCIATIVE => {
                    let lo = u32::from(aux.number.get(LE));
                    let hi = u32::from(aux.high_number.get(LE));
                    let parent_1based = (hi << 16) | lo;
                    if parent_1based > 0 {
                        Some(ComdatSelection::Associative {
                            parent_section: (parent_1based - 1) as usize,
                        })
                    } else {
                        None
                    }
                }
                pe::IMAGE_COMDAT_SELECT_LARGEST => Some(ComdatSelection::Largest),
                _ => None,
            };
            if let Some(c) = comdat {
                comdat_by_section.entry(sec_zero_based).or_insert(c);
            }
        }

        if idx < symbols.len() {
            symbols[idx] = InputSymbol::Defined(SymbolRecord {
                name: sym_name,
                value: sym.value(),
                section_number,
                storage_class,
                typ: sym.typ().0,
                weak_default_sym,
            });
        }
    }

    let section_table: SectionTable<'data> = coff.coff_section_table();
    let mut sections = Vec::with_capacity(section_table.len());
    let mut include_directives = Vec::new();

    for (sec_idx, section) in coff.sections().enumerate() {
        let header = section.coff_section();
        let sec_name = section
            .name()
            .map_or_else(|_| format!(".sec{sec_idx}"), ToOwned::to_owned);
        let characteristics = header.characteristics.get(LE).0;
        let raw_size = header.size_of_raw_data.get(LE);
        let ptr_to_raw = header.pointer_to_raw_data.get(LE);
        let virt_size = header.virtual_size.get(LE);
        let align = decode_section_alignment(characteristics);

        if sec_name == ".drectve"
            && let Ok(raw) = section.data()
        {
            parse_drectve_includes(raw, &mut include_directives);
        }

        let discard = should_discard_section(&sec_name, characteristics);
        let is_uninit = (characteristics & pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA.0) != 0
            && (characteristics & pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0) == 0
            && (characteristics & pe::IMAGE_SCN_CNT_CODE.0) == 0;

        if !discard {
            crate::bounds::validate_coff_raw_section(file_len, ptr_to_raw, raw_size, is_uninit)
                .map_err(|e| {
                    elyld_error::error!(
                        "COFF section `{sec_name}` in `{name}` has invalid raw bounds: {e:?}"
                    )
                })?;
        }

        let data = if discard || is_uninit {
            Vec::new()
        } else {
            section.data().map(<[u8]>::to_vec).unwrap_or_default()
        };

        let size = if is_uninit {
            raw_size.max(virt_size)
        } else {
            u32::try_from(data.len()).unwrap_or(raw_size)
        };

        let mut relocations = Vec::new();
        if !discard && let Ok(relocs) = section.coff_relocations() {
            relocations.reserve(relocs.len());
            for r in relocs {
                let rel_offset = r.virtual_address.get(LE);
                let rel_sym = r.symbol_table_index.get(LE) as usize;
                crate::bounds::validate_coff_reloc_bounds(rel_offset, 0, size, rel_sym, num_syms)
                    .map_err(|e| {
                    elyld_error::error!(
                        "COFF relocation in section `{sec_name}` of `{name}` invalid: {e:?}"
                    )
                })?;
                relocations.push(InputRelocation {
                    offset: rel_offset,
                    symbol_index: rel_sym,
                    typ: r.typ.get(LE).0,
                });
            }
        }

        sections.push(InputSection {
            name: sec_name,
            data,
            size,
            align,
            characteristics,
            relocations,
            comdat: comdat_by_section.get(&sec_idx).copied(),
            discard,
        });
    }

    Ok(ParsedObject {
        name: name.to_owned(),
        sections,
        symbols,
        include_directives,
    })
}

/// Parses `.drectve` linker directive text for `/INCLUDE:<sym>` and `-INCLUDE:<sym>` tokens.
fn parse_drectve_includes(raw: &[u8], out: &mut Vec<String>) {
    // Strip optional UTF-8 BOM or trailing NULs.
    let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let text = String::from_utf8_lossy(trimmed);
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() || ch == '\0' {
            chars.next();
            continue;
        }
        let mut token = String::new();
        let mut in_quotes = false;
        for c in chars.by_ref() {
            if c == '\0' {
                break;
            }
            if c == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if !in_quotes && c.is_ascii_whitespace() {
                break;
            }
            token.push(c);
        }
        let stripped = token
            .strip_prefix('/')
            .or_else(|| token.strip_prefix('-'))
            .unwrap_or("");
        if let Some((key, val)) = stripped.split_once(':')
            && key.eq_ignore_ascii_case("include")
            && !val.is_empty()
        {
            out.push(val.to_owned());
        }
    }
}

fn decode_section_alignment(characteristics: u32) -> u32 {
    let bits = characteristics & pe::IMAGE_SCN_ALIGN_MASK;
    match bits {
        b if b == pe::IMAGE_SCN_ALIGN_1BYTES.0 => 1,
        b if b == pe::IMAGE_SCN_ALIGN_2BYTES.0 => 2,
        b if b == pe::IMAGE_SCN_ALIGN_4BYTES.0 => 4,
        b if b == pe::IMAGE_SCN_ALIGN_8BYTES.0 => 8,
        b if b == pe::IMAGE_SCN_ALIGN_16BYTES.0 => 16,
        b if b == pe::IMAGE_SCN_ALIGN_32BYTES.0 => 32,
        b if b == pe::IMAGE_SCN_ALIGN_64BYTES.0 => 64,
        b if b == pe::IMAGE_SCN_ALIGN_128BYTES.0 => 128,
        b if b == pe::IMAGE_SCN_ALIGN_256BYTES.0 => 256,
        b if b == pe::IMAGE_SCN_ALIGN_512BYTES.0 => 512,
        b if b == pe::IMAGE_SCN_ALIGN_1024BYTES.0 => 1024,
        b if b == pe::IMAGE_SCN_ALIGN_2048BYTES.0 => 2048,
        b if b == pe::IMAGE_SCN_ALIGN_4096BYTES.0 => 4096,
        b if b == pe::IMAGE_SCN_ALIGN_8192BYTES.0 => 8192,
        _ => 1,
    }
}

fn should_discard_section(name: &str, characteristics: u32) -> bool {
    if (characteristics
        & (pe::IMAGE_SCN_LNK_REMOVE.0 | pe::IMAGE_SCN_LNK_INFO.0 | pe::IMAGE_SCN_MEM_DISCARDABLE.0))
        != 0
    {
        return true;
    }
    name == ".drectve"
        || name == ".llvm_addrsig"
        || name == ".llvmbc"
        || name == ".llvmcmd"
        || name.starts_with(".debug")
        || name.starts_with(".zdebug")
}

/// Indexes all COFF members in an archive (`.rlib` / `.lib` / `.a`) by defined external symbol.
///
/// Non-COFF metadata members inside Rust `.rlib` archives (such as `lib.rmeta` and
/// `lib.rmeta-link`) are skipped cleanly.
fn index_archive(path: &Path, bytes: &[u8], expected_machine: PeMachine) -> Result<LazyArchive> {
    let archive = ArchiveFile::parse(bytes)
        .with_context(|| format!("Failed to parse archive `{}`", path.display()))?;

    let mut member_locs: HashMap<u64, ArchiveMemberLoc> = HashMap::new();
    let mut member_order: Vec<ArchiveMemberLoc> = Vec::new();
    for member_res in archive.members() {
        let member: ArchiveMember<'_> = member_res
            .with_context(|| format!("Malformed archive member in `{}`", path.display()))?;
        let (offset, size) = member.file_range();
        let member_bytes = member
            .data(bytes)
            .with_context(|| format!("Failed to read archive member in `{}`", path.display()))?;
        if !looks_like_coff(member_bytes, expected_machine) {
            continue;
        }
        let name = String::from_utf8_lossy(member.name()).into_owned();
        let loc = ArchiveMemberLoc { offset, size, name };
        member_order.push(loc.clone());
        member_locs.insert(offset, loc);
    }

    let mut symbol_index: HashMap<String, Vec<ArchiveMemberLoc>> = HashMap::new();

    // Prefer scanning the archive symbol table when present for O(1) lookup, mapping each symbol's
    // member header offset to its parsed COFF member location.
    let mut indexed_from_symtab = false;
    if let Ok(Some(symtab)) = archive.symbols() {
        // Build a map from member header offset -> member payload location.
        // `archive.member(offset)` resolves the member at that header offset.
        for sym_res in symtab {
            let Ok(sym) = sym_res else {
                continue;
            };
            let Ok(member) = archive.member(sym.offset()) else {
                continue;
            };
            let (data_offset, _) = member.file_range();
            let Some(loc) = member_locs.get(&data_offset) else {
                continue;
            };
            let sym_name = String::from_utf8_lossy(sym.name()).into_owned();
            symbol_index.entry(sym_name).or_default().push(loc.clone());
            indexed_from_symtab = true;
        }
    }

    // Fallback: if the archive has no symbol table (or yielded no COFF symbols), inspect each COFF
    // member's symbol table directly in deterministic archive member order.
    if !indexed_from_symtab {
        for loc in &member_order {
            let Some(slice) = checked_member_slice(bytes, loc.offset, loc.size) else {
                continue;
            };
            if let Ok(obj) = parse_coff_bytes(slice, &loc.name, expected_machine) {
                for sym in &obj.symbols {
                    if let InputSymbol::Defined(rec) = sym
                        && (rec.is_external() || rec.is_weak_external())
                        && (rec.is_defined_in_section() || rec.is_common() || rec.is_absolute())
                    {
                        symbol_index
                            .entry(rec.name.clone())
                            .or_default()
                            .push(loc.clone());
                    }
                }
            }
        }
    }

    Ok(LazyArchive {
        path: path.to_path_buf(),
        data: bytes.to_vec(),
        symbol_index,
        extracted: hashbrown::HashSet::new(),
    })
}

fn checked_member_slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

#[cfg(test)]
mod malformed_input_tests {
    use super::*;

    #[test]
    fn checked_member_slice_rejects_overflow_and_truncation() {
        let data = [0u8; 32];
        assert_eq!(
            checked_member_slice(&data, 8, 16).map(<[u8]>::len),
            Some(16)
        );
        assert!(checked_member_slice(&data, u64::MAX, 4).is_none());
        assert!(checked_member_slice(&data, 16, u64::MAX).is_none());
        assert!(checked_member_slice(&data, 20, 16).is_none());
    }

    #[test]
    fn parse_coff_bytes_rejects_truncated_and_wrong_machine() {
        assert!(parse_coff_bytes(&[], "empty.obj", PeMachine::X86_64).is_err());
        assert!(parse_coff_bytes(&[0u8; 10], "short.obj", PeMachine::X86_64).is_err());
        // Valid 20-byte COFF header with mismatched machine (ARM64 vs expected X86_64).
        let mut hdr = [0u8; 20];
        hdr[0..2].copy_from_slice(&pe::IMAGE_FILE_MACHINE_ARM64.0.to_le_bytes());
        assert!(parse_coff_bytes(&hdr, "arm64.obj", PeMachine::X86_64).is_err());
        // Truncated BigObj signature.
        let mut big = [0u8; 56];
        big[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
        big[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert!(parse_coff_bytes(&big, "badbig.obj", PeMachine::X86_64).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::checked_member_slice;

    #[kani::proof]
    fn kani_checked_member_slice_in_bounds() {
        let data = [0u8; 16];
        let offset: u64 = kani::any();
        let size: u64 = kani::any();
        if let Some(slice) = checked_member_slice(&data, offset, size) {
            let end = offset.checked_add(size).unwrap();
            assert!(end <= data.len() as u64);
            assert_eq!(slice.len() as u64, size);
        }
    }
}
