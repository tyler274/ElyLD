//! An elf-specific extension of `super::Args` and parsing implementation to match gnu style
//! linkers.

mod parser;

use super::BSymbolicKind;
use crate::{
    CommonArgs, CopyRelocations, CopyRelocationsDisabledReason, HasCommonArgs as _, Modifiers,
    UnresolvedSymbols, parse_number,
};
use elyld_error::error::{Error, Result};
use elyld_error::{bail, env, error};
use elyld_platform as platform;
use elyld_platform::{Args as _, OrphanHandling, OutputKind, SectionName};
use elyld_scripts::linker_script::SegmentName;
use elyld_util::alignment::Alignment;
use elyld_util::arch::Architecture;
use hashbrown::{HashMap, HashSet};
use indexmap::IndexSet;
use itertools::Itertools;
use object::Endianness;
use parser::{IGNORED_FLAGS, setup_argument_parser};
use std::ffi::CString;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use strum::{EnumMessage as _, IntoEnumIterator as _};

#[derive(Debug)]
pub struct ElfArgs {
    pub common: super::CommonArgs,

    emulation: Emulation,
    emulation_error: Option<Error>,
    pub lib_search_path: Vec<Box<Path>>,
    dynamic_linker: DynamicLinker,
    pub strip: Strip,
    pub merge_sections: bool,
    pub keep_script_markers: bool,
    pub lld_merge_order: bool,
    pub version_script_path: Option<PathBuf>,
    pub should_write_eh_frame_hdr: bool,
    pub wrap: Vec<String>,
    pub rpath: Option<String>,
    pub soname: Option<String>,
    pub exclude_libs: ExcludeLibs,
    pub gc_sections: bool,
    /// Set only by an explicit `--gc-sections`. The default enables GC for ordinary
    /// sections; allocatable merge sections are collected only when this is set, so a
    /// link that did not pass the flag still keeps them the way GNU ld does.
    pub gc_sections_explicit: bool,
    pub icf: IcfMode,
    pub print_icf_sections: bool,
    pub build_id: BuildIdOption,

    // Whether to emit errors if our input objects have undefined symbols that we can't resolve. If
    // not specified, then the behaviour depends on whether we're emitting a shared object or an
    // executable.
    pub no_undefined: Option<bool>,

    pub allow_shlib_undefined: bool,
    pub needs_origin_handling: bool,
    pub needs_nodelete_handling: bool,
    pub copy_relocations: CopyRelocations,
    pub sysroot: Option<Box<Path>>,
    pub undefined: Vec<String>,
    /// `--require-defined`: like `-u`, but the link fails if the symbol is still undefined.
    pub require_defined: Vec<String>,
    pub relro: bool,
    /// `-z now`. GNU ld defaults to lazy binding; `-z lazy` turns this back off.
    pub bind_now: bool,
    /// `-T` / `--script` was given. That replaces the built-in script, including `ENTRY(_start)`.
    pub command_script: bool,
    pub entry: Option<String>,
    /// GNU `-init` / `--init`: address written as `DT_INIT`.
    pub init_symbol: Option<String>,
    /// GNU `-fini` / `--fini`: address written as `DT_FINI`.
    pub fini_symbol: Option<String>,
    pub export_all_dynamic_symbols: bool,
    pub export_list: Vec<String>,
    pub export_list_path: Option<PathBuf>,
    pub auxiliary: Vec<String>,
    pub filter: Vec<String>,
    pub enable_new_dtags: bool,
    pub plugin_path: Option<String>,
    pub plugin_args: Vec<CString>,

    /// Symbol definitions from `--defsym` options. Each entry is (symbol_name, value_or_symbol).
    pub defsym: Vec<(String, String)>,

    /// Section start addresses from `--section-start` options. Maps section name to address.
    pub section_start: HashMap<Vec<u8>, u64>,

    /// Segment start address overrides from `-Ttext`, `-Tdata`, `-Tbss`.
    /// Used to implement `SEGMENT_START("name", default)` per GNU ld behaviour.
    pub ttext: Option<u64>,
    pub tdata: Option<u64>,
    pub tbss: Option<u64>,

    /// Base address for the output binary from --image-base.
    pub image_base: Option<u64>,

    /// If set, GC stats will be written to the specified filename.
    pub write_gc_stats: Option<PathBuf>,

    /// GNU `-Map=FILE`: write a link map to this path.
    pub map_file: Option<PathBuf>,
    /// GNU `-M` / `--print-map`: write a link map to stdout.
    pub print_map: bool,
    /// GNU `-print-output-format` / `--print-output-format`: print the BFD output format name.
    pub print_output_format: bool,

    /// If set, and we're writing GC stats, then ignore any input files that contain any of the
    /// specified substrings.
    pub gc_stats_ignore: Vec<String>,

    pub verbose_gc_stats: bool,

    pub dependency_file: Option<PathBuf>,
    /// `-z execstack` / `-z noexecstack`. Default infers from input `.note.GNU-stack`.
    pub execstack_mode: ExecStackMode,
    /// Set when an input `.note.GNU-stack` has `SHF_EXECINSTR`.
    pub inputs_request_execstack: AtomicBool,
    /// GNU `--error-execstack`. Default on so an inferred executable stack is an error unless
    /// `-z execstack` or `--no-error-execstack` is given.
    pub error_execstack: bool,
    /// GNU `--warn-execstack`.
    pub warn_execstack: bool,
    /// GNU `--{no-,}{warn,error}-rwx-segments` (default: Warn).
    pub rwx_segment_report: RwxSegmentReport,
    /// GNU `-z text` / `-z notext` / `--warn-textrel`.
    pub text_relocation_mode: TextRelocationMode,
    /// GNU `--warn-common`.
    pub warn_common: bool,
    /// GNU `--undefined-version` (default) / `--no-undefined-version`.
    pub allow_undefined_version: bool,
    /// GNU `--sort-common` / `--sort-common=ascending|descending`. Commons are already bucketed
    /// by alignment (GNU descending); the value is stored for compatibility.
    pub sort_common: Option<SortCommonOrder>,
    /// GNU `--nostdlib`. ELF has no built-in library search paths, so this is currently a no-op.
    pub nostdlib: bool,
    /// GNU `--stats`.
    pub print_stats: bool,
    pub got_plt_syms: bool,
    pub b_symbolic: BSymbolicKind,
    pub relax: bool,
    /// Linker optimization level from `-O<level>` (defaults to 1, matching LLD).
    pub opt_level: u8,
    pub should_write_linker_identity: bool,
    pub hash_style: HashStyle,
    pub unresolved_symbols: UnresolvedSymbols,
    pub error_unresolved_symbols: bool,
    pub allow_multiple_definitions: bool,
    pub z_interpose: bool,
    pub z_isa: Option<NonZeroU32>,
    pub z_x86_feature_1_and: u32,
    pub force_bti: bool,
    pub z_stack_size: Option<NonZeroU64>,
    pub z_pack_relative_relocs: bool,
    pub z_mark_plt: bool,
    pub z_nodlopen: bool,
    pub z_initfirst: bool,
    pub z_separate_code: bool,
    pub z_combreloc: bool,
    pub max_page_size: Option<Alignment>,
    pub common_page_size: Option<Alignment>,
    pub trace: bool,
    pub pack_dyn_relocs: PackDynRelocs,
    pub use_android_relr_tags: bool,
    pub discard_sframe: bool,

    pub should_output_executable: bool,
    pub should_output_partial_object: bool,
    /// GNU `-d` / `FORCE_COMMON_ALLOCATION`: allocate commons even for `-r`.
    force_common_allocation: std::sync::atomic::AtomicBool,
    /// GNU `--no-define-common` / `INHIBIT_COMMON_ALLOCATION`: leave commons as
    /// `SHN_COMMON` even for a final link.
    inhibit_common_allocation: std::sync::atomic::AtomicBool,
    /// GNU `--force-group-allocation` / `FORCE_GROUP_ALLOCATION`: dissolve section groups on `-r`.
    force_group_allocation: std::sync::atomic::AtomicBool,
    pub emit_relocs: bool,
    pub discard_none: bool,
    pub discard_all: bool,

    pub nmagic: bool,
    pub rosegment: bool,
    pub gdb_index: bool,

    pub rpath_set: IndexSet<String>,

    pub experimental_sframe: bool,

    pub debug_compression_kind: Option<CompressionKind>,
    pub sort_section: Option<SortSectionMode>,
    pub output_format_endian: Option<Endianness>,
    pub orphan_handling: OrphanHandling,

    pub only_keep_debug_requested: bool,
    pub strip_requested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IcfMode {
    #[default]
    None,
    All,
    // TODO: `--icf=safe`
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortSectionMode {
    Name,
    Alignment,
}

/// GNU `-z execstack` / `-z noexecstack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecStackMode {
    /// Infer from input `.note.GNU-stack` sections.
    #[default]
    Infer,
    /// `-z execstack`
    ForceYes,
    /// `-z noexecstack`
    ForceNo,
}

/// GNU `--sort-common[=ascending|descending]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortCommonOrder {
    Ascending,
    Descending,
}

#[derive(Debug)]
pub enum Strip {
    Nothing,
    Debug,
    All,
    Retain(HashSet<Vec<u8>>),
    OnlyKeepDebug,
}

#[derive(Debug)]
pub enum BuildIdOption {
    None,
    Fast,
    Hex(Vec<u8>),
    Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashStyle {
    Gnu,
    Sysv,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExcludeLibs {
    None,
    All,
    Some(HashSet<Box<str>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackDynRelocs {
    None,
    Android,
    AndroidRelr,
    Relr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwxSegmentReport {
    Off,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextRelocationMode {
    Ignore,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    Zlib,
    Zstd,
}

impl ExcludeLibs {
    pub fn should_exclude(&self, lib_path: &[u8]) -> bool {
        match self {
            ExcludeLibs::None => false,
            ExcludeLibs::All => true,
            ExcludeLibs::Some(libs) => {
                let lib_path_str = String::from_utf8_lossy(lib_path);
                let lib_name = lib_path_str.rsplit('/').next().unwrap_or(&lib_path_str);

                libs.contains(lib_name)
            }
        }
    }
}

impl HashStyle {
    pub const fn includes_gnu(self) -> bool {
        matches!(self, HashStyle::Gnu | HashStyle::Both)
    }

    pub const fn includes_sysv(self) -> bool {
        matches!(self, HashStyle::Sysv | HashStyle::Both)
    }
}

#[derive(Debug, Default)]
enum DynamicLinker {
    #[default]
    EmulationDefault,
    Omit,
    Explicit(Box<Path>),
}

#[derive(Debug, Clone, Copy, strum::EnumIter, strum::EnumMessage, strum::EnumString)]
enum Emulation {
    #[strum(serialize = "elf_x86_64", message = "x86-64 ELF target")]
    ElfX86_64,
    #[strum(serialize = "elf_x86_64_sol2", message = "x86-64 ELF target (Solaris)")]
    ElfX86_64Sol2,
    #[strum(serialize = "elf_i386", message = "i386 ELF target")]
    ElfI386,
    #[strum(
        serialize = "aarch64elf",
        serialize = "aarch64linux",
        message = "AArch64 ELF target"
    )]
    AArch64,
    #[strum(serialize = "elf64lriscv", message = "RISC-V 64-bit ELF target")]
    RiscV64,
    #[strum(serialize = "elf32lriscv", message = "RISC-V 32-bit ELF target")]
    RiscV32,
    #[strum(serialize = "elf64loongarch", message = "LoongArch 64-bit ELF target")]
    LoongArch64,
    #[strum(serialize = "elf64lppc", message = "PowerPC64 LE ELF target")]
    Ppc64,
    #[strum(disabled)]
    Unsupported,
}

impl Emulation {
    fn architecture(self) -> Architecture {
        match self {
            Emulation::ElfX86_64 | Emulation::ElfX86_64Sol2 => Architecture::X86_64,
            Emulation::ElfI386 => Architecture::X86,
            Emulation::AArch64 => Architecture::AArch64,
            Emulation::RiscV64 => Architecture::RiscV64,
            Emulation::RiscV32 => Architecture::RiscV32,
            Emulation::LoongArch64 => Architecture::LoongArch64,
            Emulation::Ppc64 => Architecture::Ppc64,
            Emulation::Unsupported => Architecture::Unsupported,
        }
    }

    fn default_dynamic_linker(self) -> Option<&'static Path> {
        match self {
            Emulation::ElfX86_64Sol2 => Some(Path::new("/lib/amd64/ld.so.1")),
            _ => None,
        }
    }

    fn bfd_output_format(self) -> &'static str {
        match self {
            Emulation::ElfX86_64 => "elf64-x86-64",
            Emulation::ElfX86_64Sol2 => "elf64-x86-64-sol2",
            Emulation::ElfI386 => "elf32-i386",
            Emulation::AArch64 => "elf64-littleaarch64",
            Emulation::RiscV64 => "elf64-littleriscv",
            Emulation::RiscV32 => "elf32-littleriscv",
            Emulation::LoongArch64 => "elf64-loongarch",
            Emulation::Ppc64 => "elf64-powerpcle",
            Emulation::Unsupported => "unknown",
        }
    }
}

impl ElfArgs {
    pub fn should_share_strtab_suffixes(&self) -> bool {
        self.opt_level >= 2
    }

    pub fn output_format(&self) -> &'static str {
        self.emulation.bfd_output_format()
    }
}

impl Default for ElfArgs {
    fn default() -> Self {
        Self {
            common: CommonArgs::default(),

            emulation: default_emulation(),
            emulation_error: None,

            lib_search_path: Vec::new(),
            should_output_executable: true,
            should_output_partial_object: false,
            force_common_allocation: std::sync::atomic::AtomicBool::new(false),
            inhibit_common_allocation: std::sync::atomic::AtomicBool::new(false),
            force_group_allocation: std::sync::atomic::AtomicBool::new(false),
            emit_relocs: false,
            discard_none: false,
            discard_all: false,
            dynamic_linker: DynamicLinker::default(),
            strip: Strip::Nothing,
            // Default to --no-gc-sections, matching GNU ld, LLD, and mold. Linkers that GC
            // unreferenced sections by default break links without explicit KEEP() rules (such as
            // Linux's arch/x86/boot/compressed/vmlinux .rodata.kernel_info).
            gc_sections: false,
            gc_sections_explicit: false,
            icf: IcfMode::None,
            print_icf_sections: false,
            merge_sections: true,
            keep_script_markers: false,
            lld_merge_order: false,
            copy_relocations: CopyRelocations::Allowed,
            version_script_path: None,
            should_write_eh_frame_hdr: false,
            write_gc_stats: None,
            map_file: None,
            print_map: false,
            print_output_format: false,
            wrap: Vec::new(),
            gc_stats_ignore: Vec::new(),
            verbose_gc_stats: false,
            rpath: None,
            soname: None,
            enable_new_dtags: true,
            execstack_mode: ExecStackMode::Infer,
            inputs_request_execstack: AtomicBool::new(false),
            error_execstack: true,
            warn_execstack: false,
            rwx_segment_report: RwxSegmentReport::Warn,
            text_relocation_mode: TextRelocationMode::Ignore,
            warn_common: false,
            allow_undefined_version: true,
            sort_common: None,
            nostdlib: false,
            print_stats: false,
            needs_origin_handling: false,
            needs_nodelete_handling: false,
            should_write_linker_identity: true,
            build_id: BuildIdOption::None,
            exclude_libs: ExcludeLibs::None,
            no_undefined: None,
            allow_shlib_undefined: false,
            sysroot: None,
            dependency_file: None,
            undefined: Vec::new(),
            require_defined: Vec::new(),
            relro: true,
            bind_now: false,
            command_script: false,
            entry: None,
            init_symbol: None,
            fini_symbol: None,
            b_symbolic: BSymbolicKind::None,
            export_all_dynamic_symbols: false,
            export_list: Vec::new(),
            export_list_path: None,
            defsym: Vec::new(),
            section_start: HashMap::new(),
            ttext: None,
            image_base: None,
            tdata: None,
            tbss: None,
            got_plt_syms: false,
            relax: true,
            opt_level: 1,
            hash_style: HashStyle::Both,
            trace: false,
            pack_dyn_relocs: PackDynRelocs::None,
            use_android_relr_tags: false,
            discard_sframe: false,

            nmagic: false,
            rosegment: true,

            unresolved_symbols: UnresolvedSymbols::ReportAll,
            error_unresolved_symbols: true,
            allow_multiple_definitions: false,
            z_interpose: false,
            z_stack_size: None,
            z_isa: None,
            z_x86_feature_1_and: 0,
            z_pack_relative_relocs: false,
            z_mark_plt: false,
            z_nodlopen: false,
            z_initfirst: false,
            z_separate_code: false,
            z_combreloc: true,
            force_bti: false,
            max_page_size: None,
            common_page_size: None,
            auxiliary: Vec::new(),
            filter: Vec::new(),
            rpath_set: Default::default(),
            plugin_path: None,
            plugin_args: Vec::new(),

            experimental_sframe: false,
            debug_compression_kind: None,
            sort_section: None,
            gdb_index: false,
            output_format_endian: None,
            orphan_handling: OrphanHandling::Place,
            only_keep_debug_requested: false,
            strip_requested: false,
        }
    }
}

const fn default_emulation() -> Emulation {
    // We default to targeting the architecture that we're running on. We don't support running on
    // architectures that we can't target.
    #[cfg(target_arch = "x86_64")]
    {
        return Emulation::ElfX86_64;
    }
    #[cfg(target_arch = "x86")]
    {
        return Emulation::ElfI386;
    }
    #[cfg(target_arch = "aarch64")]
    {
        return Emulation::AArch64;
    }
    #[cfg(target_arch = "riscv64")]
    {
        return Emulation::RiscV64;
    }
    #[cfg(target_arch = "riscv32")]
    {
        return Emulation::RiscV32;
    }
    #[cfg(target_arch = "loongarch64")]
    {
        return Emulation::LoongArch64;
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        return Emulation::Ppc64;
    }

    #[allow(unreachable_code)]
    Emulation::Unsupported
}

pub const LDEMULATION_ENV: &str = "LDEMULATION";

impl ElfArgs {
    pub fn new() -> Result<Self> {
        let mut args = Self {
            common: CommonArgs::from_env()?,
            ..Default::default()
        };

        if let Ok(value) = env::var(LDEMULATION_ENV) {
            args.set_emulation_str(&value, LDEMULATION_ENV);
        }

        Ok(args)
    }

    pub fn force_group_allocation(&self) -> bool {
        self.force_group_allocation
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_emulation_str(&mut self, value: &str, source: &'static str) {
        match value.parse() {
            Ok(emulation) => self.set_emulation(emulation),
            Err(_) => {
                self.emulation_error = Some(error!(
                    "Emulation '{value}' is not yet supported (from {source})"
                ));
            }
        }
    }

    fn set_emulation(&mut self, emulation: Emulation) {
        self.emulation = emulation;
        self.emulation_error = None;
    }

    pub fn is_relr_enabled(&self) -> bool {
        self.z_pack_relative_relocs
            || self.pack_dyn_relocs == PackDynRelocs::Relr
            || self.pack_dyn_relocs == PackDynRelocs::AndroidRelr
    }

    pub fn is_plt_marking_enabled(&self) -> bool {
        self.z_mark_plt && self.architecture() == Architecture::X86_64
    }

    pub fn architecture(&self) -> Architecture {
        self.emulation.architecture()
    }

    pub fn only_keep_debug(&self) -> bool {
        !self.should_output_partial_object() && matches!(self.strip, Strip::OnlyKeepDebug)
    }

    pub fn set_architecture(&mut self, architecture: Architecture) {
        self.set_emulation(match architecture {
            Architecture::X86_64 => Emulation::ElfX86_64,
            Architecture::X86 => Emulation::ElfI386,
            Architecture::AArch64 => Emulation::AArch64,
            Architecture::RiscV64 => Emulation::RiscV64,
            Architecture::RiscV32 => Emulation::RiscV32,
            Architecture::LoongArch64 => Emulation::LoongArch64,
            Architecture::Ppc64 => Emulation::Ppc64,
            Architecture::Unsupported => Emulation::Unsupported,
        });
    }
}

fn emulations() -> impl Iterator<Item = (Emulation, &'static str)> {
    Emulation::iter().flat_map(|emulation| {
        emulation
            .get_serializations()
            .iter()
            .map(move |&name| (emulation, name))
    })
}

pub fn supported_emulations() -> String {
    emulations().map(|(_, name)| name).join(" ")
}

// Parse the supplied input arguments, which should not include the program name.
pub fn parse<S: AsRef<str>, I: Iterator<Item = S>>(args: &mut ElfArgs, mut input: I) -> Result {
    let mut modifier_stack = vec![Modifiers::default()];

    let arg_parser = setup_argument_parser();
    while let Some(arg) = input.next() {
        let arg = arg.as_ref();

        arg_parser.handle_argument(args, &mut modifier_stack, arg, &mut input)?;
    }

    if let Some(error) = args.emulation_error.take() {
        return Err(error);
    }

    // Copy relocations are only permitted when building executables.
    if !args.should_output_executable {
        args.copy_relocations =
            CopyRelocations::Disallowed(CopyRelocationsDisabledReason::SharedObject);
    }

    if !args.rpath_set.is_empty() {
        args.rpath = Some(std::mem::take(&mut args.rpath_set).into_iter().join(":"));
    }

    if args.only_keep_debug_requested
        && args.strip_requested
        && !args.should_output_partial_object()
    {
        bail!("--only-keep-debug is mutually exclusive with --strip-debug and --strip-all");
    }

    if args.only_keep_debug_requested
        && matches!(args.build_id, BuildIdOption::Fast | BuildIdOption::Uuid)
    {
        bail!(
            "--only-keep-debug with --build-id=fast or --build-id=uuid would produce a \
             build-id that differs from the stripped binary. Use --build-id=none or \
             --build-id=0x<hex> to specify a matching build-id explicitly."
        );
    }

    args.common.report_unrecognized()?;

    if args.z_mark_plt && args.architecture() != Architecture::X86_64 {
        args.warning("-z mark-plt ignored");
    }

    if !args.auxiliary.is_empty() && args.should_output_executable {
        bail!("-f may not be used without -shared");
    }

    if !args.filter.is_empty() && args.should_output_executable {
        bail!("-F may not be used without -shared");
    }

    if args
        .inhibit_common_allocation
        .load(std::sync::atomic::Ordering::Relaxed)
        && args.should_output_executable
    {
        bail!("--no-define-common may not be used without -shared");
    }

    if args.pack_dyn_relocs == PackDynRelocs::Android
        || args.pack_dyn_relocs == PackDynRelocs::AndroidRelr
    {
        args.warn_unsupported("--pack-dyn-relocs=android")?;
    }

    if args.nmagic {
        // GNU_RELRO requires segments to start on page boundaries and cover an entire page
        args.relro = false;
        if args.max_page_size.is_some() {
            args.warning("-z max-page-size is incompatible with --nmagic");
        }
        args.common_mut()
            .inputs
            .iter_mut()
            .for_each(|input| input.modifiers.allow_shared = false);
    }

    if !args.experimental_sframe {
        args.discard_sframe = true;
    }

    Ok(())
}

impl crate::HasCommonArgs for ElfArgs {
    fn common(&self) -> &crate::CommonArgs {
        &self.common
    }

    fn common_mut(&mut self) -> &mut crate::CommonArgs {
        &mut self.common
    }
}

impl platform::Args for ElfArgs {
    fn parse<S, I>(&mut self, input: I) -> Result
    where
        S: AsRef<str>,
        I: Iterator<Item = S>,
    {
        parse(self, input)
    }

    crate::impl_platform_args_from_common!();

    fn gc_stats_output_file(&self) -> Option<&Path> {
        self.write_gc_stats.as_deref()
    }

    fn gc_stats_ignore(&self) -> &[String] {
        &self.gc_stats_ignore
    }

    fn verbose_gc_stats(&self) -> bool {
        self.verbose_gc_stats
    }

    fn map_file(&self) -> Option<&Path> {
        self.map_file.as_deref()
    }

    fn print_map(&self) -> bool {
        self.print_map
    }

    fn warn_common(&self) -> bool {
        self.warn_common
    }

    fn warn_rwx_segments(&self) -> bool {
        self.rwx_segment_report != RwxSegmentReport::Off
    }

    fn warn_execstack(&self) -> bool {
        self.warn_execstack
    }

    fn output_has_execstack(&self) -> bool {
        match self.execstack_mode {
            ExecStackMode::ForceYes => true,
            ExecStackMode::ForceNo => false,
            ExecStackMode::Infer => self.inputs_request_execstack.load(Ordering::Relaxed),
        }
    }

    fn note_executable_stack_request(&self) {
        self.inputs_request_execstack.store(true, Ordering::Relaxed);
    }

    fn error_on_inferred_execstack(&self) -> bool {
        self.error_execstack && matches!(self.execstack_mode, ExecStackMode::Infer)
    }

    fn allow_undefined_version(&self) -> bool {
        self.allow_undefined_version
    }

    fn print_stats(&self) -> bool {
        self.print_stats
    }

    fn rosegment(&self) -> bool {
        self.rosegment
    }

    fn separate_code(&self) -> bool {
        self.z_separate_code && self.rosegment && !self.nmagic
    }

    fn image_base(&self) -> Option<u64> {
        self.image_base
    }

    // TODO: Some linkers like ld and mold cleanup debug symbols when linking with -r. For now, we
    // ignore --strip-all and --strip-debug in partial link mode.
    fn should_strip_debug(&self) -> bool {
        !self.should_output_partial_object() && matches!(self.strip, Strip::All | Strip::Debug)
    }

    fn should_strip_all(&self) -> bool {
        !self.should_output_partial_object()
            && !self.emit_relocs
            && matches!(self.strip, Strip::All)
    }

    fn should_strip_symbol_named(&self, name: &[u8]) -> bool {
        let Strip::Retain(retain) = &self.strip else {
            return false;
        };
        !retain.contains(name)
    }

    fn force_undefined_symbol_names(&self) -> &[String] {
        &self.undefined
    }

    fn require_defined_symbol_names(&self) -> &[String] {
        &self.require_defined
    }

    fn lib_search_path(&self) -> &[Box<Path>] {
        &self.lib_search_path
    }

    fn sysroot(&self) -> Option<&Path> {
        self.sysroot.as_deref()
    }

    fn should_gc_sections(&self) -> bool {
        self.gc_sections && !self.common.incremental
    }

    fn gc_unreferenced_merge_sections(&self) -> bool {
        self.gc_sections_explicit && !self.common.incremental
    }

    fn orphan_handling(&self) -> OrphanHandling {
        self.orphan_handling
    }

    fn should_merge_sections(&self) -> bool {
        self.merge_sections
    }

    fn force_export_symbol_names(&self) -> &[String] {
        &self.export_list
    }

    fn symbol_names_to_wrap(&self) -> &[String] {
        &self.wrap
    }

    fn entry_point<'a>(
        &'a self,
        linker_script_entry: Option<&'a [u8]>,
    ) -> platform::EntryPoint<'a> {
        // The --entry flag is used first, falling back to what the linker script says, or otherwise
        // defaults to `_start`.
        if let Some(entry) = self.entry.as_deref() {
            return parse_number(entry).map_or_else(
                |_| platform::EntryPoint::Symbol(entry.as_bytes()),
                platform::EntryPoint::Address,
            );
        }
        platform::EntryPoint::Symbol(linker_script_entry.unwrap_or(b"_start"))
    }

    fn has_user_entry(&self) -> bool {
        self.entry.is_some()
    }

    fn lld_merge_order(&self) -> bool {
        self.lld_merge_order
    }

    fn keep_script_markers(&self) -> bool {
        self.keep_script_markers
    }

    fn command_line_script(&self) -> bool {
        self.command_script
    }

    fn dt_init_symbol_name(&self) -> Option<&[u8]> {
        self.init_symbol.as_deref().map(str::as_bytes)
    }

    fn dt_fini_symbol_name(&self) -> Option<&[u8]> {
        self.fini_symbol.as_deref().map(str::as_bytes)
    }

    fn has_explicit_section_start(&self, section_name: SectionName) -> bool {
        self.section_start.contains_key(section_name.bytes())
    }

    fn start_address_for_section(&self, section_name: SectionName) -> Option<u64> {
        // --section-start takes precedence over -Ttext/-Tdata/-Tbss.
        if let Some(&addr) = self.section_start.get(section_name.bytes()) {
            return Some(addr);
        }
        match section_name.bytes() {
            b".text" => self.ttext,
            b".data" => self.tdata,
            b".bss" => self.tbss,
            _ => None,
        }
    }

    fn segment_start_override(&self, name: SegmentName) -> Option<u64> {
        match name {
            SegmentName::Text => self.ttext.or(self.image_base),
            SegmentName::Data => self.tdata,
            SegmentName::Bss => self.tbss,
            SegmentName::Rodata | SegmentName::Other => None,
        }
    }

    fn version_script_path(&self) -> Option<&Path> {
        self.version_script_path.as_deref()
    }

    fn export_list_path(&self) -> Option<&Path> {
        self.export_list_path.as_deref()
    }

    fn defsym(&self) -> &[(String, String)] {
        &self.defsym
    }

    fn should_relax(&self) -> bool {
        self.relax
    }

    fn sort_sections_by_name(&self) -> bool {
        self.sort_section == Some(SortSectionMode::Name)
    }

    fn sort_sections_by_alignment(&self) -> bool {
        self.sort_section == Some(SortSectionMode::Alignment)
    }

    fn should_emit_got_plt_syms(&self) -> bool {
        self.got_plt_syms && !self.should_strip_all()
    }

    fn copy_relocations_enabled(&self) -> crate::CopyRelocations {
        self.copy_relocations
    }

    fn should_error_on_unresolved_symbols(&self) -> bool {
        self.error_unresolved_symbols
    }

    fn should_write_linker_identity(&self) -> bool {
        self.should_write_linker_identity
    }

    fn dynamic_linker(&self) -> Option<&Path> {
        match &self.dynamic_linker {
            DynamicLinker::EmulationDefault => self.emulation.default_dynamic_linker(),
            DynamicLinker::Omit => None,
            DynamicLinker::Explicit(path) => Some(path),
        }
    }

    fn should_allow_object_undefined(&self, output_kind: OutputKind) -> bool {
        !self.no_undefined.unwrap_or(output_kind.is_executable())
    }

    fn allow_multiple_definitions(&self) -> bool {
        self.allow_multiple_definitions
    }

    fn stack_size_override(&self) -> Option<NonZeroU64> {
        self.z_stack_size
    }

    fn unresolved_symbols_behaviour(&self) -> crate::UnresolvedSymbols {
        self.unresolved_symbols
    }

    fn is_ignored_flag(&self, flag: &str) -> bool {
        IGNORED_FLAGS.contains(&flag)
    }

    fn has_linker_plugin(&self) -> bool {
        self.plugin_path.is_some()
    }

    fn should_export_all_dynamic_symbols(&self) -> bool {
        self.export_all_dynamic_symbols
    }

    fn should_export_dynamic(&self, lib_name: &[u8]) -> bool {
        !self.exclude_libs.should_exclude(lib_name)
    }

    fn shared_object_definitions_are_interposable(&self) -> bool {
        // `-Bsymbolic-functions` still leaves non-function definitions
        // (script assignments included) interposable.
        matches!(
            self.b_symbolic,
            BSymbolicKind::None | BSymbolicKind::Functions
        )
    }

    fn loadable_segment_alignment(&self) -> Alignment {
        if self.nmagic {
            return Alignment { exponent: 0 };
        }

        if let Some(max_page_size) = self.max_page_size {
            return max_page_size;
        }

        match self.architecture() {
            Architecture::X86_64 => Alignment { exponent: 12 },
            Architecture::X86 => Alignment { exponent: 12 },
            Architecture::AArch64 => Alignment { exponent: 16 },
            Architecture::RiscV64 => Alignment { exponent: 12 },
            Architecture::RiscV32 => Alignment { exponent: 12 },
            Architecture::LoongArch64 => Alignment { exponent: 16 },
            Architecture::Ppc64 => Alignment { exponent: 16 },
            Architecture::Unsupported => unreachable!(),
        }
    }

    fn common_page_size(&self) -> u64 {
        let max = self.loadable_segment_alignment().value();
        let common = self.common_page_size.map_or(0x1000, Alignment::value);
        common.min(max)
    }

    fn relro(&self) -> bool {
        self.relro
    }

    fn dependency_file(&self) -> Option<&Path> {
        self.dependency_file.as_deref()
    }

    fn should_write_trace_file(&self) -> bool {
        self.trace
    }

    fn should_output_executable(&self) -> bool {
        self.should_output_executable
    }

    fn should_output_partial_object(&self) -> bool {
        self.should_output_partial_object
    }

    fn apply_force_common_allocation(&self) {
        self.force_common_allocation
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn apply_inhibit_common_allocation(&self) {
        self.inhibit_common_allocation
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn apply_force_group_allocation(&self) {
        self.force_group_allocation
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn should_allocate_common_symbols(&self) -> bool {
        if self
            .inhibit_common_allocation
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return false;
        }
        !self.should_output_partial_object()
            || self
                .force_common_allocation
                .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn emit_relocs(&self) -> bool {
        self.emit_relocs
    }

    fn discard_none(&self) -> bool {
        self.discard_none
    }

    fn discard_all(&self) -> bool {
        self.discard_all || matches!(self.strip, Strip::Retain(_))
    }

    fn should_write_gdb_index(&self) -> bool {
        self.gdb_index && !self.should_strip_debug() && !self.should_output_partial_object()
    }

    fn architecture(&self) -> Architecture {
        ElfArgs::architecture(self)
    }

    fn output_format_endian(&self) -> Option<Endianness> {
        self.output_format_endian
    }
}

#[cfg(test)]
mod tests {
    use super::ElfArgs;
    use super::parser::SILENTLY_IGNORED_FLAGS;
    use crate::{InputSpec, VersionMode};
    use elyld_platform::Args as _;
    use itertools::Itertools;
    use std::fs::File;
    use std::io::{BufWriter, Write};
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use tempfile::NamedTempFile;

    const INPUT1: &[&str] = &[
        "-pie",
        "-z",
        "relro",
        "-zrelro",
        "-hash-style=gnu",
        "--hash-style=gnu",
        "-build-id",
        "--build-id",
        "--eh-frame-hdr",
        "-m",
        "elf_x86_64",
        "-dynamic-linker",
        "/lib64/ld-linux-x86-64.so.2",
        "-o/tmp/a.out",
        "-o",
        "/build/target/debug/deps/c1-a212b73b12b6d123",
        "/lib/x86_64-linux-gnu/Scrt1.o",
        "/lib/x86_64-linux-gnu/crti.o",
        "/usr/bin/../lib/gcc/x86_64-linux-gnu/12/crtbeginS.o",
        "-L/build/target/debug/deps",
        "-L/tool/lib/rustlib/x86_64/lib",
        "-L/tool/lib/rustlib/x86_64/lib",
        "-L/usr/bin/../lib/gcc/x86_64-linux-gnu/12",
        "-L/usr/bin/../lib/gcc/x86_64-linux-gnu/12/../../../../lib64",
        "-L/lib/x86_64-linux-gnu",
        "-L/lib/../lib64",
        "-L/usr/lib/x86_64-linux-gnu",
        "-L/usr/lib/../lib64",
        "-L",
        "/lib",
        "-L/usr/lib",
        "/tmp/rustcDcR20O/symbols.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.1.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.2.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.3.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.4.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.5.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.6.rcgu.o",
        "/build/target/debug/deps/c1-a212b73b12b6d123.7.rcgu.o",
        "--as-needed",
        "-as-needed",
        "-Bstatic",
        "/tool/lib/rustlib/x86_64/lib/libstd-6498d8891e016dca.rlib",
        "/tool/lib/rustlib/x86_64/lib/libpanic_unwind-3debdee1a9058d84.rlib",
        "/tool/lib/rustlib/x86_64/lib/libobject-8339c5bd5cbc92bf.rlib",
        "/tool/lib/rustlib/x86_64/lib/libmemchr-160ebcebb54c11ba.rlib",
        "/tool/lib/rustlib/x86_64/lib/libaddr2line-95c75789f1b65e37.rlib",
        "/tool/lib/rustlib/x86_64/lib/libgimli-7e8094f2d6258832.rlib",
        "/tool/lib/rustlib/x86_64/lib/librustc_demangle-bac9783ef1b45db0.rlib",
        "/tool/lib/rustlib/x86_64/lib/libstd_detect-a1cd87df2f2d8e76.rlib",
        "/tool/lib/rustlib/x86_64/lib/libhashbrown-7fd06d468d7dba16.rlib",
        "/tool/lib/rustlib/x86_64/lib/librustc_std_workspace_alloc-5ac19487656e05bf.rlib",
        "/tool/lib/rustlib/x86_64/lib/libminiz_oxide-c7c35d32cf825c11.rlib",
        "/tool/lib/rustlib/x86_64/lib/libadler-c523f1571362e70b.rlib",
        "/tool/lib/rustlib/x86_64/lib/libunwind-85f17c92b770a911.rlib",
        "/tool/lib/rustlib/x86_64/lib/libcfg_if-598d3ba148dadcea.rlib",
        "/tool/lib/rustlib/x86_64/lib/liblibc-a58ec2dab545caa4.rlib",
        "/tool/lib/rustlib/x86_64/lib/liballoc-f9dda8cca149f0fc.rlib",
        "/tool/lib/rustlib/x86_64/lib/librustc_std_workspace_core-7ba4c315dd7a3503.rlib",
        "/tool/lib/rustlib/x86_64/lib/libcore-5ac2993e19124966.rlib",
        "/tool/lib/rustlib/x86_64/lib/libcompiler_builtins-df2fb7f50dec519a.rlib",
        "-Bdynamic",
        "-lgcc_s",
        "-lutil",
        "-lrt",
        "-lpthread",
        "-lm",
        "-ldl",
        "-lc",
        "--eh-frame-hdr",
        "-z",
        "noexecstack",
        "-znoexecstack",
        "--gc-sections",
        "-z",
        "relro",
        "-z",
        "now",
        "-z",
        "lazy",
        "-soname=fpp",
        "-soname",
        "bar",
        "/usr/bin/../lib/gcc/x86_64-linux-gnu/12/crtendS.o",
        "/lib/x86_64-linux-gnu/crtn.o",
        "--version-script",
        "a.ver",
        "--no-threads",
        "--no-add-needed",
        "--no-copy-dt-needed-entries",
        "--discard-locals",
        "--use-android-relr-tags",
        "--pack-dyn-relocs=relr",
        "-X",
        "-EL",
        "-O",
        "1",
        "-O3",
        "-v",
        "--sysroot=/usr/aarch64-linux-gnu",
        "--demangle",
        "--no-demangle",
        "-l:lib85caec4suo0pxg06jm2ma7b0o.so",
        "-rpath",
        "foo/",
        "-rpath=bar/",
        "-Rbaz",
        "-R",
        "somewhere",
        // Adding the same rpath multiple times should not create duplicates
        "-rpath",
        "foo/",
        "-x",
        "--discard-all",
        "--dependency-file=deps.d",
        "--sort-section=alignment",
        "--orphan-handling=error",
    ];

    const FILE_OPTIONS: &[&str] = &["-pie"];

    const INLINE_OPTIONS: &[&str] = &["-L", "/lib"];

    fn write_options_to_file(file: &File, options: &[&str]) {
        let mut writer = BufWriter::new(file);
        for option in options {
            writeln!(writer, "{option}").expect("Failed to write to temporary file");
        }
    }

    #[track_caller]
    fn assert_contains(c: &[Box<Path>], v: &str) {
        assert!(c.iter().any(|p| p.as_ref() == Path::new(v)));
    }

    fn input1_assertions(args: &ElfArgs) {
        assert_eq!(
            args.common
                .inputs
                .iter()
                .filter_map(|i| match &i.spec {
                    InputSpec::File(_) | InputSpec::Search(_) | InputSpec::Framework(_) => None,
                    InputSpec::Lib(lib_name) => Some(lib_name.as_ref()),
                })
                .collect_vec(),
            &["gcc_s", "util", "rt", "pthread", "m", "dl", "c"]
        );
        assert_contains(&args.lib_search_path, "/lib");
        assert_contains(&args.lib_search_path, "/usr/lib");
        assert!(!args.common.inputs.iter().any(|i| match &i.spec {
            InputSpec::File(f) => f.as_ref() == Path::new("/usr/bin/ld"),
            InputSpec::Lib(_) | InputSpec::Search(_) | InputSpec::Framework(_) => false,
        }));
        assert_eq!(
            args.version_script_path,
            Some(PathBuf::from_str("a.ver").unwrap())
        );
        assert_eq!(args.soname, Some("bar".to_owned()));
        assert_eq!(args.common.num_threads, Some(NonZeroUsize::new(1).unwrap()));
        assert_eq!(args.common.version_mode, VersionMode::Verbose);
        assert_eq!(
            args.sysroot,
            Some(Box::from(Path::new("/usr/aarch64-linux-gnu")))
        );
        assert!(args.common.inputs.iter().any(|i| match &i.spec {
            InputSpec::File(_) | InputSpec::Lib(_) | InputSpec::Framework(_) => false,
            InputSpec::Search(lib) => lib.as_ref() == "lib85caec4suo0pxg06jm2ma7b0o.so",
        }));
        assert_eq!(args.rpath.as_deref(), Some("foo/:bar/:baz:somewhere"));
        assert_eq!(
            args.dependency_file,
            Some(PathBuf::from_str("deps.d").unwrap())
        );
    }

    fn inline_and_file_options_assertions(args: &ElfArgs) {
        assert_contains(&args.lib_search_path, "/lib");
    }

    #[test]
    fn test_parse_inline_only_options() {
        let mut args = ElfArgs::new().unwrap();
        args.parse(INPUT1.iter()).unwrap();
        input1_assertions(&args);
    }

    #[test]
    #[cfg_attr(target_os = "wasi", ignore = "wasi doesn't have a temp dir")]
    fn test_parse_file_only_options() {
        // Create a temporary file containing the same options (one per line) as INPUT1
        let file = NamedTempFile::new().expect("Could not create temp file");
        write_options_to_file(file.as_file(), INPUT1);

        // pass the name of the file where options are as the only inline option "@filename"
        let inline_options = [format!("@{}", file.path().to_str().unwrap())];
        let mut args = ElfArgs::new().unwrap();
        args.parse(inline_options.iter()).unwrap();
        input1_assertions(&args);
    }

    #[test]
    #[cfg_attr(target_os = "wasi", ignore = "wasi doesn't have a temp dir")]
    fn test_parse_mixed_file_and_inline_options() {
        // Create a temporary file containing some options
        let file = NamedTempFile::new().expect("Could not create temp file");
        write_options_to_file(file.as_file(), FILE_OPTIONS);

        // create an inline option referring to "@filename"
        let file_option = format!("@{}", file.path().to_str().unwrap());
        // start with the set of inline options
        let mut inline_options = INLINE_OPTIONS.to_vec();
        // and extend with the "@filename" option
        inline_options.push(&file_option);

        // confirm that this works and the resulting set of options is correct
        let mut args = ElfArgs::new().unwrap();
        args.parse(inline_options.iter()).unwrap();
        inline_and_file_options_assertions(&args);
    }

    #[test]
    #[cfg_attr(target_os = "wasi", ignore = "wasi doesn't have a temp dir")]
    fn test_parse_overlapping_file_and_inline_options() {
        // Create a set of file options that has a duplicate of an inline option
        let mut file_options = FILE_OPTIONS.to_vec();
        file_options.append(&mut INLINE_OPTIONS.to_vec());
        // and save them to a file
        let file = NamedTempFile::new().expect("Could not create temp file");
        write_options_to_file(file.as_file(), &file_options);

        // pass the name of the file where options are, as an inline option "@filename"
        let file_option = format!("@{}", file.path().to_str().unwrap());
        // start with the set of inline options
        let mut inline_options = INLINE_OPTIONS.to_vec();
        // and extend with the "@filename" option
        inline_options.push(&file_option);

        // confirm that this works and the resulting set of options is correct
        let mut args = ElfArgs::new().unwrap();
        args.parse(inline_options.iter()).unwrap();
        inline_and_file_options_assertions(&args);
    }

    #[test]
    #[cfg_attr(target_os = "wasi", ignore = "wasi doesn't have a temp dir")]
    fn test_parse_recursive_file_option() {
        // Create a temporary file containing a @file option
        let file1 = NamedTempFile::new().expect("Could not create temp file");
        let file2 = NamedTempFile::new().expect("Could not create temp file");
        let file_option = format!("@{}", file2.path().to_str().unwrap());
        write_options_to_file(file1.as_file(), &[&file_option]);
        write_options_to_file(file2.as_file(), INPUT1);

        // pass the name of the file where options are, as an inline option "@filename"
        let inline_options = [format!("@{}", file1.path().to_str().unwrap())];

        // confirm that this works and the resulting set of options is correct
        let mut args = ElfArgs::new().unwrap();
        args.parse(inline_options.iter())
            .expect("Recursive @file options should parse correctly but be ignored");
        input1_assertions(&args);
    }

    #[test]
    fn test_arguments_from_string() {
        use crate::arguments_from_string;

        assert_eq!(arguments_from_string("").unwrap(), Vec::<String>::new());
        assert_eq!(arguments_from_string("''").unwrap(), Vec::<String>::new());
        assert_eq!(arguments_from_string("\"\"").unwrap(), Vec::<String>::new());
        assert_eq!(
            arguments_from_string(r#""foo" "bar""#).unwrap(),
            ["foo", "bar"]
        );
        assert_eq!(
            arguments_from_string(r#""foo\"" "\"b\"ar""#).unwrap(),
            ["foo\"", "\"b\"ar"]
        );
        assert_eq!(
            arguments_from_string("   foo  bar      ").unwrap(),
            ["foo", "bar"]
        );
        assert!(arguments_from_string("'foo''bar'").is_err());
        assert_eq!(
            arguments_from_string("'foo' 'bar' baz").unwrap(),
            ["foo", "bar", "baz"]
        );
        assert_eq!(arguments_from_string("foo\nbar").unwrap(), ["foo", "bar"]);
        assert_eq!(
            arguments_from_string(r#"'foo' "bar" baz"#).unwrap(),
            ["foo", "bar", "baz"]
        );
        assert_eq!(arguments_from_string("'foo bar'").unwrap(), ["foo bar"]);
        assert_eq!(
            arguments_from_string("'foo \"  bar'").unwrap(),
            ["foo \"  bar"]
        );
        assert!(arguments_from_string("foo\\").is_err());
        assert!(arguments_from_string("'foo").is_err());
        assert!(arguments_from_string("foo\"").is_err());
    }

    #[test]
    fn test_ignored_flags() {
        for flag in SILENTLY_IGNORED_FLAGS {
            assert!(!flag.starts_with('-'));
        }
    }

    #[test]
    fn test_force_common_allocation_flags() {
        for flag in ["-d", "-dc", "-dp", "--dc", "--dp"] {
            let args = parse_args([flag]);
            assert!(
                args.should_allocate_common_symbols(),
                "{flag} should allocate commons"
            );
        }

        let relocatable = parse_args(["-r"]);
        assert!(relocatable.should_output_partial_object());
        assert!(
            !relocatable.should_allocate_common_symbols(),
            "-r should leave commons unallocated"
        );

        let relocatable_force = parse_args(["-r", "-d"]);
        assert!(relocatable_force.should_output_partial_object());
        assert!(
            relocatable_force.should_allocate_common_symbols(),
            "-r -d should allocate commons"
        );
    }

    #[test]
    fn test_no_define_common_flag() {
        let err = parse_args_err(["--no-define-common"]).to_string();
        assert!(err.contains("without -shared"), "unexpected error: {err}");

        let args = parse_args(["-shared", "--no-define-common"]);
        assert!(
            !args.should_allocate_common_symbols(),
            "-shared --no-define-common should leave commons unallocated"
        );

        let both = parse_args(["-shared", "-d", "--no-define-common"]);
        assert!(
            !both.should_allocate_common_symbols(),
            "inhibit wins over -d"
        );
    }

    #[test]
    fn test_force_group_allocation_flag() {
        parse_args(["-r", "--force-group-allocation"]);
    }

    #[test]
    fn test_mllvm_is_plugin_opt_alias() {
        let args = parse_args(["-mllvm", "-import-instr-limit=100", "--plugin-opt=jobs=1"]);
        let opts: Vec<&str> = args
            .plugin_args
            .iter()
            .map(|s| s.to_str().unwrap())
            .collect();
        assert_eq!(opts, ["-import-instr-limit=100", "jobs=1"]);
        // `-m elf_x86_64` must still be emulation, not `-mllvm`.
        let args = parse_args(["-m", "elf_x86_64"]);
        assert!(args.plugin_args.is_empty());
    }

    // Helper: parse a small set of args and return the resulting ElfArgs.
    fn parse_args<'a>(args: impl IntoIterator<Item = &'a str>) -> ElfArgs {
        let mut elf_args = ElfArgs::new().unwrap();
        elf_args.parse(args.into_iter()).unwrap();
        elf_args
    }

    // Helper: parse args and expect a parse error.
    fn parse_args_err<'a>(args: impl IntoIterator<Item = &'a str>) -> elyld_error::error::Error {
        let mut elf_args = ElfArgs::new().unwrap();
        elf_args.parse(args.into_iter()).unwrap_err()
    }

    #[test]
    fn test_ttext_hex_round_trip() {
        use elyld_platform::SectionName;
        let args = parse_args(["-Ttext=0x700000"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".text")),
            Some(0x700000)
        );
    }

    #[test]
    fn test_ttext_decimal_round_trip() {
        use elyld_platform::SectionName;
        // 7340032 == 0x700000
        let args = parse_args(["-Ttext=7340032"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".text")),
            Some(0x700000)
        );
    }

    #[test]
    fn test_tdata_hex_round_trip() {
        use elyld_platform::SectionName;
        let args = parse_args(["-Tdata=0x800000"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".data")),
            Some(0x800000)
        );
    }

    #[test]
    fn test_tdata_decimal_round_trip() {
        use elyld_platform::SectionName;
        // 8388608 == 0x800000
        let args = parse_args(["-Tdata=8388608"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".data")),
            Some(0x800000)
        );
    }

    #[test]
    fn test_tbss_hex_round_trip() {
        use elyld_platform::SectionName;
        let args = parse_args(["-Tbss=0x900000"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".bss")),
            Some(0x900000)
        );
    }

    #[test]
    fn test_tbss_decimal_round_trip() {
        use elyld_platform::SectionName;
        // 9437184 == 0x900000
        let args = parse_args(["-Tbss=9437184"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".bss")),
            Some(0x900000)
        );
    }

    #[test]
    fn test_require_defined_is_also_undefined() {
        let args = parse_args(["--require-defined=foobar", "-require-defined", "xyz"]);
        assert_eq!(args.undefined, ["foobar", "xyz"]);
        assert_eq!(args.require_defined, ["foobar", "xyz"]);
    }

    #[test]
    fn test_ttext_invalid_address() {
        // Parsing a non-numeric address should return an error.
        parse_args_err(["-Ttext=notanumber"]);
    }

    #[test]
    fn test_ttext_segment_round_trip() {
        let args = parse_args(["-Ttext-segment=0x7d7d00000000"]);
        assert_eq!(args.image_base(), Some(0x7d7d_0000_0000));
        assert_eq!(
            args.segment_start_override(super::SegmentName::Text),
            Some(0x7d7d_0000_0000)
        );
        parse_args_err(["-Ttext-segment=notanumber"]);
    }

    #[test]
    fn test_section_start_takes_precedence_over_ttext() {
        use elyld_platform::SectionName;
        // --section-start=.text=0x600000 should win over -Ttext=0x700000
        let args = parse_args(["--section-start=.text=0x600000", "-Ttext=0x700000"]);
        assert_eq!(
            args.start_address_for_section(SectionName(b".text")),
            Some(0x600000)
        );
    }

    #[test]
    fn test_only_keep_debug_flag_parsing() {
        let args = parse_args(["--only-keep-debug"]);
        assert!(args.only_keep_debug());
    }

    #[test]
    fn test_only_keep_debug_conflicts_with_strip() {
        let err = parse_args_err(["--only-keep-debug", "--strip-debug"]);
        assert!(err.to_string().contains("mutually exclusive"));

        let err = parse_args_err(["--only-keep-debug", "--strip-all"]);
        assert!(err.to_string().contains("mutually exclusive"));

        let err = parse_args_err(["--only-keep-debug", "-s"]);
        assert!(err.to_string().contains("mutually exclusive"));

        let err = parse_args_err(["--only-keep-debug", "-S"]);
        assert!(err.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn test_only_keep_debug_defaults_and_partial_links() {
        assert!(!ElfArgs::default().only_keep_debug());
        assert!(!parse_args(["-r", "--only-keep-debug"]).only_keep_debug());
        assert!(!parse_args(["--only-keep-debug", "-r"]).only_keep_debug());

        for strip in ["--strip-debug", "--strip-all", "-s", "-S"] {
            assert!(!parse_args(["-r", strip, "--only-keep-debug"]).only_keep_debug());
            assert!(!parse_args(["--only-keep-debug", strip, "-r"]).only_keep_debug());
        }
    }

    #[test]
    fn test_only_keep_debug_conflicts_in_reverse_order() {
        for strip in ["--strip-debug", "--strip-all", "-s", "-S"] {
            let err = parse_args_err([strip, "--only-keep-debug"]);
            assert!(err.to_string().contains("mutually exclusive"));
        }
        for build_id in ["--build-id=fast", "--build-id=uuid"] {
            let err = parse_args_err([build_id, "--only-keep-debug"]);
            assert!(err.to_string().contains("differs from the stripped binary"));
            // Upstream rejects these IDs even when partial linking disables hollowing.
            let err = parse_args_err(["-r", "--only-keep-debug", build_id]);
            assert!(err.to_string().contains("differs from the stripped binary"));
        }
    }

    #[test]
    fn test_only_keep_debug_build_id_validation() {
        let err = parse_args_err(["--only-keep-debug", "--build-id=fast"]);
        assert!(err.to_string().contains("differs from the stripped binary"));

        let err = parse_args_err(["--only-keep-debug", "--build-id=uuid"]);
        assert!(err.to_string().contains("differs from the stripped binary"));

        let args = parse_args(["--only-keep-debug", "--build-id=none"]);
        assert!(args.only_keep_debug());

        let args = parse_args(["--only-keep-debug", "--build-id=0x1234abcd"]);
        assert!(args.only_keep_debug());
    }

    #[test]
    fn test_version_message_matches_gnu_ld_probes() {
        use crate::CommonArgs;
        let args = ElfArgs::new().unwrap();
        let msg = args.common.version_message();
        let mut lines = msg.lines();
        let first = lines.next().expect("GNU ld line");
        let identity = lines.next().expect("ElyLD identity line");
        assert_eq!(
            first,
            format!("GNU ld (ElyLD) {}", CommonArgs::GNU_LD_COMPAT_VERSION)
        );
        assert!(
            identity.starts_with("ElyLD/"),
            "identity line should use ElyLD/<version> (no space before version): {identity}"
        );
        assert!(identity.contains("compatible with GNU linkers"));
        // Glibc's sed matches `GNU ld` on a line; the identity line must not.
        assert!(
            !identity.contains("GNU ld"),
            "identity line must not contain `GNU ld` or glibc configure captures ElyLD version"
        );
        // libtool.m4 checks `$LD -v | sed -e 's/([^)]\+)\s\+//'` against
        // `*\ [01].* | *\ 2.[0-9].* | *\ 2.10.*` to detect GNU ld < 2.11.
        // Ensure no line has `<space>[01].` or `<space>2.<single-digit>.` or `<space>2.10.`.
        for line in msg.lines() {
            assert!(
                !line.contains(" 0.") && !line.contains(" 1.") && !line.contains(" 2.10."),
                "version line would match libtool GNU ld < 2.11 check: {line}"
            );
            for d in '0'..='9' {
                assert!(
                    !line.contains(&format!(" 2.{d}.")),
                    "version line would match libtool GNU ld < 2.11 check: {line}"
                );
            }
        }
    }

    #[test]
    fn test_gcc15_gnu_ld_flags_parse() {
        let args = parse_args([
            "--no-error-execstack",
            "--warn-execstack",
            "-z",
            "start-stop-gc",
            "-z",
            "nomark-plt",
            "-z",
            "pack-relative-relocs",
        ]);
        assert!(!args.error_execstack);
        assert!(args.warn_execstack);
        assert!(args.warn_rwx_segments());
        assert!(args.allow_undefined_version);
    }

    #[test]
    fn test_gnu_compat_flags_parse() {
        use super::{ExecStackMode, SortCommonOrder};

        let args = parse_args([
            "--nostdlib",
            "--no-undefined-version",
            "--fatal-warnings",
            "--color-diagnostics=never",
            "--sort-common=ascending",
            "--stats",
            "--verbose",
            "--warn-common",
            "--no-warn-rwx-segments",
            "--error-execstack",
            "--no-warn-execstack",
            "-z",
            "execstack",
        ]);
        assert!(args.nostdlib);
        assert!(!args.allow_undefined_version);
        assert!(args.common.fatal_warnings);
        assert_eq!(args.sort_common, Some(SortCommonOrder::Ascending));
        assert!(args.print_stats);
        assert!(args.trace);
        assert!(args.warn_common);
        assert!(!args.warn_rwx_segments());
        assert!(args.error_execstack);
        assert!(!args.warn_execstack);
        assert_eq!(args.execstack_mode, ExecStackMode::ForceYes);
        assert!(args.output_has_execstack());

        let descending = parse_args([
            "--sort-common",
            "--undefined-version",
            "--no-fatal-warnings",
        ]);
        assert_eq!(descending.sort_common, Some(SortCommonOrder::Descending));
        assert!(descending.allow_undefined_version);
        assert!(!descending.common.fatal_warnings);

        let noexec = parse_args(["-z", "noexecstack"]);
        assert_eq!(noexec.execstack_mode, ExecStackMode::ForceNo);
        assert!(!noexec.output_has_execstack());

        let err = parse_args_err(["--color-diagnostics=rainbow"]).to_string();
        assert!(err.contains("color-diagnostics"), "{err}");
        let err = parse_args_err(["--sort-common=sideways"]).to_string();
        assert!(err.contains("sort-common"), "{err}");

        // `--color-diagnostics` is process-wide; restore the default for other tests in this
        // binary.
        colored::control::unset_override();
    }

    #[test]
    fn test_init_fini_and_busybox_flags_parse() {
        let args = parse_args([
            "-init",
            "numa_init",
            "-fini",
            "numa_exit",
            "--warn-common",
            "-Map",
            "busybox_unstripped.map",
        ]);
        assert_eq!(args.init_symbol.as_deref(), Some("numa_init"));
        assert_eq!(args.fini_symbol.as_deref(), Some("numa_exit"));
        assert_eq!(
            args.map_file.as_deref(),
            Some(std::path::Path::new("busybox_unstripped.map"))
        );
        assert!(
            args.common.inputs.is_empty(),
            "-Map path must be consumed as an option argument, not an input file"
        );

        let equals = parse_args(["--init=my_init", "--fini=my_fini", "-Map=out.map", "-M"]);
        assert_eq!(equals.init_symbol.as_deref(), Some("my_init"));
        assert_eq!(equals.fini_symbol.as_deref(), Some("my_fini"));
        assert_eq!(
            equals.map_file.as_deref(),
            Some(std::path::Path::new("out.map"))
        );
        assert!(equals.print_map);
        assert!(equals.common.inputs.is_empty());
    }

    #[test]
    fn test_gc_sections_default_and_z_flags() {
        let defaults = parse_args([]);
        assert!(
            !defaults.gc_sections,
            "ELF links must default to --no-gc-sections like GNU ld"
        );
        assert!(!defaults.z_nodlopen);
        assert!(!defaults.z_initfirst);
        assert!(!defaults.z_separate_code);

        let enabled = parse_args([
            "--gc-sections",
            "-z",
            "nodlopen",
            "-z",
            "initfirst",
            "-z",
            "separate-code",
        ]);
        assert!(enabled.gc_sections);
        assert!(enabled.gc_sections_explicit);
        assert!(enabled.z_nodlopen);
        assert!(enabled.z_initfirst);
        assert!(enabled.z_separate_code);
        assert!(enabled.rosegment);

        let disabled = parse_args(["-z", "separate-code", "-z", "noseparate-code"]);
        assert!(!disabled.z_separate_code);
        assert!(!disabled.rosegment);
    }

    #[test]
    fn test_format_binary_positional() {
        let args = parse_args([
            "a.o",
            "-b",
            "binary",
            "blob.bin",
            "-b",
            "default",
            "b.o",
            "--format=binary",
            "blob2.bin",
            "--format=elf64-x86-64",
            "c.o",
        ]);
        let flags: Vec<bool> = args
            .common
            .inputs
            .iter()
            .map(|i| i.modifiers.binary_input)
            .collect();
        assert_eq!(flags, vec![false, true, false, true, false]);

        let err = parse_args_err(["-b", "srec"]).to_string();
        assert!(err.contains("srec"), "{err}");
    }

    #[test]
    fn test_combreloc_flags() {
        let default = parse_args(["a.o"]);
        assert!(default.z_combreloc);

        let disabled = parse_args(["--fatal-warnings", "-z", "nocombreloc", "a.o"]);
        assert!(!disabled.z_combreloc);

        let reenabled = parse_args([
            "--fatal-warnings",
            "-z",
            "nocombreloc",
            "-z",
            "combreloc",
            "a.o",
        ]);
        assert!(reenabled.z_combreloc);
    }

    #[test]
    fn test_print_output_format() {
        let default = parse_args(["a.o"]);
        assert!(!default.print_output_format);

        let single_dash = parse_args(["-r", "-print-output-format"]);
        assert!(single_dash.print_output_format);
        assert!(single_dash.should_output_partial_object);

        let double_dash = parse_args(["--print-output-format"]);
        assert!(double_dash.print_output_format);

        for (emulation, expected) in [
            ("elf_x86_64", "elf64-x86-64"),
            ("elf_x86_64_sol2", "elf64-x86-64-sol2"),
            ("elf_i386", "elf32-i386"),
            ("aarch64linux", "elf64-littleaarch64"),
            ("elf64lriscv", "elf64-littleriscv"),
            ("elf32lriscv", "elf32-littleriscv"),
            ("elf64loongarch", "elf64-loongarch"),
            ("elf64lppc", "elf64-powerpcle"),
        ] {
            let args = parse_args(["-r", "-m", emulation, "-print-output-format"]);
            assert!(args.print_output_format);
            assert_eq!(args.output_format(), expected);

            let reversed = parse_args(["-print-output-format", "-m", emulation]);
            assert!(reversed.print_output_format);
            assert_eq!(reversed.output_format(), expected);
        }
    }
}
