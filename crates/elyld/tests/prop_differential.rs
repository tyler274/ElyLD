//! Layer 3 Property-Based Differential Verification Suite (`proptest` + `object::write`
//! + `--validate-output` + `linker-diff` + `eu-elflint --gnu-ld` + native execution).
//!
//! Default case count is `16` per generator for fast workspace runs; override via
//! `ELYLD_PROP_CASES` (e.g. `ELYLD_PROP_CASES=64` in PR CI, `1000` in nightly).

use object::write::{Comdat, ComdatKind, Object, StandardSection, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationEncoding, RelocationFlags, RelocationKind,
    SectionKind, SymbolFlags, SymbolKind, SymbolScope, elf,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetArch {
    X86_64,
    I386,
}

impl TargetArch {
    fn object_arch(self) -> Architecture {
        match self {
            Self::X86_64 => Architecture::X86_64,
            Self::I386 => Architecture::I386,
        }
    }

    fn emulation(self) -> &'static str {
        match self {
            Self::X86_64 => "elf_x86_64",
            Self::I386 => "elf_i386",
        }
    }

    fn addr_bytes(self) -> usize {
        match self {
            Self::X86_64 => 8,
            Self::I386 => 4,
        }
    }

    fn dynamic_linker(self) -> &'static str {
        match self {
            Self::X86_64 => "/lib64/ld-linux-x86-64.so.2",
            Self::I386 => "/lib/ld-linux.so.2",
        }
    }

    fn abs_reloc_flags(self) -> RelocationFlags {
        match self {
            Self::X86_64 => RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 64,
            },
            Self::I386 => RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 32,
            },
        }
    }

    fn pc32_reloc_flags(self) -> RelocationFlags {
        match self {
            Self::X86_64 => RelocationFlags::Elf {
                r_type: elf::R_X86_64_PC32,
            },
            Self::I386 => RelocationFlags::Elf {
                r_type: elf::R_386_PC32,
            },
        }
    }
}

fn prop_cases(default_cases: u32) -> u32 {
    std::env::var("ELYLD_PROP_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_cases)
}

fn prop_config(default_cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases: prop_cases(default_cases),
        failure_persistence: Some(Box::new(
            proptest::test_runner::FileFailurePersistence::Direct(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/proptest-regressions/prop_differential.txt"
            )),
        )),
        ..ProptestConfig::default()
    }
}

fn is_host_elf_binary(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 20];
    let Ok(n) = std::io::Read::read(&mut f, &mut hdr) else {
        return false;
    };
    if n < 20 || &hdr[0..4] != b"\x7fELF" {
        return false;
    }
    let want_class = if cfg!(target_pointer_width = "64") {
        2u8
    } else {
        1u8
    };
    if hdr[4] != want_class {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        u16::from_le_bytes([hdr[18], hdr[19]]) == elf::EM_X86_64.0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

fn find_nix_tool(env_var: &str, name: &str, store_glob_prefix: &str) -> Option<PathBuf> {
    if let Ok(val) = std::env::var(env_var) {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(p) = which::which(name) {
        return Some(p);
    }
    let Ok(entries) = std::fs::read_dir("/nix/store") else {
        return None;
    };
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let fname = e.file_name();
            let s = fname.to_string_lossy();
            if s.contains(store_glob_prefix) {
                let candidate = e.path().join("bin").join(name);
                candidate.is_file().then_some(candidate)
            } else {
                None
            }
        })
        .collect();
    candidates.sort();
    let native: Vec<PathBuf> = candidates
        .iter()
        .filter(|p| is_host_elf_binary(p))
        .cloned()
        .collect();
    native.into_iter().next_back().or_else(|| candidates.pop())
}

fn ld_bfd_caps() -> &'static (Option<PathBuf>, bool, bool) {
    static CAPS: std::sync::OnceLock<(Option<PathBuf>, bool, bool)> = std::sync::OnceLock::new();
    CAPS.get_or_init(|| {
        let Some(path) = find_nix_tool("ELYLD_LD_BFD", "ld.bfd", "-binutils-")
            .or_else(|| which::which("ld").ok())
        else {
            return (None, false, false);
        };
        let Ok(out) = Command::new(&path).arg("-V").output() else {
            return (None, false, false);
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Only treat `ld` as GNU ld.bfd if `-V` reports GNU ld and the target emulations.
        if !text.contains("GNU ld") {
            return (None, false, false);
        }
        let has_x86_64 = text.contains("elf_x86_64");
        let has_i386 = text.contains("elf_i386");
        (Some(path), has_x86_64, has_i386)
    })
}

fn ld_bfd_supports(arch: TargetArch) -> bool {
    let (_, x86_64, i386) = ld_bfd_caps();
    match arch {
        TargetArch::X86_64 => *x86_64,
        TargetArch::I386 => *i386,
    }
}

/// Checks that each symbol in `merged` (name, most constraining visibility over all loaded
/// definitions) is bound as the ELF gABI requires in a PIE or shared output: hidden/internal
/// symbols are absent from `.dynsym`, protected ones are exported as `STV_PROTECTED`, and neither
/// is the target of a symbolic dynamic relocation. Any defined protected `.dynsym` entry is held
/// to the last rule too, which GNU ld before 2.46 breaks on x86 ("x86: Always treat protected
/// symbols as local", PR ld/33260).
fn check_merged_visibility(
    path: &Path,
    arch: TargetArch,
    merged: &[(&str, u8)],
) -> Result<(), String> {
    use object::read::elf::{ElfFile32, ElfFile64, FileHeader, Sym as _};
    use object::{Object as _, ObjectSymbol as _, ObjectSymbolTable as _, RelocationTarget};

    fn check<Elf: FileHeader<Endian = object::LittleEndian>>(
        file: &object::read::elf::ElfFile<'_, Elf>,
        merged: &[(&str, u8)],
    ) -> Result<(), String> {
        let restricted = |name: &str| {
            merged
                .iter()
                .find(|(n, _)| *n == name)
                .map(|&(_, vis)| vis)
                .filter(|&vis| vis != elf::STV_DEFAULT.0)
        };
        for sym in file.dynamic_symbols() {
            let name = sym.name().unwrap_or("");
            let actual = sym.elf_symbol().st_other().0 & 0x3;
            match restricted(name) {
                Some(vis) if vis == elf::STV_PROTECTED.0 => {
                    if !sym.is_undefined() && actual != vis {
                        return Err(format!(
                            "`{name}` merges to protected but is exported with visibility {actual}"
                        ));
                    }
                }
                Some(_) => return Err(format!("`{name}` merges to hidden but is in .dynsym")),
                None => {}
            }
        }
        let (Some(relocations), Some(dynsym)) =
            (file.dynamic_relocations(), file.dynamic_symbol_table())
        else {
            return Ok(());
        };
        for (offset, rel) in relocations {
            let RelocationTarget::Symbol(index) = rel.target() else {
                continue;
            };
            let sym = dynsym
                .symbol_by_index(index)
                .map_err(|e| format!("bad dynamic symbol index at {offset:#x}: {e}"))?;
            let name = sym.name().unwrap_or("");
            let protected = sym.elf_symbol().st_other().0 & 0x3 == elf::STV_PROTECTED.0;
            if !sym.is_undefined() && (protected || restricted(name).is_some()) {
                return Err(format!(
                    "dynamic relocation at {offset:#x} preempts non-default-visibility `{name}`"
                ));
            }
        }
        Ok(())
    }

    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    match arch {
        TargetArch::X86_64 => check(
            &ElfFile64::<object::LittleEndian>::parse(&*bytes).map_err(|e| e.to_string())?,
            merged,
        ),
        TargetArch::I386 => check(
            &ElfFile32::<object::LittleEndian>::parse(&*bytes).map_err(|e| e.to_string())?,
            merged,
        ),
    }
}

/// Folds visibility over the definitions in `loaded` objects, keeping the most constraining one
/// (gABI order: internal > hidden > protected > default). Names with a definition in an object
/// whose extraction is unknown are left out.
fn merged_visibilities(specs: &[ObjSpec], loaded: &[Option<bool>]) -> Vec<(&'static str, u8)> {
    let rank = |vis: u8| match vis {
        v if v == elf::STV_INTERNAL.0 => 3,
        v if v == elf::STV_HIDDEN.0 => 2,
        v if v == elf::STV_PROTECTED.0 => 1,
        _ => 0,
    };
    let mut merged = std::collections::BTreeMap::new();
    for (spec, &loaded) in specs.iter().zip(loaded) {
        for def in &spec.defs {
            let entry = merged.entry(def.name).or_insert(Some(elf::STV_DEFAULT.0));
            *entry = match (loaded, *entry) {
                (Some(false), vis) => vis,
                (None, _) | (_, None) => None,
                (Some(true), Some(vis)) => Some(if rank(def.vis) > rank(vis) {
                    def.vis
                } else {
                    vis
                }),
            };
        }
    }
    merged
        .into_iter()
        .filter_map(|(name, vis)| Some((name, vis?)))
        .collect()
}

fn eu_elflint_path() -> Option<PathBuf> {
    find_nix_tool("ELYLD_EU_ELFLINT", "eu-elflint", "-elfutils-")
}

#[derive(Debug)]
struct LinkOutcome {
    success: bool,
    stderr: String,
}

fn run_elyld(args: &[String]) -> LinkOutcome {
    let argv = std::iter::once("elyld".to_owned())
        .chain([
            "-flavor".to_owned(),
            "gnu".to_owned(),
            "--validate-output".to_owned(),
            "--write-layout".to_owned(),
            "--write-trace".to_owned(),
        ])
        .chain(args.iter().cloned())
        .collect::<Vec<_>>();
    let parsed = libelyld::Args::new(|| argv.iter().map(String::as_str)).and_then(|mut parsed| {
        parsed.parse(|| argv.iter().map(String::as_str))?;
        Ok(parsed)
    });
    match parsed.and_then(libelyld::run) {
        Ok(()) => LinkOutcome {
            success: true,
            stderr: String::new(),
        },
        Err(err) => LinkOutcome {
            success: false,
            stderr: format!("{err:?}"),
        },
    }
}

fn run_ld_bfd(args: &[String]) -> LinkOutcome {
    let ld_bfd = ld_bfd_caps()
        .0
        .as_ref()
        .expect("run_ld_bfd called without GNU ld.bfd");
    let out = Command::new(ld_bfd)
        .env("LANGUAGE", "C")
        .args(args)
        .output()
        .expect("spawn ld.bfd");
    LinkOutcome {
        success: out.status.success(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn check_eu_elflint(path: &Path) -> Result<(), String> {
    check_eu_elflint_with_ignores(path, &[])
}

/// Runs `eu-elflint --gnu-ld` on `path` when `eu-elflint` is installed on the host. Returns
/// `Err(diagnostics)` on failure, filtering only the upstream `ld.lld`-shared two-RW-`PT_LOAD`
/// `.relro_padding` complaint and caller-specified known elfutils 0.195 quirks when no real ELF
/// errors exist.
fn check_eu_elflint_with_ignores(path: &Path, extra_ignores: &[&str]) -> Result<(), String> {
    let Some(elflint) = eu_elflint_path() else {
        return Ok(());
    };
    let out = Command::new(elflint)
        .arg("--gnu-ld")
        .arg(path)
        .output()
        .expect("spawn eu-elflint");
    if out.status.success() {
        return Ok(());
    }
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let residual: Vec<&str> = combined
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.contains("section '.relro_padding' has")
                && !line.contains("is writable but contains no writable sections")
                && !extra_ignores.iter().any(|pat| line.contains(pat))
        })
        .collect();
    if residual.is_empty() {
        Ok(())
    } else {
        Err(combined)
    }
}

fn check_linker_diff(
    elyld_out: &Path,
    ld_out: &Path,
    extra_ignores: &[&str],
) -> Result<(), String> {
    let mut cfg = linker_diff::Config::default();
    cfg.wild_defaults = true;
    cfg.ignore.extend(
        [
            "header.entry",
            "section.text",
            "section.data",
            "section.rodata",
            "section.data.rel.ro",
            "section.bss",
            "section.tdata",
            "section.tbss",
            "section.got",
            "section.relr.dyn",
            "section.rela.dyn",
            "section.rel.dyn",
            "section.dynamic",
            "section.dynsym",
            "section.gnu.hash",
            "section.dynstr",
            "section.symtab",
            "section.strtab",
            "section.shstrtab",
            ".dynamic.DT_RELA",
            ".dynamic.DT_RELASZ",
            ".dynamic.DT_RELAENT",
            ".dynamic.DT_RELACOUNT",
            ".dynamic.DT_REL",
            ".dynamic.DT_RELSZ",
            ".dynamic.DT_RELENT",
            ".dynamic.DT_RELCOUNT",
            ".dynamic.DT_RELR",
            ".dynamic.DT_RELRSZ",
            ".dynamic.DT_RELRENT",
            ".dynamic.DT_FLAGS",
            ".dynamic.DT_FLAGS_1",
            ".dynamic.DT_STRTAB",
            ".dynamic.DT_STRSZ",
            ".dynamic.DT_SYMTAB",
            ".dynamic.DT_GNU_HASH",
            ".dynamic.DT_TEXTREL",
            ".dynamic.DT_RUNPATH",
            "rel.dynamic-relr-mismatch",
            "segment.LOAD.R.alignment",
            "segment.LOAD.RX.alignment",
            "segment.LOAD.RW.alignment",
            "segment.TLS.alignment",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    cfg.ignore
        .extend(extra_ignores.iter().map(|s| (*s).to_owned()));
    cfg.references.push(ld_out.to_path_buf());
    cfg.file = elyld_out.to_path_buf();
    let report = linker_diff::Report::from_config(cfg).map_err(|e| format!("{e:#}"))?;
    if report.has_problems() {
        Err(format!("{report}"))
    } else {
        Ok(())
    }
}

fn write_bytes(path: &Path, bytes: &[u8]) {
    let mut f = File::create(path).expect("create test artifact");
    f.write_all(bytes).expect("write test artifact");
}

fn is_elf_capable_ranlib(path: &Path) -> bool {
    let Ok(out) = Command::new(path).arg("--version").output() else {
        return false;
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.contains("GNU ranlib") || text.contains("LLVM")
}

fn find_gnu_ranlib() -> Option<PathBuf> {
    if let Ok(val) = std::env::var("ELYLD_RANLIB") {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Some(p);
        }
    }
    if cfg!(target_os = "macos") {
        // Apple's Mach-O /usr/bin/ranlib cannot index GNU ELF archives (it warns
        // "archive member '...' not a mach-o file"). Prefer llvm-ranlib or a
        // GNU/LLVM ranlib when available; otherwise skip indexing because elyld
        // scans archive members directly and ld.bfd is unavailable on macOS.
        if let Some(p) = find_nix_tool("ELYLD_RANLIB", "llvm-ranlib", "-llvm-") {
            return Some(p);
        }
        for candidate in [
            "/opt/homebrew/opt/llvm/bin/llvm-ranlib",
            "/usr/local/opt/llvm/bin/llvm-ranlib",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        return find_nix_tool("ELYLD_RANLIB", "ranlib", "-binutils-")
            .filter(|p| is_elf_capable_ranlib(p));
    }
    Some(
        find_nix_tool("ELYLD_RANLIB", "ranlib", "-binutils-")
            .or_else(|| find_nix_tool("ELYLD_RANLIB", "llvm-ranlib", "-llvm-"))
            .expect("ranlib or llvm-ranlib not found for archive symbol index"),
    )
}

fn build_gnu_archive(path: &Path, members: &[(&str, &[u8])]) {
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .expect("create archive");
        let mut builder = ar::GnuBuilder::new(
            f,
            members
                .iter()
                .map(|(name, _)| name.as_bytes().to_vec())
                .collect(),
        );
        for (name, data) in members {
            let mut header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
            header.set_mode(0o644);
            builder
                .append(&header, *data)
                .expect("append archive member");
        }
    }
    let Some(ranlib) = find_gnu_ranlib() else {
        return;
    };
    let status = Command::new(ranlib)
        .arg(path)
        .status()
        .expect("spawn ranlib");
    assert!(status.success(), "ranlib failed on {}", path.display());
}

fn elf_symbol_flags(
    bind: elf::SymbolBind,
    ty: elf::SymbolType,
    vis: elf::SymbolVisibility,
) -> SymbolFlags<object::write::SectionId, object::write::SymbolId> {
    SymbolFlags::Elf {
        st_info: elf::SymbolInfo::new(bind, ty),
        st_other: elf::SymbolOther(vis.0 & 0x3),
    }
}

// ============================================================================
// Generator A: Symbol Binding / Archive / Visibility / COMDAT Matrix
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum DefKind {
    Strong,
    Weak,
    Common(u64, u64),
    Comdat,
}

#[derive(Clone, Debug)]
struct SymSpec {
    name: &'static str,
    kind: DefKind,
    vis: u8,
    val: u32,
}

#[derive(Clone, Debug)]
struct ObjSpec {
    defs: Vec<SymSpec>,
    refs: Vec<&'static str>,
    in_archive: bool,
}

fn arb_sym_def(name: &'static str) -> impl Strategy<Value = SymSpec> {
    (
        prop_oneof![
            3 => Just(DefKind::Strong),
            2 => Just(DefKind::Weak),
            2 => (prop_oneof![Just(4u64), Just(8u64), Just(16u64)], prop_oneof![Just(4u64), Just(8u64), Just(16u64)])
                .prop_map(|(sz, al)| DefKind::Common(sz, al)),
            2 => Just(DefKind::Comdat),
        ],
        prop_oneof![
            Just(elf::STV_DEFAULT.0),
            Just(elf::STV_HIDDEN.0),
            Just(elf::STV_INTERNAL.0),
            Just(elf::STV_PROTECTED.0),
        ],
        1u32..500u32,
    )
        .prop_map(move |(kind, vis, val)| SymSpec { name, kind, vis, val })
}

fn gen_a_strategy() -> impl Strategy<Value = (TargetArch, u8, bool, bool, Vec<ObjSpec>)> {
    let arch = prop_oneof![Just(TargetArch::X86_64), Just(TargetArch::I386)];
    let mode = 0u8..3u8; // 0 = static, 1 = pie, 2 = shared
    let whole_archive = any::<bool>();
    let allow_mult = any::<bool>();
    let obj_strategy = prop::collection::vec(
        (
            prop::collection::vec(
                prop::sample::select(&["sym_a", "sym_b", "sym_c"][..]),
                0..=3,
            )
            .prop_flat_map(|names| {
                let mut uniq = names;
                uniq.sort_unstable();
                uniq.dedup();
                uniq.into_iter().map(arb_sym_def).collect::<Vec<_>>()
            }),
            prop::collection::vec(prop::sample::select(&["sym_a", "sym_b"][..]), 0..=2),
            any::<bool>(),
        )
            .prop_map(|(defs, refs, in_archive)| ObjSpec {
                defs,
                refs,
                in_archive,
            }),
        1..=3,
    );
    (arch, mode, whole_archive, allow_mult, obj_strategy)
}

fn emit_gen_a_object(arch: TargetArch, entry: bool, spec: &ObjSpec) -> Vec<u8> {
    let mut obj = Object::new(BinaryFormat::Elf, arch.object_arch(), Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    let data = obj.section_id(StandardSection::Data);

    if entry {
        let start = obj.add_symbol(Symbol {
            name: b"_start".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(start, text, &[0x90, 0xc3], 4);
    } else {
        let dummy_fn = obj.add_symbol(Symbol {
            name: b"_dso_nop".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(dummy_fn, text, &[0x90, 0xc3], 4);
    }

    for def in &spec.defs {
        let vis = elf::SymbolVisibility(def.vis);
        match def.kind {
            DefKind::Strong | DefKind::Weak => {
                let bind = if matches!(def.kind, DefKind::Weak) {
                    elf::STB_WEAK
                } else {
                    elf::STB_GLOBAL
                };
                let sym = obj.add_symbol(Symbol {
                    name: def.name.as_bytes().to_vec(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Data,
                    scope: SymbolScope::Dynamic,
                    weak: matches!(def.kind, DefKind::Weak),
                    section: SymbolSection::Undefined,
                    flags: elf_symbol_flags(bind, elf::STT_OBJECT, vis),
                });
                obj.add_symbol_data(sym, data, &def.val.to_le_bytes(), 4);
            }
            DefKind::Common(sz, al) => {
                obj.add_common_symbol(
                    Symbol {
                        name: def.name.as_bytes().to_vec(),
                        value: 0,
                        size: sz,
                        kind: SymbolKind::Data,
                        scope: SymbolScope::Dynamic,
                        weak: false,
                        section: SymbolSection::Common,
                        flags: elf_symbol_flags(elf::STB_GLOBAL, elf::STT_OBJECT, vis),
                    },
                    sz,
                    al,
                );
            }
            DefKind::Comdat => {
                let sec_name = format!(".data.{}", def.name);
                let comdat_sec = obj.add_section(vec![], sec_name.into_bytes(), SectionKind::Data);
                obj.section_mut(comdat_sec).flags = object::SectionFlags::Elf {
                    sh_type: elf::SHT_PROGBITS,
                    sh_flags: elf::SHF_WRITE | elf::SHF_ALLOC | elf::SHF_GROUP,
                };
                let sym = obj.add_symbol(Symbol {
                    name: def.name.as_bytes().to_vec(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Data,
                    scope: SymbolScope::Dynamic,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: elf_symbol_flags(elf::STB_GLOBAL, elf::STT_OBJECT, vis),
                });
                obj.add_symbol_data(sym, comdat_sec, &def.val.to_le_bytes(), 4);
                obj.add_comdat(Comdat {
                    kind: ComdatKind::Any,
                    symbol: sym,
                    sections: vec![comdat_sec],
                });
            }
        }
    }

    for &r in &spec.refs {
        if spec.defs.iter().any(|d| d.name == r) {
            continue;
        }
        let target = obj.add_symbol(Symbol {
            name: r.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let ptr_off = obj.append_section_data(
            data,
            &[0u8; 8][..arch.addr_bytes()],
            arch.addr_bytes() as u64,
        );
        let _ = obj.add_relocation(
            data,
            object::write::Relocation {
                offset: ptr_off,
                symbol: target,
                addend: 0,
                flags: arch.abs_reloc_flags(),
            },
        );
    }

    obj.write().expect("write ELF object")
}

/// Returns, for each of `specs`, whether its object is part of the link: direct inputs and
/// `--whole-archive` members always are, other archive members only if GNU ld's map file lists
/// them as extracted (`None` when there is no map).
fn gen_a_loaded_objects(
    specs: &[ObjSpec],
    whole_archive: bool,
    ld_map: Option<&Path>,
) -> Vec<Option<bool>> {
    let map = ld_map.and_then(|p| std::fs::read_to_string(p).ok());
    specs
        .iter()
        .enumerate()
        .map(|(idx, spec)| {
            if idx == 0 || !spec.in_archive || whole_archive {
                Some(true)
            } else {
                let member = format!("liba.a(m{}.o)", idx - 1);
                map.as_ref().map(|map| map.contains(&member))
            }
        })
        .collect()
}

fn check_gen_a(
    arch: TargetArch,
    mode: u8,
    whole_archive: bool,
    allow_mult: bool,
    specs: &[ObjSpec],
) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut direct_paths = Vec::new();
    let mut archive_members: Vec<(String, Vec<u8>)> = Vec::new();

    // Always provide a strong entry object referencing all selected symbols weakly or directly.
    let mut root_spec = specs[0].clone();
    root_spec.in_archive = false;
    let root_bytes = emit_gen_a_object(arch, mode != 2, &root_spec);
    let root_path = dir.path().join("obj0.o");
    write_bytes(&root_path, &root_bytes);
    direct_paths.push(root_path);

    for (idx, s) in specs.iter().skip(1).enumerate() {
        let bytes = emit_gen_a_object(arch, false, s);
        if s.in_archive {
            archive_members.push((format!("m{idx}.o"), bytes));
        } else {
            let p = dir.path().join(format!("obj{}.o", idx + 1));
            write_bytes(&p, &bytes);
            direct_paths.push(p);
        }
    }

    let mut ar_path = None;
    if !archive_members.is_empty() {
        let p = dir.path().join("liba.a");
        let refs: Vec<(&str, &[u8])> = archive_members
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        build_gnu_archive(&p, &refs);
        ar_path = Some(p);
    }

    let build_args = |out: &Path| {
        let mut args = vec!["-m".to_owned(), arch.emulation().to_owned()];
        match mode {
            0 => args.push("-static".to_owned()),
            1 => {
                args.push("-pie".to_owned());
                args.push("--dynamic-linker".to_owned());
                args.push(arch.dynamic_linker().to_owned());
                args.push("--hash-style=gnu".to_owned());
                args.push("-z".to_owned());
                args.push("relro".to_owned());
                args.push("-z".to_owned());
                args.push("now".to_owned());
            }
            _ => {
                args.push("-shared".to_owned());
                args.push("--hash-style=gnu".to_owned());
                args.push("-z".to_owned());
                args.push("relro".to_owned());
                args.push("-z".to_owned());
                args.push("now".to_owned());
            }
        }
        if allow_mult {
            args.push("--allow-multiple-definition".to_owned());
        }
        for p in &direct_paths {
            args.push(p.to_string_lossy().into_owned());
        }
        if let Some(ar) = &ar_path {
            if whole_archive {
                args.push("--whole-archive".to_owned());
            }
            args.push(ar.to_string_lossy().into_owned());
            if whole_archive {
                args.push("--no-whole-archive".to_owned());
            }
        }
        args.push("-o".to_owned());
        args.push(out.to_string_lossy().into_owned());
        args
    };

    let has_ld_bfd = ld_bfd_supports(arch);
    let elyld_out = dir.path().join("out.elyld");
    let ld_out = dir.path().join("out.ld");
    let ld_map = dir.path().join("out.ld.map");
    let elyld_res = run_elyld(&build_args(&elyld_out));
    if has_ld_bfd {
        let mut ld_args = build_args(&ld_out);
        ld_args.push(format!("-Map={}", ld_map.display()));
        let ld_res = run_ld_bfd(&ld_args);

        // When both objects have undefined references under static/pie without definitions, both
        // reject or accept.
        prop_assert_eq!(
            elyld_res.success,
            ld_res.success,
            "accept/reject mismatch!\nelyld: {}\nld.bfd: {}",
            elyld_res.stderr,
            ld_res.stderr
        );
    }

    if elyld_res.success {
        // elfutils 0.195 `eu-elflint --gnu-ld` flags even valid `STV_PROTECTED` dynamic symbols
        // with "symbol in dynamic symbol table with non-default visibility" (including on ld.bfd).
        // Verify explicitly that no `STV_HIDDEN`/`STV_INTERNAL` symbol leaked into `.dynsym`, then
        // ignore that specific `eu-elflint` false positive only when `STV_PROTECTED` is present.
        let has_protected = specs
            .iter()
            .flat_map(|s| &s.defs)
            .any(|d| d.vis == elf::STV_PROTECTED.0);
        if mode != 0 {
            use object::read::elf::{ElfFile32, ElfFile64, Sym as _};
            use object::{Object as _, ObjectSymbol as _};
            let bytes = std::fs::read(&elyld_out).expect("read elyld output");
            let check_dynsym_vis = |other: u8, name: &str| {
                let vis = other & 0x3;
                assert!(
                    vis != elf::STV_HIDDEN.0 && vis != elf::STV_INTERNAL.0,
                    "hidden/internal symbol `{name}` leaked into .dynsym (st_other={other})"
                );
            };
            match arch {
                TargetArch::X86_64 => {
                    let parsed =
                        ElfFile64::<object::LittleEndian>::parse(&*bytes).expect("parse ELF64");
                    for sym in parsed.dynamic_symbols() {
                        check_dynsym_vis(sym.elf_symbol().st_other().0, sym.name().unwrap_or(""));
                    }
                }
                TargetArch::I386 => {
                    let parsed =
                        ElfFile32::<object::LittleEndian>::parse(&*bytes).expect("parse ELF32");
                    for sym in parsed.dynamic_symbols() {
                        check_dynsym_vis(sym.elf_symbol().st_other().0, sym.name().unwrap_or(""));
                    }
                }
            }
        }
        let extra_lint_ignores: &[&str] = if mode != 0 && has_protected {
            &["symbol in dynamic symbol table with non-default visibility"]
        } else {
            &[]
        };
        if let Err(err) = check_eu_elflint_with_ignores(&elyld_out, extra_lint_ignores) {
            return Err(TestCaseError::fail(format!("eu-elflint failed: {err}")));
        }
        // The gABI merges visibility over every definition and reference, keeping the most
        // constraining one. gold, LLD, mold and ElyLD do so; GNU ld does too, except that with
        // `--allow-multiple-definition` it skips a duplicate strong definition before merging its
        // `st_other` (`_bfd_elf_merge_symbol` sets `*skip`), and before 2.46 it also preempts
        // protected symbols on x86 (PR ld/33260). Rather than trusting GNU ld there, check
        // ElyLD's output against the merged visibility directly, and only drop the relocation
        // and `.dynsym` comparison when the reference ld.bfd fails that same check.
        let merged = if mode != 0 {
            let loaded = gen_a_loaded_objects(specs, whole_archive, has_ld_bfd.then_some(&ld_map));
            merged_visibilities(specs, &loaded)
        } else {
            Vec::new()
        };
        if mode != 0 {
            check_merged_visibility(&elyld_out, arch, &merged)
                .map_err(|e| TestCaseError::fail(format!("elyld: {e}")))?;
        }
        if has_ld_bfd && arch == TargetArch::X86_64 {
            let mut diff_ignores = vec!["symtab.sym_a*", "symtab.sym_b*", "symtab.sym_c*"];
            if mode != 0 && check_merged_visibility(&ld_out, arch, &merged).is_err() {
                diff_ignores.extend([
                    "rel.referent-mismatch",
                    "dynsym.sym_a*",
                    "dynsym.sym_b*",
                    "dynsym.sym_c*",
                ]);
            }
            if let Err(diff) = check_linker_diff(&elyld_out, &ld_out, &diff_ignores) {
                return Err(TestCaseError::fail(format!("linker-diff failed:\n{diff}")));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Generator B: .data.rel.ro / COPY Relocation / RELR / TEXTREL Matrix
// ============================================================================

#[derive(Clone, Debug)]
struct GenBConfig {
    arch: TargetArch,
    mode: u8, // 0 = no-pie dynamic, 1 = pie dynamic, 2 = shared
    sym_align: u64,
    sym_size: u64,
    use_relro_sec: bool,
    combreloc: bool,
    pack_relr: bool,
    relro: bool,
    bind_now: bool,
    ro_reloc: bool,
    allow_textrel: bool,
    use_ifunc: bool,
    num_rel_slots: usize,
}

fn gen_b_strategy() -> impl Strategy<Value = GenBConfig> {
    (
        (
            prop_oneof![Just(TargetArch::X86_64), Just(TargetArch::I386)],
            0u8..3u8,
            prop_oneof![Just(1u64), Just(4), Just(8), Just(16), Just(32), Just(64)],
            prop_oneof![Just(4u64), Just(8), Just(16), Just(24), Just(32), Just(40)],
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
        ),
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            1usize..=6usize,
        ),
    )
        .prop_map(
            |(
                (arch, mode, sym_align, sym_size, use_relro_sec, combreloc, pack_relr),
                (relro, bind_now, ro_reloc, allow_textrel, use_ifunc, num_rel_slots),
            )| GenBConfig {
                arch,
                mode,
                sym_align,
                sym_size,
                use_relro_sec,
                combreloc,
                pack_relr,
                relro,
                bind_now,
                ro_reloc,
                allow_textrel,
                use_ifunc,
                num_rel_slots,
            },
        )
}

fn check_gen_b(cfg: &GenBConfig) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Build a DSO exporting `dso_relro_obj` and `dso_data_obj` at aligned offsets.
    let mut dso_obj = Object::new(
        BinaryFormat::Elf,
        cfg.arch.object_arch(),
        Endianness::Little,
    );
    let relro_sec = dso_obj.section_id(StandardSection::ReadOnlyDataWithRel);
    let data_sec = dso_obj.section_id(StandardSection::Data);
    let target_sec = if cfg.use_relro_sec {
        relro_sec
    } else {
        data_sec
    };

    // Add leading filler to create non-zero symbol value alignment tests.
    let lead = dso_obj.append_section_data(target_sec, &[0u8; 8], cfg.sym_align.max(32));
    let _ = lead;
    let payload = vec![0xab_u8; cfg.sym_size as usize];
    let sym = dso_obj.add_symbol(Symbol {
        name: b"dso_obj".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: elf_symbol_flags(elf::STB_GLOBAL, elf::STT_OBJECT, elf::STV_DEFAULT),
    });
    dso_obj.add_symbol_data(sym, target_sec, &payload, cfg.sym_align);
    let dso_obj_path = dir.path().join("dso.o");
    write_bytes(&dso_obj_path, &dso_obj.write().expect("write dso.o"));

    let dso_so_path = dir.path().join("libdep.so");
    let dso_res = run_elyld(&[
        "-m".into(),
        cfg.arch.emulation().into(),
        "-shared".into(),
        "--hash-style=gnu".into(),
        "-soname".into(),
        "libdep.so".into(),
        dso_obj_path.to_string_lossy().into_owned(),
        "-o".into(),
        dso_so_path.to_string_lossy().into_owned(),
    ]);
    prop_assert!(dso_res.success, "dso link failed: {}", dso_res.stderr);

    // 2. Build main object referencing `dso_obj` plus local RELRO/RW pointer slots (triggers COPY &
    //    RELR) and optionally an RO absolute reloc (triggers TEXTREL / -z text parity).
    let mut main_obj = Object::new(
        BinaryFormat::Elf,
        cfg.arch.object_arch(),
        Endianness::Little,
    );
    let m_text = main_obj.section_id(StandardSection::Text);
    let m_ro = main_obj.section_id(StandardSection::ReadOnlyData);
    let m_relro = main_obj.section_id(StandardSection::ReadOnlyDataWithRel);
    let m_data = main_obj.section_id(StandardSection::Data);

    let start = main_obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    main_obj.add_symbol_data(start, m_text, &[0x90, 0xc3], 4);

    let local_target = main_obj.add_symbol(Symbol {
        name: b"local_target".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    main_obj.add_symbol_data(local_target, m_data, &123u32.to_le_bytes(), 8);

    // Multiple adjacent + gapped relative relocations to exercise RELR bitmaps and DT_RELACOUNT.
    for slot in 0..cfg.num_rel_slots {
        let sec = if slot % 2 == 0 { m_relro } else { m_data };
        if slot % 3 == 2 {
            let _ = main_obj.append_section_data(sec, &[0u8; 16], 8);
        }
        let off = main_obj.append_section_data(
            sec,
            &[0u8; 8][..cfg.arch.addr_bytes()],
            cfg.arch.addr_bytes() as u64,
        );
        let _ = main_obj.add_relocation(
            sec,
            object::write::Relocation {
                offset: off,
                symbol: local_target,
                addend: 0,
                flags: cfg.arch.abs_reloc_flags(),
            },
        );
    }

    if cfg.mode != 2 {
        // Trigger a direct COPY relocation against `dso_obj` (RIP-relative on x86_64,
        // absolute 32-bit `mov disp32, %eax` on i386).
        let dso_ref = main_obj.add_symbol(Symbol {
            name: b"dso_obj".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let pc_off = main_obj.append_section_data(m_text, &[0x8b, 0x05, 0, 0, 0, 0, 0xc3], 4);
        let (reloc_flags, addend) = match cfg.arch {
            TargetArch::X86_64 => (cfg.arch.pc32_reloc_flags(), -4),
            TargetArch::I386 => (cfg.arch.abs_reloc_flags(), 0),
        };
        let _ = main_obj.add_relocation(
            m_text,
            object::write::Relocation {
                offset: pc_off + 2,
                symbol: dso_ref,
                addend,
                flags: reloc_flags,
            },
        );
    }

    if cfg.ro_reloc && (cfg.mode == 1 || cfg.mode == 2) {
        let ro_off = main_obj.append_section_data(
            m_ro,
            &[0u8; 8][..cfg.arch.addr_bytes()],
            cfg.arch.addr_bytes() as u64,
        );
        let _ = main_obj.add_relocation(
            m_ro,
            object::write::Relocation {
                offset: ro_off,
                symbol: local_target,
                addend: 0,
                flags: cfg.arch.abs_reloc_flags(),
            },
        );
    }

    if cfg.use_ifunc {
        let ifunc_sym = main_obj.add_symbol(Symbol {
            name: b"ifunc_target".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: elf_symbol_flags(elf::STB_LOCAL, elf::STT_GNU_IFUNC, elf::STV_DEFAULT),
        });
        main_obj.add_symbol_data(ifunc_sym, m_text, &[0x31, 0xc0, 0xc3], 4);
        let ifunc_slot = main_obj.append_section_data(
            m_data,
            &[0u8; 8][..cfg.arch.addr_bytes()],
            cfg.arch.addr_bytes() as u64,
        );
        let _ = main_obj.add_relocation(
            m_data,
            object::write::Relocation {
                offset: ifunc_slot,
                symbol: ifunc_sym,
                addend: 0,
                flags: cfg.arch.abs_reloc_flags(),
            },
        );
    }

    let main_obj_path = dir.path().join("main.o");
    write_bytes(&main_obj_path, &main_obj.write().expect("write main.o"));

    let build_args = |out: &Path| {
        let mut args = vec![
            "-m".into(),
            cfg.arch.emulation().into(),
            "--hash-style=gnu".into(),
        ];
        match cfg.mode {
            0 => {
                args.push("-no-pie".into());
                args.push("--dynamic-linker".into());
                args.push(cfg.arch.dynamic_linker().into());
            }
            1 => {
                args.push("-pie".into());
                args.push("--dynamic-linker".into());
                args.push(cfg.arch.dynamic_linker().into());
            }
            _ => args.push("-shared".into()),
        }
        args.push("-z".into());
        args.push(
            if cfg.combreloc {
                "combreloc"
            } else {
                "nocombreloc"
            }
            .into(),
        );
        args.push("-z".into());
        args.push(
            if cfg.pack_relr {
                "pack-relative-relocs"
            } else {
                "nopack-relative-relocs"
            }
            .into(),
        );
        args.push("-z".into());
        args.push(if cfg.relro { "relro" } else { "norelro" }.into());
        args.push("-z".into());
        args.push(if cfg.bind_now { "now" } else { "lazy" }.into());
        args.push("-z".into());
        args.push(if cfg.allow_textrel { "notext" } else { "text" }.into());
        args.push(main_obj_path.to_string_lossy().into_owned());
        if cfg.mode != 2 {
            args.push(dso_so_path.to_string_lossy().into_owned());
        }
        args.push("-o".into());
        args.push(out.to_string_lossy().into_owned());
        args
    };

    let has_ld_bfd = ld_bfd_supports(cfg.arch);
    let elyld_out = dir.path().join("bin.elyld");
    let ld_out = dir.path().join("bin.ld");
    let elyld_res = run_elyld(&build_args(&elyld_out));
    if has_ld_bfd {
        let ld_res = run_ld_bfd(&build_args(&ld_out));

        prop_assert_eq!(
            elyld_res.success,
            ld_res.success,
            "Gen B accept/reject mismatch!\nelyld: {}\nld.bfd: {}",
            elyld_res.stderr,
            ld_res.stderr
        );
    }

    if elyld_res.success {
        // elfutils 0.195 `eu-elflint` scans `.rela.*`/`.rel.*` (not `.relr.dyn`) to decide
        // whether `DT_TEXTREL` is needed, so it flags GNU ld and ElyLD alike when a read-only
        // section relocation is packed into `.relr.dyn`.
        let extra_lint_ignores: &[&str] = if cfg.pack_relr && cfg.ro_reloc && cfg.allow_textrel {
            &["text relocation flag set but not needed"]
        } else {
            &[]
        };
        if let Err(err) = check_eu_elflint_with_ignores(&elyld_out, extra_lint_ignores) {
            return Err(TestCaseError::fail(format!("eu-elflint failed: {err}")));
        }
        if has_ld_bfd && cfg.arch == TargetArch::X86_64 {
            let mut diff_ignores = vec![
                "dynsym.dso_obj*",
                ".dynamic.DT_RUNPATH",
                "section.rela.*",
                "section.rel.*",
            ];
            if cfg.use_ifunc {
                // ElyLD emits eager `.plt.got` indirection + `DF_BIND_NOW`/`DF_1_NOW` for
                // non-empty `.rela.plt` (`ifunc-address-equality.c`, `nopie-rela-plt-bind-now.c`).
                diff_ignores.push("rel.extra-plt-got");
                diff_ignores.push(".dynamic.DT_FLAGS.BIND_NOW");
                diff_ignores.push(".dynamic.DT_FLAGS_1.NOW");
            }
            if let Err(diff) = check_linker_diff(&elyld_out, &ld_out, &diff_ignores) {
                return Err(TestCaseError::fail(format!("linker-diff failed:\n{diff}")));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Generator C: PT_TLS Variant II Layout & Live Execution Matrix
// ============================================================================

#[derive(Clone, Debug)]
struct GenCConfig {
    arch: TargetArch,
    tdata_align: u64,
    tdata_bytes: Vec<u8>,
    tbss_align: u64,
    tbss_size: u64,
    use_pie: bool,
    query_tbss: bool,
}

fn gen_c_strategy() -> impl Strategy<Value = GenCConfig> {
    (
        prop_oneof![Just(TargetArch::X86_64), Just(TargetArch::I386)],
        prop_oneof![Just(1u64), Just(4), Just(8), Just(16), Just(32), Just(64)],
        prop_oneof![Just(0usize), Just(1), Just(7), Just(16), Just(33)],
        prop_oneof![Just(1u64), Just(4), Just(8), Just(16), Just(32), Just(64)],
        prop_oneof![Just(0u64), Just(1), Just(9), Just(16), Just(40)],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_filter(
            "at least one non-empty TLS section",
            |(_, _, td_len, _, tb_sz, _, _)| *td_len > 0 || *tb_sz > 0,
        )
        .prop_map(
            |(arch, tdata_align, td_len, tbss_align, tbss_size, use_pie, query_tbss)| GenCConfig {
                arch,
                tdata_align,
                tdata_bytes: (0..td_len).map(|i| 0x10_u8.wrapping_add(i as u8)).collect(),
                tbss_align,
                tbss_size,
                use_pie,
                query_tbss,
            },
        )
}

fn check_gen_c(cfg: &GenCConfig) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().expect("tempdir");

    let mut obj = Object::new(
        BinaryFormat::Elf,
        cfg.arch.object_arch(),
        Endianness::Little,
    );
    let text = obj.section_id(StandardSection::Text);

    let tdata_sym = if cfg.tdata_bytes.is_empty() {
        None
    } else {
        let tdata = obj.section_id(StandardSection::Tls);
        let sym = obj.add_symbol(Symbol {
            name: b"tls_var_data".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(sym, tdata, &cfg.tdata_bytes, cfg.tdata_align);
        Some(sym)
    };

    let tbss_sym = if cfg.tbss_size > 0 {
        let tbss = obj.section_id(StandardSection::UninitializedTls);
        let sym = obj.add_symbol(Symbol {
            name: b"tls_var_bss".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_bss(sym, tbss, cfg.tbss_size, cfg.tbss_align);
        Some(sym)
    } else {
        None
    };

    let chosen_sym = if cfg.query_tbss {
        tbss_sym.or(tdata_sym).unwrap()
    } else {
        tdata_sym.or(tbss_sym).unwrap()
    };

    let start = obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });

    match cfg.arch {
        TargetArch::X86_64 => {
            // movl $sym@TPOFF, %edi; neg %edi; and $0x3f, %edi; mov $231, %eax; syscall
            let code = [
                0xbf, 0, 0, 0, 0, // mov $imm32, %edi (R_X86_64_TPOFF32 at +1)
                0xf7, 0xdf, // neg %edi
                0x83, 0xe7, 0x3f, // and $0x3f, %edi
                0xb8, 231, 0, 0, 0, // mov $231, %eax
                0x0f, 0x05, // syscall
            ];
            let code_off = obj.add_symbol_data(start, text, &code, 16);
            let _ = obj.add_relocation(
                text,
                object::write::Relocation {
                    offset: code_off + 1,
                    symbol: chosen_sym,
                    addend: 0,
                    flags: RelocationFlags::Elf {
                        r_type: elf::R_X86_64_TPOFF32,
                    },
                },
            );
        }
        TargetArch::I386 => {
            // movl $sym@TPOFF, %ebx; neg %ebx; and $0x3f, %ebx; mov $1, %eax; int $0x80
            let code = [
                0xbb, 0, 0, 0, 0, // mov $imm32, %ebx (R_386_TLS_LE at +1)
                0xf7, 0xdb, // neg %ebx
                0x83, 0xe3, 0x3f, // and $0x3f, %ebx
                0xb8, 1, 0, 0, 0, // mov $1, %eax
                0xcd, 0x80, // int $0x80
            ];
            let code_off = obj.add_symbol_data(start, text, &code, 16);
            let _ = obj.add_relocation(
                text,
                object::write::Relocation {
                    offset: code_off + 1,
                    symbol: chosen_sym,
                    addend: 0,
                    flags: RelocationFlags::Elf {
                        r_type: elf::R_386_TLS_LE,
                    },
                },
            );
        }
    }

    let obj_path = dir.path().join("tls.o");
    write_bytes(&obj_path, &obj.write().expect("write tls.o"));

    let build_args = |out: &Path| {
        let mut args = vec!["-m".into(), cfg.arch.emulation().into()];
        if cfg.use_pie {
            args.push("-pie".into());
            args.push("--dynamic-linker".into());
            args.push(cfg.arch.dynamic_linker().into());
            args.push("--hash-style=gnu".into());
            args.push("-z".into());
            args.push("relro".into());
            args.push("-z".into());
            args.push("now".into());
        } else {
            args.push("-static".into());
        }
        args.push(obj_path.to_string_lossy().into_owned());
        args.push("-o".into());
        args.push(out.to_string_lossy().into_owned());
        args
    };

    let has_ld_bfd = ld_bfd_supports(cfg.arch);
    let elyld_out = dir.path().join("tls.elyld");
    let ld_out = dir.path().join("tls.ld");
    let elyld_res = run_elyld(&build_args(&elyld_out));
    prop_assert!(
        elyld_res.success,
        "elyld tls link failed: {}",
        elyld_res.stderr
    );
    if has_ld_bfd {
        let ld_res = run_ld_bfd(&build_args(&ld_out));
        prop_assert!(ld_res.success, "ld.bfd tls link failed: {}", ld_res.stderr);
    }

    if let Err(err) = check_eu_elflint(&elyld_out) {
        return Err(TestCaseError::fail(format!("eu-elflint failed: {err}")));
    }
    if has_ld_bfd && cfg.arch == TargetArch::X86_64 {
        let mut diff_ignores = vec!["section.tdata.alignment"];
        if cfg.tdata_align.max(cfg.tbss_align) < 8 {
            // `linker-diff::elf_get_tls_tp_offset` rounds Variant II TLS block size up to
            // `pointer_alignment` (8), whereas GNU `ld` uses `PT_TLS.p_align` when `< 8`.
            diff_ignores.push("rel.referent-mismatch");
        }
        if let Err(diff) = check_linker_diff(&elyld_out, &ld_out, &diff_ignores) {
            return Err(TestCaseError::fail(format!("linker-diff failed:\n{diff}")));
        }
    }

    // Verify Variant II TPOFF32 directly against PT_TLS + glibc dl-tls block formula
    // and native machine-code execution.
    {
        use object::read::elf::{ElfFile32, ElfFile64, ProgramHeader as _};
        use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
        let bytes = std::fs::read(&elyld_out).expect("read tls.elyld");
        let le = object::LittleEndian;
        let (p_vaddr, p_filesz, p_memsz, p_align, sym_tls_off, text_bytes) = match cfg.arch {
            TargetArch::X86_64 => {
                let parsed =
                    ElfFile64::<object::LittleEndian>::parse(&*bytes).expect("parse tls.elyld");
                let tls_hdr = parsed
                    .elf_program_headers()
                    .iter()
                    .find(|h| h.p_type(le) == elf::PT_TLS)
                    .expect("PT_TLS segment must exist");
                let chosen_name = if cfg.query_tbss && tbss_sym.is_some() {
                    "tls_var_bss"
                } else if tdata_sym.is_some() {
                    "tls_var_data"
                } else {
                    "tls_var_bss"
                };
                let sym = parsed
                    .symbols()
                    .find(|s| s.name() == Ok(chosen_name))
                    .expect("chosen TLS symbol in .symtab");
                let text_sec = parsed.section_by_name(".text").expect(".text section");
                (
                    tls_hdr.p_vaddr(le),
                    tls_hdr.p_filesz(le),
                    tls_hdr.p_memsz(le),
                    tls_hdr.p_align(le).max(1),
                    sym.address(),
                    text_sec.data().expect(".text bytes").to_vec(),
                )
            }
            TargetArch::I386 => {
                let parsed =
                    ElfFile32::<object::LittleEndian>::parse(&*bytes).expect("parse tls.elyld");
                let tls_hdr = parsed
                    .elf_program_headers()
                    .iter()
                    .find(|h| h.p_type(le) == elf::PT_TLS)
                    .expect("PT_TLS segment must exist");
                let chosen_name = if cfg.query_tbss && tbss_sym.is_some() {
                    "tls_var_bss"
                } else if tdata_sym.is_some() {
                    "tls_var_data"
                } else {
                    "tls_var_bss"
                };
                let sym = parsed
                    .symbols()
                    .find(|s| s.name() == Ok(chosen_name))
                    .expect("chosen TLS symbol in .symtab");
                let text_sec = parsed.section_by_name(".text").expect(".text section");
                (
                    u64::from(tls_hdr.p_vaddr(le)),
                    u64::from(tls_hdr.p_filesz(le)),
                    u64::from(tls_hdr.p_memsz(le)),
                    u64::from(tls_hdr.p_align(le)).max(1),
                    sym.address(),
                    text_sec.data().expect(".text bytes").to_vec(),
                )
            }
        };

        prop_assert!(p_filesz <= p_memsz);
        prop_assert_eq!(
            p_vaddr % p_align,
            0,
            "PT_TLS p_vaddr not aligned to p_align"
        );
        let glibc_block_size = p_memsz.next_multiple_of(p_align);

        let chosen_align = if cfg.query_tbss && tbss_sym.is_some() || tdata_sym.is_none() {
            cfg.tbss_align
        } else {
            cfg.tdata_align
        };
        let expected_tpoff = (sym_tls_off as i64 - glibc_block_size as i64) as i32;

        // Verify `_start` instruction patched with exact Variant II TPOFF32.
        let expected_opcode = match cfg.arch {
            TargetArch::X86_64 => 0xbf,
            TargetArch::I386 => 0xbb,
        };
        prop_assert!(text_bytes.len() >= 5 && text_bytes[0] == expected_opcode);
        let patched_tpoff = i32::from_le_bytes(text_bytes[1..5].try_into().unwrap());
        prop_assert_eq!(
            patched_tpoff,
            expected_tpoff,
            "TPOFF32 mismatch vs glibc dl-tls Variant II (sym_off=0x{:x}, block_sz=0x{:x}, align={})",
            sym_tls_off,
            glibc_block_size,
            p_align
        );
        prop_assert!(patched_tpoff < 0);
        prop_assert_eq!((-i64::from(patched_tpoff)) as u64 % chosen_align, 0);

        if !cfg.use_pie && cfg!(target_arch = "x86_64") {
            let elyld_run = Command::new(&elyld_out)
                .status()
                .expect("run elyld tls binary");
            let expected_exit = ((-i64::from(expected_tpoff)) as u64 & 0x3f) as i32;
            prop_assert_eq!(
                elyld_run.code(),
                Some(expected_exit),
                "native TLS TPOFF execution exited with {:?}, expected {}",
                elyld_run.code(),
                expected_exit
            );
            if has_ld_bfd {
                let ld_run = Command::new(&ld_out)
                    .status()
                    .expect("run ld.bfd tls binary");
                // Verify ld.bfd's binary also matches its own PT_TLS Variant II block size (ld.bfd
                // may omit input-section tail padding inside .tdata while ElyLD rounds
                // Section::capacity).
                let ld_bytes = std::fs::read(&ld_out).expect("read tls.ld");
                let ld_expected_exit = match cfg.arch {
                    TargetArch::X86_64 => {
                        let parsed = ElfFile64::<object::LittleEndian>::parse(&*ld_bytes)
                            .expect("parse tls.ld");
                        let tls = parsed
                            .elf_program_headers()
                            .iter()
                            .find(|h| h.p_type(le) == elf::PT_TLS)
                            .expect("ld PT_TLS");
                        let chosen_name = if cfg.query_tbss && tbss_sym.is_some() {
                            "tls_var_bss"
                        } else if tdata_sym.is_some() {
                            "tls_var_data"
                        } else {
                            "tls_var_bss"
                        };
                        let sym_off = parsed
                            .symbols()
                            .find(|s| s.name() == Ok(chosen_name))
                            .expect("ld tls sym")
                            .address();
                        let blk = tls.p_memsz(le).next_multiple_of(tls.p_align(le).max(1));
                        let tpoff = (sym_off as i64 - blk as i64) as i32;
                        ((-i64::from(tpoff)) as u64 & 0x3f) as i32
                    }
                    TargetArch::I386 => {
                        let parsed = ElfFile32::<object::LittleEndian>::parse(&*ld_bytes)
                            .expect("parse tls.ld");
                        let tls = parsed
                            .elf_program_headers()
                            .iter()
                            .find(|h| h.p_type(le) == elf::PT_TLS)
                            .expect("ld PT_TLS");
                        let chosen_name = if cfg.query_tbss && tbss_sym.is_some() {
                            "tls_var_bss"
                        } else if tdata_sym.is_some() {
                            "tls_var_data"
                        } else {
                            "tls_var_bss"
                        };
                        let sym_off = parsed
                            .symbols()
                            .find(|s| s.name() == Ok(chosen_name))
                            .expect("ld tls sym")
                            .address();
                        let blk = u64::from(tls.p_memsz(le))
                            .next_multiple_of(u64::from(tls.p_align(le)).max(1));
                        let tpoff = (sym_off as i64 - blk as i64) as i32;
                        ((-i64::from(tpoff)) as u64 & 0x3f) as i32
                    }
                };
                prop_assert_eq!(
                    ld_run.code(),
                    Some(ld_expected_exit),
                    "ld.bfd TLS binary exited with {:?}, expected {}",
                    ld_run.code(),
                    ld_expected_exit
                );
            }
        }
    }

    // Also validate -shared TLS object parity (disallowed static TPOFF32 on x86_64, allowed
    // R_386_TLS_LE -> R_386_TLS_TPOFF on i386 unless -z text).
    if cfg.arch == TargetArch::X86_64 {
        let so_out = dir.path().join("tls.so");
        let so_res = run_elyld(&[
            "-m".into(),
            cfg.arch.emulation().into(),
            "-shared".into(),
            "--hash-style=gnu".into(),
            obj_path.to_string_lossy().into_owned(),
            "-o".into(),
            so_out.to_string_lossy().into_owned(),
        ]);
        prop_assert!(
            !so_res.success,
            "x86_64 static TPOFF32 must be rejected in -shared"
        );
        if has_ld_bfd {
            let ld_so_out = dir.path().join("tls.ld.so");
            let ld_so_res = run_ld_bfd(&[
                "-m".into(),
                cfg.arch.emulation().into(),
                "-shared".into(),
                obj_path.to_string_lossy().into_owned(),
                "-o".into(),
                ld_so_out.to_string_lossy().into_owned(),
            ]);
            prop_assert_eq!(so_res.success, ld_so_res.success);
        }
    }

    Ok(())
}

// ============================================================================
// Generator D: Linker Script & Partial Link (-r) Two-Stage Matrix
// ============================================================================

#[derive(Clone, Debug)]
struct GenDConfig {
    arch: TargetArch,
    align_pow: u64,
    fold_nobits_into_data: bool,
    use_at_lma: bool,
    discard_debug_with_relocs: bool,
    final_pie: bool,
}

fn gen_d_strategy() -> impl Strategy<Value = GenDConfig> {
    (
        prop_oneof![Just(TargetArch::X86_64), Just(TargetArch::I386)],
        prop_oneof![Just(4u64), Just(8), Just(16), Just(32), Just(64)],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(
                arch,
                align_pow,
                fold_nobits_into_data,
                use_at_lma,
                discard_debug_with_relocs,
                final_pie,
            )| GenDConfig {
                arch,
                align_pow,
                fold_nobits_into_data,
                use_at_lma,
                discard_debug_with_relocs,
                final_pie,
            },
        )
}

fn emit_gen_d_objects(arch: TargetArch) -> (Vec<u8>, Vec<u8>) {
    let mut o1 = Object::new(BinaryFormat::Elf, arch.object_arch(), Endianness::Little);
    let text1 = o1.section_id(StandardSection::Text);
    let data1 = o1.section_id(StandardSection::Data);
    let bss1 = o1.section_id(StandardSection::UninitializedData);
    let start = o1.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    o1.add_symbol_data(start, text1, &[0x90, 0xc3], 4);
    let d1 = o1.add_symbol(Symbol {
        name: b"d1".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    o1.add_symbol_data(d1, data1, &[1, 2, 3, 4], 8);
    let b1 = o1.add_symbol(Symbol {
        name: b"b1".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    o1.add_symbol_bss(b1, bss1, 16, 16);

    // Put a `.custom_discard` section whose symbol is referenced from `.debug_info`,
    // exercising partial-link discarded-section relocation cleanup (`r_type=0, r_sym=0`).
    let disc_sec = o1.add_section(vec![], b".discard_me".to_vec(), SectionKind::Data);
    let disc_sym = o1.add_symbol(Symbol {
        name: b"disc_sym".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    o1.add_symbol_data(disc_sym, disc_sec, &[0xfe, 0xed], 4);
    let dbg_sec = o1.add_section(vec![], b".debug_test".to_vec(), SectionKind::Debug);
    let dbg_off = o1.append_section_data(
        dbg_sec,
        &[0u8; 8][..arch.addr_bytes()],
        arch.addr_bytes() as u64,
    );
    let _ = o1.add_relocation(
        dbg_sec,
        object::write::Relocation {
            offset: dbg_off,
            symbol: disc_sym,
            addend: 0,
            flags: arch.abs_reloc_flags(),
        },
    );

    let mut o2 = Object::new(BinaryFormat::Elf, arch.object_arch(), Endianness::Little);
    let data2 = o2.section_id(StandardSection::Data);
    let d1_ref = o2.add_symbol(Symbol {
        name: b"d1".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let off2 = o2.append_section_data(
        data2,
        &[0u8; 8][..arch.addr_bytes()],
        arch.addr_bytes() as u64,
    );
    let _ = o2.add_relocation(
        data2,
        object::write::Relocation {
            offset: off2,
            symbol: d1_ref,
            addend: 0,
            flags: arch.abs_reloc_flags(),
        },
    );

    (
        o1.write().expect("write o1.o"),
        o2.write().expect("write o2.o"),
    )
}

fn check_gen_d(cfg: &GenDConfig) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let (b1, b2) = emit_gen_d_objects(cfg.arch);
    let o1_path = dir.path().join("o1.o");
    let o2_path = dir.path().join("o2.o");
    write_bytes(&o1_path, &b1);
    write_bytes(&o2_path, &b2);

    // Stage 1: Partial link (-r) with optional /DISCARD/ script and ALIGN.
    let partial_script = dir.path().join("partial.ld");
    let discard_rule = if cfg.discard_debug_with_relocs {
        "/DISCARD/ : { *(.discard_me) }\n"
    } else {
        ""
    };
    let nobits_rule = if cfg.fold_nobits_into_data {
        format!(
            "  .data : ALIGN({}) {{ *(.data*) *(.bss*) }}\n",
            cfg.align_pow
        )
    } else {
        format!(
            "  .data : ALIGN({}) {{ *(.data*) }}\n  .bss : ALIGN({}) {{ *(.bss*) }}\n",
            cfg.align_pow, cfg.align_pow
        )
    };
    let r_script_text =
        format!("SECTIONS {{\n  .text : {{ *(.text*) }}\n{nobits_rule}{discard_rule}}}\n");
    write_bytes(&partial_script, r_script_text.as_bytes());

    let r_elyld = dir.path().join("combined.elyld.o");
    let r_ld = dir.path().join("combined.ld.o");
    let make_r_args = |out: &Path| {
        vec![
            "-m".into(),
            cfg.arch.emulation().into(),
            "-r".into(),
            "-T".into(),
            partial_script.to_string_lossy().into_owned(),
            o1_path.to_string_lossy().into_owned(),
            o2_path.to_string_lossy().into_owned(),
            "-o".into(),
            out.to_string_lossy().into_owned(),
        ]
    };

    let has_ld_bfd = ld_bfd_supports(cfg.arch);
    let r_elyld_res = run_elyld(&make_r_args(&r_elyld));
    if has_ld_bfd {
        let r_ld_res = run_ld_bfd(&make_r_args(&r_ld));
        prop_assert_eq!(
            r_elyld_res.success,
            r_ld_res.success,
            "-r stage mismatch!\nelyld: {}\nld.bfd: {}",
            r_elyld_res.stderr,
            r_ld_res.stderr
        );
    }
    if !r_elyld_res.success {
        return Ok(());
    }

    if !cfg.discard_debug_with_relocs
        && let Err(err) = check_eu_elflint(&r_elyld)
    {
        return Err(TestCaseError::fail(format!(
            "eu-elflint on -r failed: {err}"
        )));
    }

    // Stage 2: Final link from `-r` object with a replacing script testing ALIGN, AT(), KEEP,
    // PROVIDE.
    let final_script = dir.path().join("final.ld");
    let at_clause = if cfg.use_at_lma { " AT(0x800000)" } else { "" };
    let text_base = if cfg.final_pie { "0x0" } else { "0x400000" };
    let final_script_text = format!(
        "ENTRY(_start)\nSECTIONS {{\n  . = {text_base} + SIZEOF_HEADERS;\n  .text : ALIGN({align}) {{ KEEP(*(.text*)) }}\n  . = ALIGN(0x1000);\n  .data :{at} ALIGN({align}) {{ PROVIDE(script_data_start = .); *(.data*) }}\n  .bss : ALIGN({align}) {{ *(.bss*) }}\n  /DISCARD/ : {{ *(.discard_me) }}\n}}\n",
        align = cfg.align_pow,
        at = at_clause,
    );
    write_bytes(&final_script, final_script_text.as_bytes());

    let f_elyld = dir.path().join("final.elyld");
    let f_ld = dir.path().join("final.ld");
    let make_final_args = |inp: &Path, out: &Path| {
        let mut args = vec!["-m".into(), cfg.arch.emulation().into()];
        if cfg.final_pie {
            args.push("-pie".into());
            args.push("--dynamic-linker".into());
            args.push(cfg.arch.dynamic_linker().into());
            args.push("--hash-style=gnu".into());
        } else {
            args.push("-static".into());
        }
        args.extend([
            "-T".into(),
            final_script.to_string_lossy().into_owned(),
            inp.to_string_lossy().into_owned(),
            "-o".into(),
            out.to_string_lossy().into_owned(),
        ]);
        args
    };

    let f_elyld_res = run_elyld(&make_final_args(&r_elyld, &f_elyld));
    if has_ld_bfd {
        let f_ld_res = run_ld_bfd(&make_final_args(&r_ld, &f_ld));
        prop_assert_eq!(
            f_elyld_res.success,
            f_ld_res.success,
            "final stage mismatch!\nelyld: {}\nld.bfd: {}",
            f_elyld_res.stderr,
            f_ld_res.stderr
        );
    }

    if f_elyld_res.success {
        if let Err(err) = check_eu_elflint(&f_elyld) {
            return Err(TestCaseError::fail(format!(
                "eu-elflint on final failed: {err}"
            )));
        }
        if has_ld_bfd
            && cfg.arch == TargetArch::X86_64
            && let Err(diff) = check_linker_diff(
                &f_elyld,
                &f_ld,
                &[
                    "header.type",
                    "dynsym.*",
                    ".dynamic.DT_RUNPATH",
                    "section.note.*",
                    "segment.LOAD.*",
                ],
            )
        {
            return Err(TestCaseError::fail(format!("linker-diff failed:\n{diff}")));
        }
    }

    Ok(())
}

// ============================================================================
// Registered Cargo Tests
// ============================================================================

#[test]
fn common_archive_override_regressions() {
    // Regression 1 (ci-opensuse-amd64): SHN_COMMON in obj0.o must extract strong non-common
    // definition in liba.a(m0.o), exposing m0.o's undefined `sym_b` under -static.
    let reg1 = vec![
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_a",
                    kind: DefKind::Strong,
                    vis: elf::STV_DEFAULT.0,
                    val: 4,
                },
                SymSpec {
                    name: "sym_c",
                    kind: DefKind::Common(8, 16),
                    vis: elf::STV_PROTECTED.0,
                    val: 193,
                },
            ],
            refs: vec![],
            in_archive: true,
        },
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_a",
                    kind: DefKind::Weak,
                    vis: elf::STV_PROTECTED.0,
                    val: 174,
                },
                SymSpec {
                    name: "sym_c",
                    kind: DefKind::Strong,
                    vis: elf::STV_PROTECTED.0,
                    val: 169,
                },
            ],
            refs: vec!["sym_a", "sym_b"],
            in_archive: true,
        },
    ];
    check_gen_a(TargetArch::X86_64, 0, false, false, &reg1)
        .expect("COMMON must extract strong archive override (regression 1)");

    // Regression 2 (ci-arch-cross-amd64): SHN_COMMON in obj0.o must extract COMDAT strong
    // definition in liba.a(m0.o), preserving 8-byte .data alignment parity with ld.bfd.
    let reg2 = vec![
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_a",
                    kind: DefKind::Strong,
                    vis: elf::STV_DEFAULT.0,
                    val: 1,
                },
                SymSpec {
                    name: "sym_b",
                    kind: DefKind::Common(4, 4),
                    vis: elf::STV_DEFAULT.0,
                    val: 1,
                },
            ],
            refs: vec!["sym_a", "sym_b"],
            in_archive: false,
        },
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_b",
                    kind: DefKind::Comdat,
                    vis: elf::STV_PROTECTED.0,
                    val: 13,
                },
                SymSpec {
                    name: "sym_c",
                    kind: DefKind::Weak,
                    vis: elf::STV_INTERNAL.0,
                    val: 422,
                },
            ],
            refs: vec!["sym_a", "sym_a"],
            in_archive: true,
        },
    ];
    check_gen_a(TargetArch::X86_64, 0, false, false, &reg2)
        .expect("COMMON must extract COMDAT archive override (regression 2)");
}

#[test]
fn protected_archive_reference_regression() {
    // ci-alpine-amd64 (GNU ld 2.45.1): an absolute reference from obj0.o to a weak protected
    // `sym_a` extracted from liba.a(m0.o) under -shared. The protected definition must be bound
    // locally with a relative relocation, which old ld.bfd emits as a symbolic `R_X86_64_64`.
    let specs = vec![
        ObjSpec {
            defs: vec![SymSpec {
                name: "sym_b",
                kind: DefKind::Strong,
                vis: elf::STV_DEFAULT.0,
                val: 1,
            }],
            refs: vec!["sym_a", "sym_b"],
            in_archive: false,
        },
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_a",
                    kind: DefKind::Weak,
                    vis: elf::STV_PROTECTED.0,
                    val: 251,
                },
                SymSpec {
                    name: "sym_c",
                    kind: DefKind::Comdat,
                    vis: elf::STV_PROTECTED.0,
                    val: 80,
                },
            ],
            refs: vec!["sym_a"],
            in_archive: true,
        },
    ];
    for arch in [TargetArch::X86_64, TargetArch::I386] {
        for whole_archive in [false, true] {
            check_gen_a(arch, 2, whole_archive, false, &specs).unwrap_or_else(|e| {
                panic!("protected archive reference ({arch:?}, whole={whole_archive}): {e}")
            });
        }
    }
}

#[test]
fn allow_multiple_definition_visibility_merge_regression() {
    // Two strong definitions of `sym_b`, the first default and the second restricted, under
    // `--allow-multiple-definition`. gold, LLD and mold merge the second definition's visibility
    // and bind `sym_b` locally (protected: exported as `STV_PROTECTED`; hidden: not exported).
    // GNU ld skips the duplicate before merging `st_other`, leaving `sym_b` preemptible.
    for vis in [elf::STV_PROTECTED.0, elf::STV_HIDDEN.0, elf::STV_INTERNAL.0] {
        let specs = vec![
            ObjSpec {
                defs: vec![SymSpec {
                    name: "sym_b",
                    kind: DefKind::Strong,
                    vis: elf::STV_DEFAULT.0,
                    val: 1,
                }],
                refs: vec!["sym_b"],
                in_archive: false,
            },
            ObjSpec {
                defs: vec![SymSpec {
                    name: "sym_b",
                    kind: DefKind::Strong,
                    vis,
                    val: 2,
                }],
                refs: vec![],
                in_archive: false,
            },
        ];
        for arch in [TargetArch::X86_64, TargetArch::I386] {
            for mode in [1, 2] {
                check_gen_a(arch, mode, false, true, &specs).unwrap_or_else(|e| {
                    panic!("allow-multiple-definition vis={vis} ({arch:?}, mode={mode}): {e}")
                });
            }
        }
    }
}

#[test]
fn protected_common_comdat_archive_regression() {
    let specs = vec![
        ObjSpec {
            defs: vec![
                SymSpec {
                    name: "sym_b",
                    kind: DefKind::Strong,
                    vis: elf::STV_DEFAULT.0,
                    val: 1,
                },
                SymSpec {
                    name: "sym_c",
                    kind: DefKind::Common(8, 16),
                    vis: elf::STV_DEFAULT.0,
                    val: 142,
                },
            ],
            refs: vec!["sym_b", "sym_a"],
            in_archive: false,
        },
        ObjSpec {
            defs: vec![SymSpec {
                name: "sym_c",
                kind: DefKind::Comdat,
                vis: elf::STV_PROTECTED.0,
                val: 403,
            }],
            refs: vec!["sym_b", "sym_b"],
            in_archive: true,
        },
    ];
    for arch in [TargetArch::X86_64, TargetArch::I386] {
        for whole_archive in [true, false] {
            check_gen_a(arch, 2, whole_archive, true, &specs).unwrap_or_else(|e| {
                panic!("protected common+comdat archive ({arch:?}, whole={whole_archive}): {e}")
            });
        }
    }
}

#[test]
fn prop_gen_a_symbol_archive_visibility() {
    let mut runner = TestRunner::new(prop_config(16));
    runner
        .run(
            &gen_a_strategy(),
            |(arch, mode, whole, allow_mult, specs)| {
                check_gen_a(arch, mode, whole, allow_mult, &specs)
            },
        )
        .unwrap_or_else(|e| panic!("Generator A failed: {e}"));
}

#[test]
fn prop_gen_b_relro_copy_relr_textrel() {
    let mut runner = TestRunner::new(prop_config(16));
    runner
        .run(&gen_b_strategy(), |cfg| check_gen_b(&cfg))
        .unwrap_or_else(|e| panic!("Generator B failed: {e}"));
}

#[test]
fn prop_gen_c_tls_layout_and_exec() {
    let mut runner = TestRunner::new(prop_config(16));
    runner
        .run(&gen_c_strategy(), |cfg| check_gen_c(&cfg))
        .unwrap_or_else(|e| panic!("Generator C failed: {e}"));
}

#[test]
fn prop_gen_d_script_and_partial_link() {
    let mut runner = TestRunner::new(prop_config(16));
    runner
        .run(&gen_d_strategy(), |cfg| check_gen_d(&cfg))
        .unwrap_or_else(|e| panic!("Generator D failed: {e}"));
}

#[test]
fn elflint_gate_x86_64_and_i386_all_output_modes() {
    let dir = tempfile::tempdir().expect("tempdir");

    for arch in [TargetArch::X86_64, TargetArch::I386] {
        let mut obj = Object::new(BinaryFormat::Elf, arch.object_arch(), Endianness::Little);
        let text = obj.section_id(StandardSection::Text);
        let data = obj.section_id(StandardSection::Data);
        let tdata = obj.section_id(StandardSection::Tls);
        let tbss = obj.section_id(StandardSection::UninitializedTls);

        let start = obj.add_symbol(Symbol {
            name: b"_start".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(start, text, &[0x90, 0xc3], 16);

        let exp = obj.add_symbol(Symbol {
            name: b"exported_var".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(exp, data, &42u64.to_le_bytes(), 8);

        let t1 = obj.add_symbol(Symbol {
            name: b"tls_d".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_data(t1, tdata, &[1, 2, 3], 4);

        let t2 = obj.add_symbol(Symbol {
            name: b"tls_b".to_vec(),
            value: 0,
            size: 0,
            kind: SymbolKind::Tls,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        obj.add_symbol_bss(t2, tbss, 24, 32);

        let obj_path = dir.path().join(format!("gate-{}.o", arch.emulation()));
        write_bytes(&obj_path, &obj.write().expect("write gate object"));

        let ver_map = dir.path().join(format!("gate-{}.map", arch.emulation()));
        write_bytes(
            &ver_map,
            b"LIBGATE_1.0 {\n  global: exported_var;\n  local: *;\n};\n",
        );

        let modes: [(&str, Vec<String>); 4] = [
            ("static", vec!["-static".into()]),
            (
                "pie",
                vec![
                    "-pie".into(),
                    "--hash-style=gnu".into(),
                    "-z".into(),
                    "relro".into(),
                    "-z".into(),
                    "now".into(),
                ],
            ),
            (
                "shared",
                vec![
                    "-shared".into(),
                    "--hash-style=gnu".into(),
                    "-z".into(),
                    "relro".into(),
                    "-z".into(),
                    "now".into(),
                    format!("--version-script={}", ver_map.display()),
                ],
            ),
            ("partial", vec!["-r".into()]),
        ];

        for (label, flags) in modes {
            let out = dir
                .path()
                .join(format!("gate-{}-{label}", arch.emulation()));
            let mut args = vec!["-m".into(), arch.emulation().into()];
            args.extend(flags);
            args.push(obj_path.to_string_lossy().into_owned());
            args.push("-o".into());
            args.push(out.to_string_lossy().into_owned());

            let res = run_elyld(&args);
            assert!(
                res.success,
                "{} {label} link failed: {}",
                arch.emulation(),
                res.stderr
            );
            check_eu_elflint(&out).unwrap_or_else(|err| {
                panic!("eu-elflint failed for {} {label}:\n{err}", arch.emulation())
            });
        }
    }
}

#[test]
fn runtime_exec_ifunc_and_relro_parity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    let relro = obj.section_id(StandardSection::ReadOnlyDataWithRel);
    let data = obj.section_id(StandardSection::Data);

    // .data: val = 23u32
    let val_sym = obj.add_symbol(Symbol {
        name: b"val".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    obj.add_symbol_data(val_sym, data, &23u32.to_le_bytes(), 4);

    // .data.rel.ro: rel_ptr = &val (exercising R_X86_64_RELATIVE + PT_GNU_RELRO)
    let rel_ptr_sym = obj.add_symbol(Symbol {
        name: b"rel_ptr".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let rel_ptr_off = obj.add_symbol_data(rel_ptr_sym, relro, &[0u8; 8], 8);
    let _ = obj.add_relocation(
        relro,
        object::write::Relocation {
            offset: rel_ptr_off,
            symbol: val_sym,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 64,
            },
        },
    );

    // target_fn(): mov (%rax), %eax? No, return 23 if rel_ptr was already relocated:
    // Actually let target_fn read `rel_ptr`:
    //   48 8b 05 <rel_ptr-rip>   mov rel_ptr(%rip), %rax
    //   8b 00                    mov (%rax), %eax
    //   c3                       ret
    let target_fn_sym = obj.add_symbol(Symbol {
        name: b"target_fn".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let target_code = [
        0x48, 0x8b, 0x05, 0, 0, 0, 0, // mov rel_ptr(%rip), %rax
        0x8b, 0x00, // mov (%rax), %eax
        0xc3, // ret
    ];
    let target_off = obj.add_symbol_data(target_fn_sym, text, &target_code, 16);
    let _ = obj.add_relocation(
        text,
        object::write::Relocation {
            offset: target_off + 3,
            symbol: rel_ptr_sym,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PC32,
            },
        },
    );

    // ifunc_resolver (STT_GNU_IFUNC): verifies `rel_ptr` is ALREADY relocated before IRELATIVE
    // runs!   48 8b 05 <rel_ptr-rip>   mov rel_ptr(%rip), %rax
    //   8b 00                    mov (%rax), %eax
    //   83 f8 17                 cmp $23, %eax
    //   75 08                    jne fail (returns 0)
    //   48 8d 05 <target_fn-rip> lea target_fn(%rip), %rax
    //   c3                       ret
    // fail:
    //   31 c0                    xor %eax, %eax
    //   c3                       ret
    let ifunc_sym = obj.add_symbol(Symbol {
        name: b"my_ifunc".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: elf_symbol_flags(elf::STB_LOCAL, elf::STT_GNU_IFUNC, elf::STV_DEFAULT),
    });
    let resolver_code = [
        0x48, 0x8b, 0x05, 0, 0, 0, 0, // +3: rel_ptr(%rip)
        0x8b, 0x00, // mov (%rax), %eax
        0x83, 0xf8, 23, // cmp $23, %eax
        0x75, 0x08, // jne +8 (to xor %eax,%eax)
        0x48, 0x8d, 0x05, 0, 0, 0, 0,    // +17: lea target_fn(%rip), %rax
        0xc3, // ret
        0x31, 0xc0, // xor %eax, %eax
        0xc3, // ret
    ];
    let res_off = obj.add_symbol_data(ifunc_sym, text, &resolver_code, 16);
    let _ = obj.add_relocation(
        text,
        object::write::Relocation {
            offset: res_off + 3,
            symbol: rel_ptr_sym,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PC32,
            },
        },
    );
    let _ = obj.add_relocation(
        text,
        object::write::Relocation {
            offset: res_off + 17,
            symbol: target_fn_sym,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PC32,
            },
        },
    );

    // .data: fn_ptr = &my_ifunc (R_X86_64_IRELATIVE)
    let fn_ptr_sym = obj.add_symbol(Symbol {
        name: b"fn_ptr".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let fn_ptr_off = obj.add_symbol_data(fn_ptr_sym, data, &[0u8; 8], 8);
    let _ = obj.add_relocation(
        data,
        object::write::Relocation {
            offset: fn_ptr_off,
            symbol: ifunc_sym,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 64,
            },
        },
    );

    // _start:
    //   48 8b 05 <fn_ptr-rip>    mov fn_ptr(%rip), %rax
    //   ff d0                    call *%rax
    //   89 c7                    mov %eax, %edi
    //   b8 e7 00 00 00           mov $231, %eax
    //   0f 05                    syscall
    let start = obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let start_code = [
        0x48, 0x8b, 0x05, 0, 0, 0, 0, // +3: fn_ptr(%rip)
        0xff, 0xd0, // call *%rax
        0x89, 0xc7, // mov %eax, %edi
        0xb8, 231, 0, 0, 0, // mov $231, %eax
        0x0f, 0x05, // syscall
    ];
    let start_off = obj.add_symbol_data(start, text, &start_code, 16);
    let _ = obj.add_relocation(
        text,
        object::write::Relocation {
            offset: start_off + 3,
            symbol: fn_ptr_sym,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PC32,
            },
        },
    );

    let obj_path = dir.path().join("ifunc.o");
    write_bytes(&obj_path, &obj.write().expect("write ifunc.o"));

    let can_exec =
        cfg!(target_arch = "x86_64") && Path::new(TargetArch::X86_64.dynamic_linker()).exists();
    let has_ld_bfd = ld_bfd_supports(TargetArch::X86_64);

    for pack_relr in [false, true] {
        let out_elyld = dir.path().join(format!("ifunc-relr-{pack_relr}.elyld"));
        let out_ld = dir.path().join(format!("ifunc-relr-{pack_relr}.ld"));
        let make_args = |out: &Path| {
            vec![
                "-m".into(),
                "elf_x86_64".into(),
                "-pie".into(),
                "--dynamic-linker".into(),
                TargetArch::X86_64.dynamic_linker().into(),
                "--hash-style=gnu".into(),
                "-z".into(),
                "relro".into(),
                "-z".into(),
                "now".into(),
                "-z".into(),
                if pack_relr {
                    "pack-relative-relocs"
                } else {
                    "nopack-relative-relocs"
                }
                .into(),
                obj_path.to_string_lossy().into_owned(),
                "-o".into(),
                out.to_string_lossy().into_owned(),
            ]
        };

        let elyld_res = run_elyld(&make_args(&out_elyld));
        assert!(elyld_res.success, "elyld failed: {}", elyld_res.stderr);
        check_eu_elflint(&out_elyld).expect("eu-elflint failed on ifunc pie");
        if has_ld_bfd {
            let ld_res = run_ld_bfd(&make_args(&out_ld));
            assert!(ld_res.success, "ld.bfd failed: {}", ld_res.stderr);
            check_linker_diff(
                &out_elyld,
                &out_ld,
                &[
                    ".dynamic.DT_RUNPATH",
                    "rel.extra-plt-got",
                    ".dynamic.DT_FLAGS.BIND_NOW",
                    ".dynamic.DT_FLAGS_1.NOW",
                ],
            )
            .expect("linker-diff failed on ifunc pie");
        }

        if can_exec {
            let elyld_status = Command::new(&out_elyld)
                .status()
                .expect("run elyld ifunc pie");
            assert_eq!(
                elyld_status.code(),
                Some(23),
                "elyld ifunc+relro pie exited with {:?}",
                elyld_status.code()
            );
            if has_ld_bfd {
                let ld_status = Command::new(&out_ld)
                    .status()
                    .expect("run ld.bfd ifunc pie");
                assert_eq!(elyld_status.code(), ld_status.code());
            }
        }
    }
}
