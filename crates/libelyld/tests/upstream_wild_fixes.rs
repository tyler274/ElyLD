//! End-to-end ELF regression tests for upstream Wild fixes (#3257, #3263, #3245).
#![cfg(all(target_arch = "x86_64", not(target_os = "wasi")))]

use libelyld::args::Args;
use libelyld::args::elf::{ElfArgs, parse as parse_elf_args};
use libelyld::error::{Context as _, Result};
use libelyld::{
    FileSystem, FileType, InputFileData, OutputFileData, OutputOptions, run_with_file_system,
};
use object::write::{Object as WriteObject, StandardSection, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, Object as _, ObjectSection as _, ObjectSymbol as _,
    RelocationFlags, SectionKind, SymbolFlags, SymbolKind, SymbolScope, elf,
};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct InMemoryFs {
    files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
}

#[derive(Debug)]
struct MemInput(Vec<u8>);

impl InputFileData for MemInput {
    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

struct MemOutput {
    path: PathBuf,
    bytes: Vec<u8>,
    files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
}

impl OutputFileData for MemOutput {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn finish_writing(&mut self) -> Result {
        self.files
            .lock()
            .unwrap()
            .insert(self.path.clone(), std::mem::take(&mut self.bytes));
        Ok(())
    }
}

impl FileSystem for InMemoryFs {
    type Input = MemInput;
    type Output = MemOutput;

    fn open_input(
        &self,
        path: &Path,
        _prepopulate: bool,
    ) -> Result<(Self::Input, Option<Arc<File>>)> {
        let bytes = self
            .files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .with_context(|| format!("missing in-memory input `{}`", path.display()))?;
        Ok((MemInput(bytes), None))
    }

    fn file_type(&self, path: &Path) -> Result<FileType> {
        if self.files.lock().unwrap().contains_key(path) {
            Ok(FileType::File)
        } else {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "not found").into())
        }
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf> {
        Ok(path.to_path_buf())
    }

    fn create_output(&self, path: Arc<Path>, options: OutputOptions) -> Result<Self::Output> {
        Ok(MemOutput {
            path: path.to_path_buf(),
            bytes: vec![0; usize::try_from(options.size).unwrap()],
            files: Arc::clone(&self.files),
        })
    }

    fn write_auxiliary(&self, path: &Path, bytes: &[u8]) -> Result {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), bytes.to_vec());
        Ok(())
    }
}

impl InMemoryFs {
    fn insert(&self, path: &str, bytes: Vec<u8>) {
        self.files
            .lock()
            .unwrap()
            .insert(PathBuf::from(path), bytes);
    }

    fn get(&self, path: &str) -> Vec<u8> {
        self.files
            .lock()
            .unwrap()
            .get(&PathBuf::from(path))
            .cloned()
            .unwrap()
    }
}

fn link_elf(fs: InMemoryFs, cli: &[&str]) -> Result {
    let mut elf_args = ElfArgs::default();
    parse_elf_args(&mut elf_args, cli.iter().copied())?;
    run_with_file_system(Args::Elf(elf_args), fs)
}

fn build_tls_object() -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);

    let text = obj.section_id(StandardSection::Text);
    obj.set_section_data(text, &[0xc3], 16);
    obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 1,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });

    let tdata = obj.add_section(Vec::new(), b".tdata".to_vec(), SectionKind::Tls);
    obj.set_section_data(tdata, &[1, 0, 0, 0], 4);
    obj.add_symbol(Symbol {
        name: b"initialized".to_vec(),
        value: 0,
        size: 4,
        kind: SymbolKind::Tls,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(tdata),
        flags: SymbolFlags::None,
    });

    let gap = obj.add_section(Vec::new(), b".gap".to_vec(), SectionKind::Data);
    obj.set_section_data(gap, &[2, 0, 0, 0], 4);
    obj.add_symbol(Symbol {
        name: b"gap".to_vec(),
        value: 0,
        size: 4,
        kind: SymbolKind::Data,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(gap),
        flags: SymbolFlags::None,
    });

    let tbss = obj.add_section(Vec::new(), b".tbss".to_vec(), SectionKind::UninitializedTls);
    obj.append_section_bss(tbss, 4, 4);
    obj.add_symbol(Symbol {
        name: b"zeroed".to_vec(),
        value: 0,
        size: 4,
        kind: SymbolKind::Tls,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(tbss),
        flags: SymbolFlags::None,
    });

    obj.write().unwrap()
}

#[test]
fn rejects_split_pt_tls_segments_and_accepts_adjacent() {
    let fs = InMemoryFs::default();
    fs.insert("/in/tls.o", build_tls_object());
    fs.insert(
        "/in/split.ld",
        br"SECTIONS {
    . = 0x401000;
    .text : { *(.text*) }
    .tdata : { *(.tdata*) }
    .gap : { *(.gap) }
    .tbss : { *(.tbss*) }
}
"
        .to_vec(),
    );
    fs.insert(
        "/in/adjacent.ld",
        br"SECTIONS {
    . = 0x401000;
    .text : { *(.text*) }
    .tdata : { *(.tdata*) }
    .tbss : { *(.tbss*) }
    .gap : { *(.gap) }
}
"
        .to_vec(),
    );

    fs.insert(
        "/in/two.ld",
        br"PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    first PT_TLS;
    second PT_TLS;
}
SECTIONS {
    . = 0x401000;
    .text : { *(.text*) } :text
    . = 0x403000;
    .tdata : { *(.tdata*) } :data :first
    .tbss : { *(.tbss*) } :data :second
    .gap : { *(.gap) } :data
}
"
        .to_vec(),
    );

    let err = link_elf(
        fs.clone(),
        &[
            "-no-pie",
            "--no-gc-sections",
            "-T",
            "/in/two.ld",
            "/in/tls.o",
            "-o",
            "/out/two.elf",
        ],
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Multiple PT_TLS segments are not supported"),
        "unexpected error: {}",
        err.to_string()
    );

    link_elf(
        fs,
        &[
            "-no-pie",
            "--no-gc-sections",
            "-T",
            "/in/adjacent.ld",
            "/in/tls.o",
            "-o",
            "/out/adjacent.elf",
        ],
    )
    .unwrap();
}

#[test]
fn rejects_out_of_range_symbol_section_index() {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    obj.set_section_data(text, &[0xc3], 16);
    obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 1,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    obj.add_symbol(Symbol {
        name: b"bad_sym".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let mut bytes = obj.write().unwrap();

    // Patch `bad_sym`'s Elf64_Sym.st_shndx to an out-of-range section index (0x0040).
    let parsed = object::File::parse(&*bytes).unwrap();
    let symtab_section = parsed
        .section_by_name(".symtab")
        .expect("missing .symtab in synthetic object");
    let symtab_offset = symtab_section.file_range().unwrap().0 as usize;
    let bad_sym_idx = parsed
        .symbols()
        .find(|s| s.name() == Ok("bad_sym"))
        .unwrap()
        .index()
        .0;
    // Elf64_Sym is 24 bytes; st_shndx is u16 at offset 6.
    let shndx_off = symtab_offset + bad_sym_idx * 24 + 6;
    bytes[shndx_off..shndx_off + 2].copy_from_slice(&0x0040u16.to_le_bytes());

    let fs = InMemoryFs::default();
    fs.insert("/in/bad.o", bytes);

    let err = link_elf(fs, &["-no-pie", "/in/bad.o", "-o", "/out/bad.elf"]).unwrap_err();
    assert!(
        err.to_string().contains("has out-of-range section index"),
        "unexpected error: {}",
        err.to_string()
    );
}

fn build_dso_referencing(sym_name: &[u8], weak: bool, also_define: bool) -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    obj.set_section_data(
        text,
        &[0xe8, 0, 0, 0, 0, 0xc3], // call target; ret
        16,
    );
    obj.add_symbol(Symbol {
        name: b"caller".to_vec(),
        value: 0,
        size: 6,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let target_section = if also_define {
        SymbolSection::Section(text)
    } else {
        SymbolSection::Undefined
    };
    let target = obj.add_symbol(Symbol {
        name: sym_name.to_vec(),
        value: 0,
        size: if also_define { 1 } else { 0 },
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak,
        section: target_section,
        flags: SymbolFlags::None,
    });
    obj.add_relocation(
        text,
        object::write::Relocation {
            offset: 1,
            symbol: target,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PLT32,
            },
        },
    )
    .unwrap();
    obj.write().unwrap()
}

fn build_exe_defining(sym_name: &[u8], st_other: elf::SymbolVisibility) -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    obj.set_section_data(
        text,
        &[0xe8, 0, 0, 0, 0, 0xc3], // call caller; ret
        16,
    );
    obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 6,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let caller = obj.add_symbol(Symbol {
        name: b"caller".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    obj.add_relocation(
        text,
        object::write::Relocation {
            offset: 1,
            symbol: caller,
            addend: -4,
            flags: RelocationFlags::Elf {
                r_type: elf::R_X86_64_PLT32,
            },
        },
    )
    .unwrap();
    obj.add_symbol(Symbol {
        name: sym_name.to_vec(),
        value: 5,
        size: 1,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::Elf {
            st_info: elf::SymbolInfo((elf::STB_GLOBAL.0 << 4) | elf::STT_FUNC.0),
            st_other: elf::SymbolOther(st_other.0),
        },
    });
    obj.write().unwrap()
}

#[test]
fn diagnoses_non_exported_exe_symbol_referenced_by_dso() {
    let fs = InMemoryFs::default();

    // Hidden definition in executable, strong undefined reference in lib.so -> error.
    fs.insert(
        "/in/lib_strong.o",
        build_dso_referencing(b"helper", false, false),
    );
    link_elf(
        fs.clone(),
        &[
            "-shared",
            "-soname",
            "libstrong.so",
            "/in/lib_strong.o",
            "-o",
            "/in/libstrong.so",
        ],
    )
    .unwrap();
    fs.insert(
        "/in/main_hidden.o",
        build_exe_defining(b"helper", elf::STV_HIDDEN),
    );
    let err = link_elf(
        fs.clone(),
        &[
            "-no-pie",
            "/in/main_hidden.o",
            "/in/libstrong.so",
            "-o",
            "/out/hidden.elf",
        ],
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("non-exported symbol `helper`") && msg.contains("referenced by DSO"),
        "unexpected error: {msg}"
    );

    // Exported (default visibility) definition in executable -> succeeds.
    fs.insert(
        "/in/main_exported.o",
        build_exe_defining(b"helper", elf::STV_DEFAULT),
    );
    link_elf(
        fs.clone(),
        &[
            "-no-pie",
            "/in/main_exported.o",
            "/in/libstrong.so",
            "-o",
            "/out/exported.elf",
        ],
    )
    .unwrap();
    assert!(!fs.get("/out/exported.elf").is_empty());

    // Weak undefined reference in DSO -> succeeds even when executable definition is hidden.
    fs.insert(
        "/in/lib_weak.o",
        build_dso_referencing(b"helper", true, false),
    );
    link_elf(
        fs.clone(),
        &[
            "-shared",
            "-soname",
            "libweak.so",
            "/in/lib_weak.o",
            "-o",
            "/in/libweak.so",
        ],
    )
    .unwrap();
    link_elf(
        fs.clone(),
        &[
            "-no-pie",
            "/in/main_hidden.o",
            "/in/libweak.so",
            "-o",
            "/out/weak.elf",
        ],
    )
    .unwrap();

    // DSO defines the symbol itself -> succeeds even when executable shadows it with hidden def.
    fs.insert(
        "/in/lib_self.o",
        build_dso_referencing(b"helper", false, true),
    );
    link_elf(
        fs.clone(),
        &[
            "-shared",
            "-soname",
            "libself.so",
            "/in/lib_self.o",
            "-o",
            "/in/libself.so",
        ],
    )
    .unwrap();
    link_elf(
        fs,
        &[
            "-no-pie",
            "/in/main_hidden.o",
            "/in/libself.so",
            "-o",
            "/out/self.elf",
        ],
    )
    .unwrap();
}

#[test]
fn shadowed_versioned_dso_definition_found_across_buckets() {
    let fs = InMemoryFs::default();

    // Provider DSO exports default-versioned `__getf2@@GCC_4.3.0`, whose versioned
    // symbol hash differs from unversioned `__getf2` (`name.hash() ^ ver.hash()`).
    let mut prov_obj =
        WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = prov_obj.section_id(StandardSection::Text);
    prov_obj.set_section_data(text, &[0xc3], 16);
    prov_obj.add_symbol(Symbol {
        name: b"__getf2".to_vec(),
        value: 0,
        size: 1,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::Elf {
            st_info: elf::SymbolInfo((elf::STB_GLOBAL.0 << 4) | elf::STT_FUNC.0),
            st_other: elf::SymbolOther(elf::STV_DEFAULT.0),
        },
    });
    fs.insert("/in/prov.o", prov_obj.write().unwrap());
    fs.insert(
        "/in/prov.ver",
        b"GCC_4.3.0 { global: __getf2; local: *; };\n".to_vec(),
    );
    link_elf(
        fs.clone(),
        &[
            "-shared",
            "-soname",
            "libprov.so",
            "--version-script",
            "/in/prov.ver",
            "/in/prov.o",
            "-o",
            "/in/libprov.so",
        ],
    )
    .unwrap();

    // Consumer DSO has `DT_NEEDED: libprov.so` and `UND __getf2@GCC_4.3.0`.
    fs.insert(
        "/in/user.o",
        build_dso_referencing(b"__getf2", false, false),
    );
    link_elf(
        fs.clone(),
        &[
            "-shared",
            "-soname",
            "libuser.so",
            "/in/user.o",
            "/in/libprov.so",
            "-o",
            "/in/libuser.so",
        ],
    )
    .unwrap();

    // Executable shadows `__getf2` with an unversioned `STV_HIDDEN` definition
    // (mirroring `libgcc.a @ getf2.o` ahead of `--as-needed libgcc_s.so.1`).
    fs.insert(
        "/in/main_hidden.o",
        build_exe_defining(b"__getf2", elf::STV_HIDDEN),
    );

    for threads in ["1", "2", "4", "8"] {
        let out = format!("/out/shadowed_t{threads}.elf");
        link_elf(
            fs.clone(),
            &[
                &format!("--threads={threads}"),
                "-no-pie",
                "/in/main_hidden.o",
                "/in/libuser.so",
                "--as-needed",
                "/in/libprov.so",
                "-o",
                &out,
            ],
        )
        .unwrap_or_else(|e| panic!("failed with --threads={threads}: {}", e.to_string()));
        assert!(!fs.get(&out).is_empty());
    }
}
