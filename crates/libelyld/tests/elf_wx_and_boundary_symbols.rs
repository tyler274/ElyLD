//! Integration tests proving:
//! 1. Linker-script boundary symbol emission (`__start_elysia_ex_table`..`__stop_elysia_ex_table`),
//!    `.note.Xen` / `.note.Elysia` preservation, and `W^X`-clean `PT_LOAD` segments.
//! 2. Fail-closed rejection when a linker script or segment layout attempts to emit a `PT_LOAD`
//!    segment with `PF_W | PF_X`.

use elyld_util::elf_invariants::{PtLoadSegmentMeta, has_wx_violation, validate_pt_load_segments};
use libelyld::args::Args;
use libelyld::args::elf::{ElfArgs, parse as parse_elf_args};
use libelyld::error::{Context as _, Result};
use libelyld::{
    FileSystem, FileType, InputFileData, OutputFileData, OutputOptions, run_with_file_system,
};
use object::read::elf::{ElfFile64, FileHeader as _, ProgramHeader as _};
use object::write::{
    Object as WriteObject, Relocation as WriteReloc, StandardSection, Symbol, SymbolSection,
};
use object::{
    Architecture, BinaryFormat, Endianness, LittleEndian as LE, Object as _, ObjectSymbol as _,
    RelocationEncoding, RelocationFlags, RelocationKind, SectionKind, SymbolFlags, SymbolKind,
    SymbolScope, elf,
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

fn build_elysia_like_object() -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);

    let text_id = obj.section_id(StandardSection::Text);
    obj.set_section_data(
        text_id,
        &[
            0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, // movabs rax, __start_elysia_ex_table
            0x48, 0xba, 0, 0, 0, 0, 0, 0, 0, 0,    // movabs rdx, __stop_elysia_ex_table
            0xc3, // ret
        ],
        16,
    );

    let start_sym = obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 21,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text_id),
        flags: SymbolFlags::None,
    });
    let _ = start_sym;

    let ex_start = obj.add_symbol(Symbol {
        name: b"__start_elysia_ex_table".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Unknown,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let ex_stop = obj.add_symbol(Symbol {
        name: b"__stop_elysia_ex_table".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Unknown,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });

    obj.add_relocation(
        text_id,
        WriteReloc {
            offset: 2,
            symbol: ex_start,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 64,
            },
        },
    )
    .unwrap();
    obj.add_relocation(
        text_id,
        WriteReloc {
            offset: 12,
            symbol: ex_stop,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Absolute,
                encoding: RelocationEncoding::Generic,
                size: 64,
            },
        },
    )
    .unwrap();

    // .__elysia_ex_table (SHF_ALLOC, read-only, 16 bytes = 1 (insn_rip, fixup_rip) pair)
    let ex_sec = obj.add_section(
        Vec::new(),
        b".__elysia_ex_table".to_vec(),
        SectionKind::ReadOnlyData,
    );
    obj.append_section_data(ex_sec, &[0x11u8; 16], 8);

    // .note.Xen and .note.Elysia
    let note_xen = obj.add_section(Vec::new(), b".note.Xen".to_vec(), SectionKind::Note);
    obj.append_section_data(note_xen, &[0x22u8; 16], 4);
    let note_elysia = obj.add_section(Vec::new(), b".note.Elysia".to_vec(), SectionKind::Note);
    obj.append_section_data(note_elysia, &[0x33u8; 16], 4);

    obj.write().unwrap()
}

fn build_simple_text_object() -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text_id = obj.section_id(StandardSection::Text);
    obj.append_section_data(text_id, &[0xc3u8], 16);
    obj.add_symbol(Symbol {
        name: b"_start".to_vec(),
        value: 0,
        size: 1,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(text_id),
        flags: SymbolFlags::None,
    });
    obj.write().unwrap()
}

fn link_in_memory(fs: InMemoryFs, cli: &[&str]) -> Result<()> {
    let mut elf_args = ElfArgs::new()?;
    parse_elf_args(&mut elf_args, cli.iter().copied())?;
    run_with_file_system(Args::Elf(elf_args), fs)
}

#[test]
fn links_elysia_ex_table_boundary_symbols_notes_and_wx_clean_pt_load() {
    let fs = InMemoryFs::default();
    {
        let mut files = fs.files.lock().unwrap();
        files.insert(PathBuf::from("/in.o"), build_elysia_like_object());
        files.insert(
            PathBuf::from("/linker.ld"),
            br"
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    note PT_NOTE FLAGS(4);
    rodata PT_LOAD FLAGS(4);
}
SECTIONS {
    . = 0x100000;
    .note.Xen : ALIGN(4) {
        KEEP(*(.note.Xen))
        KEEP(*(.note.Elysia))
    } :text :note
    . = ALIGN(4K);
    .text : ALIGN(4K) {
        *(.text .text.*)
    } :text
    . = ALIGN(4K);
    .rodata : ALIGN(4K) {
        __start_elysia_ex_table = .;
        KEEP(*(.__elysia_ex_table*))
        __stop_elysia_ex_table = .;
    } :rodata
}
"
            .to_vec(),
        );
    }

    link_in_memory(
        fs.clone(),
        &[
            "-m",
            "elf_x86_64",
            "-static",
            "-T",
            "/linker.ld",
            "--validate-output",
            "-o",
            "/out.elf",
            "/in.o",
        ],
    )
    .expect("clean elysia-like link should succeed");

    let out_bytes = fs
        .files
        .lock()
        .unwrap()
        .get(&PathBuf::from("/out.elf"))
        .expect("output ELF")
        .clone();
    let elf = ElfFile64::<LE>::parse(&out_bytes[..]).expect("valid ELF64");

    let header = elf.elf_header();
    let phdrs = header.program_headers(LE, &out_bytes[..]).unwrap();
    let metas: Vec<PtLoadSegmentMeta> = phdrs
        .iter()
        .map(|ph| {
            let p_type = ph.p_type(LE).0;
            let p_flags = ph.p_flags(LE).0;
            if p_type == elf::PT_LOAD.0 {
                assert!(!has_wx_violation(p_flags), "unexpected W^X PT_LOAD");
            }
            PtLoadSegmentMeta {
                p_type,
                p_flags,
                p_offset: ph.p_offset(LE),
                p_vaddr: ph.p_vaddr(LE),
                p_paddr: ph.p_paddr(LE),
                p_filesz: ph.p_filesz(LE),
                p_memsz: ph.p_memsz(LE),
                p_align: ph.p_align(LE),
            }
        })
        .collect();
    validate_pt_load_segments(&metas).expect("PT_LOAD invariants must hold");

    assert!(
        elf.section_by_name(".note.Xen").is_some(),
        ".note.Xen must be preserved"
    );

    let start_sym = elf
        .symbols()
        .find(|s| s.name() == Ok("__start_elysia_ex_table"))
        .expect("__start_elysia_ex_table symbol must be emitted");
    let stop_sym = elf
        .symbols()
        .find(|s| s.name() == Ok("__stop_elysia_ex_table"))
        .expect("__stop_elysia_ex_table symbol must be emitted");
    assert_eq!(
        stop_sym.address() - start_sym.address(),
        16,
        "__start_elysia_ex_table..__stop_elysia_ex_table must span the 16-byte .__elysia_ex_table"
    );
}

#[test]
fn rejects_wx_pt_load_segment_fail_closed() {
    let fs = InMemoryFs::default();
    {
        let mut files = fs.files.lock().unwrap();
        files.insert(PathBuf::from("/in.o"), build_simple_text_object());
        files.insert(
            PathBuf::from("/wx_linker.ld"),
            br"
ENTRY(_start)
PHDRS {
    rwx PT_LOAD FLAGS(7);
}
SECTIONS {
    . = 0x100000;
    .text : ALIGN(4K) {
        *(.text .text.*)
    } :rwx
}
"
            .to_vec(),
        );
    }

    let err = link_in_memory(
        fs,
        &[
            "-m",
            "elf_x86_64",
            "-static",
            "--error-rwx-segments",
            "-T",
            "/wx_linker.ld",
            "-o",
            "/out_wx.elf",
            "/in.o",
        ],
    )
    .expect_err("PT_LOAD with PF_W | PF_X must be rejected fail-closed under --error-rwx-segments");

    let msg = format!("{err:?}");
    assert!(
        msg.contains("RWX") || msg.contains("W^X"),
        "expected W^X/RWX rejection error, got: {msg}"
    );
}

#[test]
fn deterministic_elysia_like_elf_link_is_byte_for_byte_reproducible() {
    let linker_ld = br"
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    note PT_NOTE FLAGS(4);
    rodata PT_LOAD FLAGS(4);
}
SECTIONS {
    . = 0x100000;
    .note.Xen : ALIGN(4) {
        KEEP(*(.note.Xen))
        KEEP(*(.note.Elysia))
    } :text :note
    . = ALIGN(4K);
    .text : ALIGN(4K) {
        *(.text .text.*)
    } :text
    . = ALIGN(4K);
    .rodata : ALIGN(4K) {
        __start_elysia_ex_table = .;
        KEEP(*(.__elysia_ex_table*))
        __stop_elysia_ex_table = .;
    } :rodata
}
"
    .to_vec();
    let obj_bytes = build_elysia_like_object();

    let run_once = || {
        let fs = InMemoryFs::default();
        {
            let mut files = fs.files.lock().unwrap();
            files.insert(PathBuf::from("/in.o"), obj_bytes.clone());
            files.insert(PathBuf::from("/linker.ld"), linker_ld.clone());
        }
        link_in_memory(
            fs.clone(),
            &[
                "-m",
                "elf_x86_64",
                "-static",
                "--threads=1",
                "-T",
                "/linker.ld",
                "--validate-output",
                "-o",
                "/out.elf",
                "/in.o",
            ],
        )
        .expect("reproducible elysia-like link should succeed");
        fs.files
            .lock()
            .unwrap()
            .get(&PathBuf::from("/out.elf"))
            .expect("output ELF")
            .clone()
    };

    let out_a = run_once();
    let out_b = run_once();
    assert!(!out_a.is_empty());
    assert_eq!(
        out_a, out_b,
        "two independent ElyLD links of a elysia-like ELF must be byte-for-byte identical"
    );
}
