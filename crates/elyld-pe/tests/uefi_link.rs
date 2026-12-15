//! Unit and integration tests for `elyld-pe`:
//! - Synthetic COFF `.obj` + `.rlib` archive linking via `InMemoryFileSystem`
//! - PE32+ header, section alignment, `$`-suffix ordering, checksum, and `.reloc` verification
//! - Multi-page `.reloc` base relocation encoding & `/FIXED` stripping
//! - End-to-end `rustc --edition 2024 --target x86_64-unknown-uefi` Hello World link via `elyld`

use elyld_args::coff::{CoffArgs, parse as parse_coff_args};
use elyld_error::error::{Context as _, Result};
use elyld_fs::fs::{FileSystem, FileType, InputFileData, OutputFileData, OutputOptions};
use elyld_pe::pe_writer::compute_pe_checksum;
use elyld_pe::reloc::{BaseReloc, BaseRelocKind, encode_base_relocations};
use object::read::pe::{ImageNtHeaders as _, ImageOptionalHeader as _, PeFile64};
use object::write::{
    Object as WriteObject, Relocation as WriteReloc, StandardSection, Symbol, SymbolSection,
};
use object::{
    Architecture, BinaryFormat, Endianness, LittleEndian as LE, Object as _, ObjectSection as _,
    RelocationEncoding, RelocationFlags, RelocationKind, SectionKind, SymbolFlags, SymbolKind,
    SymbolScope, pe,
};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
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
            .with_context(|| format!("missing in-memory file: {}", path.display()))?;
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

fn build_main_coff() -> Vec<u8> {
    let mut obj = WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
    let text = obj.section_id(StandardSection::Text);
    let rdata_a = obj.add_section(Vec::new(), b".rdata$a".to_vec(), SectionKind::ReadOnlyData);
    let rdata_z = obj.add_section(Vec::new(), b".rdata$z".to_vec(), SectionKind::ReadOnlyData);

    // Emit `.rdata$z` first in the object and `.rdata$a` second to verify `$`-suffix sorting.
    let z_off = obj.append_section_data(rdata_z, b"ZZZZ", 4);
    let a_off = obj.append_section_data(rdata_a, b"AAAA", 4);
    let _ = (z_off, a_off);

    let msg_sym = obj.add_symbol(Symbol {
        name: b"hello_msg".to_vec(),
        value: 0,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(rdata_a),
        flags: SymbolFlags::None,
    });

    // Pointer slot in `.rdata$z` holding an `IMAGE_REL_AMD64_ADDR64` to `hello_msg`.
    let ptr_off = obj.append_section_data(rdata_z, &[0u8; 8], 8);
    obj.add_relocation(
        rdata_z,
        WriteReloc {
            offset: ptr_off,
            symbol: msg_sym,
            addend: 0,
            flags: RelocationFlags::Coff {
                typ: pe::IMAGE_REL_AMD64_ADDR64,
            },
        },
    )
    .unwrap();

    // External helper symbol defined in our synthetic `.rlib`.
    let helper_sym = obj.add_symbol(Symbol {
        name: b"uefi_helper".to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });

    let ptr_sym = obj.add_symbol(Symbol {
        name: b"msg_ptr".to_vec(),
        value: ptr_off,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(rdata_z),
        flags: SymbolFlags::None,
    });

    // `efi_main`: lea rax, [rip + msg_ptr]; call uefi_helper; ret
    let code = [
        0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax, [rip + disp32]
        0xE8, 0x00, 0x00, 0x00, 0x00, // call rel32
        0xC3, // ret
    ];
    let fn_off = obj.append_section_data(text, &code, 16);
    let _entry_sym = obj.add_symbol(Symbol {
        name: b"efi_main".to_vec(),
        value: fn_off,
        size: code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    obj.add_relocation(
        text,
        WriteReloc {
            offset: fn_off + 3,
            symbol: ptr_sym,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Relative,
                encoding: RelocationEncoding::Generic,
                size: 32,
            },
        },
    )
    .unwrap();
    obj.add_relocation(
        text,
        WriteReloc {
            offset: fn_off + 8,
            symbol: helper_sym,
            addend: 0,
            flags: RelocationFlags::Generic {
                kind: RelocationKind::Relative,
                encoding: RelocationEncoding::Generic,
                size: 32,
            },
        },
    )
    .unwrap();

    obj.write().unwrap()
}

fn build_helper_rlib() -> Vec<u8> {
    let mut helper_obj =
        WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
    let text = helper_obj.section_id(StandardSection::Text);
    let code = [0x31, 0xC0, 0xC3]; // xor eax, eax; ret
    let off = helper_obj.append_section_data(text, &code, 16);
    helper_obj.add_symbol(Symbol {
        name: b"uefi_helper".to_vec(),
        value: off,
        size: code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let helper_bytes = helper_obj.write().unwrap();

    let mut unused_obj =
        WriteObject::new(BinaryFormat::Coff, Architecture::X86_64, Endianness::Little);
    let utext = unused_obj.section_id(StandardSection::Text);
    let uoff = unused_obj.append_section_data(utext, &[0xCC; 32], 16);
    unused_obj.add_symbol(Symbol {
        name: b"never_called_dead_fn".to_vec(),
        value: uoff,
        size: 32,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(utext),
        flags: SymbolFlags::None,
    });
    let unused_bytes = unused_obj.write().unwrap();

    // Pack an `.rlib`-style archive containing non-COFF `lib.rmeta` metadata + two COFF members.
    let mut archive_buf = Vec::new();
    {
        let mut builder = ar::Builder::new(&mut archive_buf);
        let rmeta = b"rust-metadata-placeholder";
        let mut rmeta_hdr = ar::Header::new(b"lib.rmeta".to_vec(), rmeta.len() as u64);
        rmeta_hdr.set_mode(0o644);
        builder.append(&rmeta_hdr, &rmeta[..]).unwrap();

        let mut h_hdr = ar::Header::new(b"helper.rcgu.o".to_vec(), helper_bytes.len() as u64);
        h_hdr.set_mode(0o644);
        builder.append(&h_hdr, &helper_bytes[..]).unwrap();

        let mut u_hdr = ar::Header::new(b"unused.rcgu.o".to_vec(), unused_bytes.len() as u64);
        u_hdr.set_mode(0o644);
        builder.append(&u_hdr, &unused_bytes[..]).unwrap();
    }
    archive_buf
}

#[test]
fn links_synthetic_coff_and_rlib_to_valid_pe32_plus_uefi() {
    let fs = InMemoryFs::default();
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("main.obj"), build_main_coff());
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("libhelper.rlib"), build_helper_rlib());

    let mut args = CoffArgs::default();
    parse_coff_args(
        &mut args,
        [
            "/NOLOGO",
            "/subsystem:efi_application",
            "/entry:efi_main",
            "/nodefaultlib",
            "/NXCOMPAT",
            "/OPT:REF,NOICF",
            "/OUT:bootx64.efi",
            "main.obj",
            "libhelper.rlib",
        ]
        .into_iter(),
    )
    .unwrap();

    elyld_pe::link(&args, &fs).unwrap();

    let pe_bytes = fs
        .files
        .lock()
        .unwrap()
        .get(Path::new("bootx64.efi"))
        .cloned()
        .expect("output PE written");

    let pe = PeFile64::parse(pe_bytes.as_slice()).expect("valid PE32+ image");
    let nt = pe.nt_headers();
    let opt = nt.optional_header();

    assert_eq!(
        nt.file_header().machine.get(LE),
        pe::IMAGE_FILE_MACHINE_AMD64
    );
    assert_eq!(opt.magic(), pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    assert_eq!(opt.subsystem(), pe::IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert_eq!(opt.section_alignment(), 0x1000);
    assert_eq!(opt.file_alignment(), 0x200);
    assert_eq!(opt.address_of_entry_point(), 0x1000);

    // Check PE checksum matches standard 16-bit fold-with-carry + file length.
    // CheckSum sits at e_lfanew (0x80) + 4 (PE) + 20 (COFF) + 64 (OptionalHeader offset) = 0xD8.
    let expected_checksum = compute_pe_checksum(&pe_bytes, 0xD8);
    assert_eq!(opt.check_sum(), expected_checksum);

    // Verify `$`-suffix ordering in `.rdata`: `AAAA` (`.rdata$a`, 4 bytes) precedes `ZZZZ`
    // (`.rdata$z`, 8-byte aligned due to the 8-byte pointer slot, so padded to offset 8).
    let rdata = pe.section_by_name(".rdata").expect(".rdata present");
    let rdata_bytes = rdata.data().unwrap();
    assert_eq!(&rdata_bytes[0..4], b"AAAA");
    assert_eq!(&rdata_bytes[8..12], b"ZZZZ");

    // Verify the `ADDR64` pointer in `.rdata$z` (offset 8 inside `.rdata$z` => offset 16 in
    // `.rdata`) points at `ImageBase + rdata.rva` (`hello_msg` at offset 0 of `.rdata`).
    let relocated_ptr = u64::from_le_bytes(rdata_bytes[16..24].try_into().unwrap());
    assert_eq!(relocated_ptr, rdata.address());

    // Verify `.reloc` Data Directory contains exactly one DIR64 entry at `.rdata + 16`.
    let reloc_dir = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
        .expect("BASERELOC data directory present");
    assert_eq!(reloc_dir.size.get(LE), 12); // 8-byte header + 1 entry + 1 pad u16
    let blocks = pe
        .data_directories()
        .relocation_blocks(pe_bytes.as_slice(), &pe.section_table())
        .unwrap()
        .expect("relocation blocks");
    let mut entries = Vec::new();
    for block in blocks {
        let block = block.unwrap();
        for entry in block {
            if entry.typ != pe::IMAGE_REL_BASED_ABSOLUTE {
                entries.push((entry.virtual_address, entry.typ));
            }
        }
    }
    assert_eq!(
        entries,
        vec![(
            (rdata.address() - opt.image_base()) as u32 + 16,
            pe::IMAGE_REL_BASED_DIR64
        )]
    );
}

#[test]
fn fixed_flag_strips_reloc_section() {
    let fs = InMemoryFs::default();
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("main.obj"), build_main_coff());
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("libhelper.rlib"), build_helper_rlib());

    let mut args = CoffArgs::default();
    parse_coff_args(
        &mut args,
        [
            "/subsystem:efi_application",
            "/entry:efi_main",
            "/nodefaultlib",
            "/FIXED",
            "/OUT:fixed.efi",
            "main.obj",
            "libhelper.rlib",
        ]
        .into_iter(),
    )
    .unwrap();

    let pe_bytes = elyld_pe::link_to_bytes(&args, &fs).unwrap();
    let pe = PeFile64::parse(pe_bytes.as_slice()).unwrap();
    assert!(pe.section_by_name(".reloc").is_none());
    assert_ne!(
        pe.nt_headers().file_header().characteristics.get(LE).0 & pe::IMAGE_FILE_RELOCS_STRIPPED.0,
        0
    );
}

#[test]
fn encodes_multi_page_base_relocations_with_4byte_padding() {
    let mut relocs = vec![
        BaseReloc {
            rva: 0x3018,
            kind: BaseRelocKind::Dir64,
        },
        BaseReloc {
            rva: 0x2000,
            kind: BaseRelocKind::Dir64,
        },
        BaseReloc {
            rva: 0x2020,
            kind: BaseRelocKind::HighLow,
        },
    ];
    let bytes = encode_base_relocations(&mut relocs);

    // Block 1: page 0x2000, 2 entries (no pad) => 8 + 4 = 12 bytes
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 0x2000);
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 12);
    assert_eq!(
        u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
        pe::IMAGE_REL_BASED_DIR64.0 << 12
    );
    assert_eq!(
        u16::from_le_bytes(bytes[10..12].try_into().unwrap()),
        (pe::IMAGE_REL_BASED_HIGHLOW.0 << 12) | 0x020
    );

    // Block 2: page 0x3000, 1 entry + 1 pad => 8 + 4 = 12 bytes
    assert_eq!(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        0x3000
    );
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 12);
    assert_eq!(
        u16::from_le_bytes(bytes[20..22].try_into().unwrap()),
        (pe::IMAGE_REL_BASED_DIR64.0 << 12) | 0x018
    );
    assert_eq!(u16::from_le_bytes(bytes[22..24].try_into().unwrap()), 0);
    assert_eq!(bytes.len(), 24);
}

#[test]
fn links_real_nostd_rust_x86_64_uefi_hello_world() {
    // Check whether the `x86_64-unknown-uefi` rustc target sysroot is installed; skip gracefully
    // on CI hosts that don't have it installed.
    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc available");
    let sysroot = String::from_utf8(sysroot_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let uefi_lib_dir = Path::new(&sysroot)
        .join("lib")
        .join("rustlib")
        .join("x86_64-unknown-uefi")
        .join("lib");
    if !uefi_lib_dir.is_dir() {
        eprintln!(
            "skipping real UEFI rustc test: target sysroot not found at {}",
            uefi_lib_dir.display()
        );
        return;
    }

    // Locate the built `elyld` binary adjacent to the test binary's target profile directory.
    let current_exe = std::env::current_exe().unwrap();
    let profile_dir = current_exe.parent().unwrap().parent().unwrap();
    let elyld_bin = profile_dir.join(format!("elyld{}", std::env::consts::EXE_SUFFIX));
    if !elyld_bin.is_file() {
        eprintln!(
            "skipping real UEFI rustc test: elyld binary not built at {} (run `cargo build -p elyld` first)",
            elyld_bin.display()
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("hello.rs");
    let out_efi = tmp.path().join("hello.efi");

    std::fs::write(
        &src,
        r#"#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[repr(C)]
pub struct SimpleTextOutputProtocol {
    reset: usize,
    output_string: extern "efiapi" fn(*mut SimpleTextOutputProtocol, *const u16) -> usize,
}

#[repr(C)]
pub struct SystemTable {
    hdr: [u8; 24],
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: *mut core::ffi::c_void,
    con_in: *mut core::ffi::c_void,
    console_out_handle: *mut core::ffi::c_void,
    con_out: *mut SimpleTextOutputProtocol,
}

static HELLO_UTF16: [u16; 15] = [
    b'H' as u16, b'e' as u16, b'l' as u16, b'l' as u16, b'o' as u16, b' ' as u16,
    b'E' as u16, b'l' as u16, b'y' as u16, b'L' as u16, b'D' as u16, b'!' as u16,
    b'\r' as u16, b'\n' as u16, 0,
];

#[repr(transparent)]
struct SyncPtr(*const u16);
unsafe impl Sync for SyncPtr {}
static RELOCATED_MSG: SyncPtr = SyncPtr(HELLO_UTF16.as_ptr());

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_handle: *mut core::ffi::c_void, st: *mut SystemTable) -> usize {
    unsafe {
        let con_out = (*st).con_out;
        let msg = core::ptr::read_volatile(&raw const RELOCATED_MSG.0);
        ((*con_out).output_string)(con_out, msg);
    }
    0
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
"#,
    )
    .unwrap();

    let status = Command::new("rustc")
        .args(["--edition", "2024", "--target", "x86_64-unknown-uefi", "-C"])
        .arg(format!("linker={}", elyld_bin.display()))
        .arg("-o")
        .arg(&out_efi)
        .arg(&src)
        .status()
        .expect("spawn rustc");
    assert!(status.success(), "rustc UEFI link with ElyLD failed");

    let pe_bytes = std::fs::read(&out_efi).unwrap();
    let pe = PeFile64::parse(pe_bytes.as_slice()).expect("valid PE32+ UEFI binary");
    let opt = pe.nt_headers().optional_header();

    assert_eq!(opt.magic(), pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    assert_eq!(opt.subsystem(), pe::IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert_eq!(opt.section_alignment(), 0x1000);
    assert_eq!(opt.file_alignment(), 0x200);
    assert_eq!(opt.check_sum(), compute_pe_checksum(&pe_bytes, 0xD8));

    let text = pe.section_by_name(".text").expect(".text section");
    let text_rva = (text.address() - opt.image_base()) as u32;
    assert!(
        opt.address_of_entry_point() >= text_rva
            && opt.address_of_entry_point() < text_rva + text.size() as u32
    );

    // Must have non-empty `.reloc` with DIR64 fixups (for `RELOCATED_MSG` & panic locations).
    let reloc_dir = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
        .expect(".reloc directory present");
    assert!(reloc_dir.size.get(LE) > 0);
    let blocks = pe
        .data_directories()
        .relocation_blocks(pe_bytes.as_slice(), &pe.section_table())
        .unwrap()
        .expect("parsed .reloc blocks");
    let mut dir64_count = 0usize;
    for block in blocks {
        for entry in block.unwrap() {
            if entry.typ == pe::IMAGE_REL_BASED_DIR64 {
                dir64_count += 1;
            }
        }
    }
    assert!(dir64_count >= 1, "expected at least one DIR64 base reloc");
}

#[test]
fn links_synthetic_arm64_coff_and_preserves_sbat_and_drectve() {
    let mut obj = WriteObject::new(
        BinaryFormat::Coff,
        Architecture::Aarch64,
        Endianness::Little,
    );
    let text = obj.section_id(StandardSection::Text);
    let rdata = obj.section_id(StandardSection::ReadOnlyData);
    let sbat = obj.add_section(Vec::new(), b".sbat".to_vec(), SectionKind::ReadOnlyData);
    let drectve = obj.add_section(Vec::new(), b".drectve".to_vec(), SectionKind::Other);

    // Non-COMDAT `.sbat` section (unreferenced by code, must survive `/OPT:REF`).
    let mut sbat_data = [0u8; 512];
    let sbat_text =
        b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n";
    sbat_data[..sbat_text.len()].copy_from_slice(sbat_text);
    obj.append_section_data(sbat, &sbat_data, 512);

    // `.drectve` forcing inclusion of a symbol in a separate section.
    obj.append_section_data(drectve, b"/INCLUDE:drectve_kept_fn ", 1);

    // `.rdata`: 8-byte string + 8-byte pointer holding `IMAGE_REL_ARM64_ADDR64`.
    let str_off = obj.append_section_data(rdata, b"ARM64!\0\0", 8);
    let ptr_off = obj.append_section_data(rdata, &[0u8; 8], 8);
    let str_sym = obj.add_symbol(Symbol {
        name: b"arm64_str".to_vec(),
        value: str_off,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(rdata),
        flags: SymbolFlags::None,
    });
    let ptr_sym = obj.add_symbol(Symbol {
        name: b"arm64_ptr".to_vec(),
        value: ptr_off,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(rdata),
        flags: SymbolFlags::None,
    });
    obj.add_relocation(
        rdata,
        WriteReloc {
            offset: ptr_off,
            symbol: str_sym,
            addend: 0,
            flags: RelocationFlags::Coff {
                typ: pe::IMAGE_REL_ARM64_ADDR64,
            },
        },
    )
    .unwrap();

    // Helper function in `.text` called via `BL` (`IMAGE_REL_ARM64_BRANCH26`).
    let helper_code: [u8; 4] = 0xD65F_03C0u32.to_le_bytes(); // ret
    let helper_off = obj.append_section_data(text, &helper_code, 4);
    let helper_sym = obj.add_symbol(Symbol {
        name: b"arm64_helper".to_vec(),
        value: helper_off,
        size: 4,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });

    // `efi_main`:
    //   0: adrp x0, arm64_str       (0x90000000) -> PAGEBASE_REL21
    //   4: add  x0, x0, #lo12       (0x91000000) -> PAGEOFFSET_12A
    //   8: adrp x1, arm64_ptr       (0x90000001) -> PAGEBASE_REL21
    //  12: ldr  x1, [x1, #lo12]     (0xF9400021) -> PAGEOFFSET_12L (size=3 => shift=3)
    //  16: bl   arm64_helper        (0x94000000) -> BRANCH26
    //  20: ret                      (0xD65F03C0)
    let mut main_code = Vec::new();
    for insn in [
        0x9000_0000u32,
        0x9100_0000u32,
        0x9000_0001u32,
        0xF940_0021u32,
        0x9400_0000u32,
        0xD65F_03C0u32,
    ] {
        main_code.extend_from_slice(&insn.to_le_bytes());
    }
    let main_off = obj.append_section_data(text, &main_code, 4);
    obj.add_symbol(Symbol {
        name: b"efi_main".to_vec(),
        value: main_off,
        size: main_code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });

    for (rel_off, sym, typ) in [
        (main_off, str_sym, pe::IMAGE_REL_ARM64_PAGEBASE_REL21),
        (main_off + 4, str_sym, pe::IMAGE_REL_ARM64_PAGEOFFSET_12A),
        (main_off + 8, ptr_sym, pe::IMAGE_REL_ARM64_PAGEBASE_REL21),
        (main_off + 12, ptr_sym, pe::IMAGE_REL_ARM64_PAGEOFFSET_12L),
        (main_off + 16, helper_sym, pe::IMAGE_REL_ARM64_BRANCH26),
    ] {
        obj.add_relocation(
            text,
            WriteReloc {
                offset: rel_off,
                symbol: sym,
                addend: 0,
                flags: RelocationFlags::Coff { typ },
            },
        )
        .unwrap();
    }

    // Separate COMDAT-like object in a second file defining `drectve_kept_fn` so we verify
    // `.drectve` `/INCLUDE:` pulls it cleanly.
    let mut extra_obj = WriteObject::new(
        BinaryFormat::Coff,
        Architecture::Aarch64,
        Endianness::Little,
    );
    let extra_text = extra_obj.section_id(StandardSection::Text);
    let kept_off = extra_obj.append_section_data(extra_text, &0xD65F_03C0u32.to_le_bytes(), 4);
    extra_obj.add_symbol(Symbol {
        name: b"drectve_kept_fn".to_vec(),
        value: kept_off,
        size: 4,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(extra_text),
        flags: SymbolFlags::None,
    });

    let fs = InMemoryFs::default();
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("arm64_main.obj"), obj.write().unwrap());
    fs.files
        .lock()
        .unwrap()
        .insert(PathBuf::from("extra.obj"), extra_obj.write().unwrap());

    let mut args = CoffArgs::default();
    parse_coff_args(
        &mut args,
        [
            "/NOLOGO",
            "/machine:arm64",
            "/subsystem:efi_application",
            "/entry:efi_main",
            "/nodefaultlib",
            "/OPT:REF,NOICF",
            "/OUT:bootaa64.efi",
            "arm64_main.obj",
            "extra.obj",
        ]
        .into_iter(),
    )
    .unwrap();

    let pe_bytes = elyld_pe::link_to_bytes(&args, &fs).unwrap();
    let pe = PeFile64::parse(pe_bytes.as_slice()).expect("valid ARM64 PE32+ image");
    let nt = pe.nt_headers();
    let opt = nt.optional_header();

    assert_eq!(
        nt.file_header().machine.get(LE),
        pe::IMAGE_FILE_MACHINE_ARM64
    );
    assert_eq!(opt.magic(), pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    assert_eq!(opt.subsystem(), pe::IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert_eq!(opt.check_sum(), compute_pe_checksum(&pe_bytes, 0xD8));

    // Verify `.sbat` survived GC intact and `.drectve` was discarded.
    assert!(pe.section_by_name(".drectve").is_none());
    let sbat_sec = pe.section_by_name(".sbat").expect(".sbat preserved");
    assert_eq!(sbat_sec.size(), 512);
    assert!(sbat_sec.data().unwrap().starts_with(b"sbat,1,"));

    // Verify ARM64 instruction patches in `.text` (at `main_off` = 4):
    // `.text` is at RVA 0x1000, `.rdata` is at RVA 0x2000 (+1 page).
    let text_sec = pe.section_by_name(".text").expect(".text present");
    let text_bytes = text_sec.data().unwrap();
    let adrp_str = u32::from_le_bytes(text_bytes[4..8].try_into().unwrap());
    let add_str = u32::from_le_bytes(text_bytes[8..12].try_into().unwrap());
    let ldr_ptr = u32::from_le_bytes(text_bytes[16..20].try_into().unwrap());
    let bl_helper = u32::from_le_bytes(text_bytes[20..24].try_into().unwrap());

    // ADRP page delta = +1 => immlo = 1 at [30:29] => 0xB000_0000.
    assert_eq!(adrp_str, 0xB000_0000);
    // ADD lo12 of offset 0 => imm12 = 0 => 0x9100_0000.
    assert_eq!(add_str, 0x9100_0000);
    // LDR X1, [X1, #8] (shift = 3 => scaled imm12 = 1 at [21:10]) => 0xF940_0421.
    assert_eq!(ldr_ptr, 0xF940_0421);
    // BL from offset 20 (`0x1014`) to `helper_off` 0 (`0x1000`): delta = -20 = -5 insns.
    let expected_bl = 0x9400_0000 | ((-5i32 as u32) & 0x03FF_FFFF);
    assert_eq!(bl_helper, expected_bl);

    // Verify `.reloc` contains the DIR64 entry for `arm64_ptr` at `.rdata + 8`.
    let rdata_sec = pe.section_by_name(".rdata").expect(".rdata present");
    let blocks = pe
        .data_directories()
        .relocation_blocks(pe_bytes.as_slice(), &pe.section_table())
        .unwrap()
        .expect("ARM64 .reloc blocks");
    let mut reloc_entries = Vec::new();
    for block in blocks {
        for entry in block.unwrap() {
            if entry.typ != pe::IMAGE_REL_BASED_ABSOLUTE {
                reloc_entries.push((entry.virtual_address, entry.typ));
            }
        }
    }
    assert_eq!(
        reloc_entries,
        vec![(
            (rdata_sec.address() - opt.image_base()) as u32 + 8,
            pe::IMAGE_REL_BASED_DIR64
        )]
    );
}

#[test]
fn links_real_nostd_rust_aarch64_uefi_with_sbat_and_uki_sections() {
    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc available");
    let sysroot = String::from_utf8(sysroot_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let uefi_lib_dir = Path::new(&sysroot)
        .join("lib")
        .join("rustlib")
        .join("aarch64-unknown-uefi")
        .join("lib");
    if !uefi_lib_dir.is_dir() {
        eprintln!(
            "skipping real aarch64 UEFI rustc test: target sysroot not found at {}",
            uefi_lib_dir.display()
        );
        return;
    }

    let current_exe = std::env::current_exe().unwrap();
    let profile_dir = current_exe.parent().unwrap().parent().unwrap();
    let elyld_bin = profile_dir.join(format!("elyld{}", std::env::consts::EXE_SUFFIX));
    if !elyld_bin.is_file() {
        eprintln!(
            "skipping real aarch64 UEFI rustc test: elyld binary not built at {}",
            elyld_bin.display()
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("hello_a64.rs");
    let out_efi = tmp.path().join("bootaa64.efi");

    std::fs::write(
        &src,
        r#"#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[repr(C, align(512))]
struct Sbat([u8; 512]);

#[unsafe(link_section = ".sbat")]
#[used]
static SBAT: Sbat = {
    let mut buf = [0u8; 512];
    let text = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n";
    let mut i = 0;
    while i < text.len() {
        buf[i] = text[i];
        i += 1;
    }
    Sbat(buf)
};

#[unsafe(link_section = ".osrel")]
#[used]
static OSREL: [u8; 16] = *b"ID=curie-test\n\0\0";

#[unsafe(link_section = ".cmdline")]
#[used]
static CMDLINE: [u8; 16] = *b"console=ttyAMA0\0";

#[unsafe(link_section = ".uname")]
#[used]
static UNAME: [u8; 8] = *b"6.12.0\0\0";

static HELLO_UTF16: [u16; 8] = [
    b'A' as u16, b'R' as u16, b'M' as u16, b'6' as u16, b'4' as u16, b'!' as u16, b'\n' as u16, 0,
];

#[repr(transparent)]
struct SyncPtr(*const u16);
unsafe impl Sync for SyncPtr {}
static RELOCATED_MSG: SyncPtr = SyncPtr(HELLO_UTF16.as_ptr());

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_h: *mut core::ffi::c_void, _st: *mut core::ffi::c_void) -> usize {
    unsafe { core::ptr::read_volatile(&raw const RELOCATED_MSG.0) as usize }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
"#,
    )
    .unwrap();

    let status = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "--target",
            "aarch64-unknown-uefi",
            "-C",
        ])
        .arg(format!("linker={}", elyld_bin.display()))
        .arg("-o")
        .arg(&out_efi)
        .arg(&src)
        .status()
        .expect("spawn rustc");
    assert!(
        status.success(),
        "rustc aarch64 UEFI link with ElyLD failed"
    );

    let pe_bytes = std::fs::read(&out_efi).unwrap();
    let pe = PeFile64::parse(pe_bytes.as_slice()).expect("valid ARM64 PE32+ UEFI binary");
    let nt = pe.nt_headers();
    let opt = nt.optional_header();

    assert_eq!(
        nt.file_header().machine.get(LE),
        pe::IMAGE_FILE_MACHINE_ARM64
    );
    assert_eq!(opt.magic(), pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    assert_eq!(opt.subsystem(), pe::IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert_eq!(opt.section_alignment(), 0x1000);
    assert_eq!(opt.file_alignment(), 0x200);
    assert_eq!(opt.check_sum(), compute_pe_checksum(&pe_bytes, 0xD8));

    let sbat = pe.section_by_name(".sbat").expect(".sbat section");
    assert_eq!(sbat.size(), 512);
    assert!(sbat.data().unwrap().starts_with(b"sbat,1,"));
    assert!(pe.section_by_name(".osrel").is_some());
    assert!(pe.section_by_name(".cmdline").is_some());
    assert!(pe.section_by_name(".uname").is_some());

    let reloc_dir = pe
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
        .expect(".reloc directory present");
    assert!(reloc_dir.size.get(LE) > 0);
}
