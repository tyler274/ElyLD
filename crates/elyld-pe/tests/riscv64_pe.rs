//! End-to-end synthetic `IMAGE_FILE_MACHINE_RISCV64` (`0x5064`) COFF -> PE32+ link tests
//! verifying all supported RISC-V relocation encodings and PE32+ `.reloc` base relocations.

use elyld_args::coff::{CoffArgs, parse as parse_coff_args};
use elyld_error::error::{Context as _, Result};
use elyld_fs::fs::{FileSystem, FileType, InputFileData, OutputFileData, OutputOptions};
use elyld_pe::reloc::{
    R_RISCV_64, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT, R_RISCV_HI20, R_RISCV_JAL,
    R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S,
    R_RISCV_RELAX,
};
use object::read::pe::{ImageNtHeaders as _, ImageOptionalHeader as _, PeFile64};
use object::{LittleEndian as LE, Object as _, ObjectSection as _, pe};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct MemFs {
    files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
}

#[derive(Debug)]
struct MemIn(Vec<u8>);

impl InputFileData for MemIn {
    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

struct MemOut {
    path: PathBuf,
    buf: Vec<u8>,
    files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
}

impl OutputFileData for MemOut {
    fn bytes(&self) -> &[u8] {
        &self.buf
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    fn finish_writing(&mut self) -> Result {
        self.files
            .lock()
            .unwrap()
            .insert(self.path.clone(), std::mem::take(&mut self.buf));
        Ok(())
    }
}

impl FileSystem for MemFs {
    type Input = MemIn;
    type Output = MemOut;

    fn open_input(
        &self,
        path: &Path,
        _prepopulate: bool,
    ) -> Result<(Self::Input, Option<Arc<File>>)> {
        let data = self
            .files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .with_context(|| format!("missing in-memory file: {}", path.display()))?;
        Ok((MemIn(data), None))
    }

    fn file_type(&self, path: &Path) -> Result<FileType> {
        if self.files.lock().unwrap().contains_key(path) {
            Ok(FileType::File)
        } else {
            elyld_error::bail!("not found: {}", path.display())
        }
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf> {
        Ok(path.to_path_buf())
    }

    fn create_output(&self, path: Arc<Path>, options: OutputOptions) -> Result<Self::Output> {
        Ok(MemOut {
            path: path.to_path_buf(),
            buf: vec![0; usize::try_from(options.size).unwrap()],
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

fn push_name8(buf: &mut Vec<u8>, name: &str) {
    let mut raw = [0u8; 8];
    let bytes = name.as_bytes();
    raw[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
    buf.extend_from_slice(&raw);
}

fn push_reloc(buf: &mut Vec<u8>, virtual_addr: u32, sym_idx: u32, typ: u16) {
    buf.extend_from_slice(&virtual_addr.to_le_bytes());
    buf.extend_from_slice(&sym_idx.to_le_bytes());
    buf.extend_from_slice(&typ.to_le_bytes());
}

fn push_sym(buf: &mut Vec<u8>, name: &str, value: u32, section_num: i16, storage_class: u8) {
    push_name8(buf, name);
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(&section_num.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // type
    buf.push(storage_class);
    buf.push(0); // aux count
}

/// Builds a synthetic `IMAGE_FILE_MACHINE_RISCV64` COFF object containing `.text` and `.data`
/// exercising every supported RISC-V relocation kind.
fn build_riscv64_coff_obj() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    // 0x00: BEQ x0, x0, helper (R_RISCV_BRANCH)
    text.extend_from_slice(&0x0000_0063u32.to_le_bytes());
    // 0x04: JAL x1, helper (R_RISCV_JAL)
    text.extend_from_slice(&0x0000_00EFu32.to_le_bytes());
    // 0x08: CALL helper -> AUIPC x1, 0; JALR x1, x1, 0 (R_RISCV_CALL + R_RISCV_RELAX)
    text.extend_from_slice(&0x0000_0097u32.to_le_bytes());
    text.extend_from_slice(&0x0000_80E7u32.to_le_bytes());
    // 0x10: CALL_PLT helper -> AUIPC x1, 0; JALR x1, x1, 0
    text.extend_from_slice(&0x0000_0097u32.to_le_bytes());
    text.extend_from_slice(&0x0000_80E7u32.to_le_bytes());
    // 0x18: PCREL_HI20 global_var -> AUIPC x10, 0
    text.extend_from_slice(&0x0000_0517u32.to_le_bytes());
    // 0x1C: PCREL_LO12_I pcrel_label -> ADDI x10, x10, 0
    text.extend_from_slice(&0x0005_0513u32.to_le_bytes());
    // 0x20: PCREL_LO12_S pcrel_label -> SD x10, 0(x10)
    text.extend_from_slice(&0x00A5_3023u32.to_le_bytes());
    // 0x24: HI20 global_var -> LUI x11, 0
    text.extend_from_slice(&0x0000_05B7u32.to_le_bytes());
    // 0x28: LO12_I global_var -> ADDI x11, x11, 0
    text.extend_from_slice(&0x0005_8593u32.to_le_bytes());
    // 0x2C: LO12_S global_var -> SD x11, 0(x11)
    text.extend_from_slice(&0x00B5_B023u32.to_le_bytes());
    // 0x30: helper: JALR x0, x1, 0
    text.extend_from_slice(&0x0000_8067u32.to_le_bytes());

    // `.data` holds an 8-byte pointer patched via R_RISCV_64.
    let data = 0u64.to_le_bytes().to_vec();

    // Symbols:
    // 0: efi_main (sec 1, off 0x00, external)
    // 1: helper   (sec 1, off 0x30, external)
    // 2: pcrel_hi (sec 1, off 0x18, static)
    // 3: gvar     (sec 2, off 0x00, external)
    let mut text_relocs = Vec::new();
    push_reloc(&mut text_relocs, 0x00, 1, R_RISCV_BRANCH);
    push_reloc(&mut text_relocs, 0x04, 1, R_RISCV_JAL);
    push_reloc(&mut text_relocs, 0x08, 1, R_RISCV_CALL);
    push_reloc(&mut text_relocs, 0x08, 1, R_RISCV_RELAX);
    push_reloc(&mut text_relocs, 0x10, 1, R_RISCV_CALL_PLT);
    push_reloc(&mut text_relocs, 0x18, 3, R_RISCV_PCREL_HI20);
    push_reloc(&mut text_relocs, 0x1C, 2, R_RISCV_PCREL_LO12_I);
    push_reloc(&mut text_relocs, 0x20, 2, R_RISCV_PCREL_LO12_S);
    push_reloc(&mut text_relocs, 0x24, 3, R_RISCV_HI20);
    push_reloc(&mut text_relocs, 0x28, 3, R_RISCV_LO12_I);
    push_reloc(&mut text_relocs, 0x2C, 3, R_RISCV_LO12_S);

    let mut data_relocs = Vec::new();
    push_reloc(&mut data_relocs, 0x00, 1, R_RISCV_64);

    let text_off = 20 + 2 * 40;
    let data_off = text_off + text.len();
    let text_rel_off = data_off + data.len();
    let data_rel_off = text_rel_off + text_relocs.len();
    let sym_off = data_rel_off + data_relocs.len();

    let mut obj = Vec::new();
    // COFF File Header (20 bytes)
    obj.extend_from_slice(&pe::IMAGE_FILE_MACHINE_RISCV64.0.to_le_bytes());
    obj.extend_from_slice(&2u16.to_le_bytes()); // NumberOfSections
    obj.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    obj.extend_from_slice(&(sym_off as u32).to_le_bytes());
    obj.extend_from_slice(&4u32.to_le_bytes()); // NumberOfSymbols
    obj.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    obj.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section 1: .text
    push_name8(&mut obj, ".text");
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    obj.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    obj.extend_from_slice(&(text.len() as u32).to_le_bytes());
    obj.extend_from_slice(&(text_off as u32).to_le_bytes());
    obj.extend_from_slice(&(text_rel_off as u32).to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    obj.extend_from_slice(&((text_relocs.len() / 10) as u16).to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    let text_chars = pe::IMAGE_SCN_CNT_CODE.0
        | pe::IMAGE_SCN_MEM_EXECUTE.0
        | pe::IMAGE_SCN_MEM_READ.0
        | pe::IMAGE_SCN_ALIGN_4BYTES.0;
    obj.extend_from_slice(&text_chars.to_le_bytes());

    // Section 2: .data
    push_name8(&mut obj, ".data");
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&(data.len() as u32).to_le_bytes());
    obj.extend_from_slice(&(data_off as u32).to_le_bytes());
    obj.extend_from_slice(&(data_rel_off as u32).to_le_bytes());
    obj.extend_from_slice(&0u32.to_le_bytes());
    obj.extend_from_slice(&((data_relocs.len() / 10) as u16).to_le_bytes());
    obj.extend_from_slice(&0u16.to_le_bytes());
    let data_chars = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
        | pe::IMAGE_SCN_MEM_READ.0
        | pe::IMAGE_SCN_MEM_WRITE.0
        | pe::IMAGE_SCN_ALIGN_8BYTES.0;
    obj.extend_from_slice(&data_chars.to_le_bytes());

    obj.extend_from_slice(&text);
    obj.extend_from_slice(&data);
    obj.extend_from_slice(&text_relocs);
    obj.extend_from_slice(&data_relocs);

    push_sym(
        &mut obj,
        "efi_main",
        0x00,
        1,
        pe::IMAGE_SYM_CLASS_EXTERNAL.0,
    );
    push_sym(&mut obj, "helper", 0x30, 1, pe::IMAGE_SYM_CLASS_EXTERNAL.0);
    push_sym(&mut obj, "pcrel_hi", 0x18, 1, pe::IMAGE_SYM_CLASS_STATIC.0);
    push_sym(&mut obj, "gvar", 0x00, 2, pe::IMAGE_SYM_CLASS_EXTERNAL.0);

    // String table size (4 bytes, empty)
    obj.extend_from_slice(&4u32.to_le_bytes());
    obj
}

#[test]
fn links_riscv64_coff_object_and_emits_base_relocations() {
    let fs = MemFs::default();
    let obj_path = PathBuf::from("rv64_efi.obj");
    fs.files
        .lock()
        .unwrap()
        .insert(obj_path, build_riscv64_coff_obj());

    let mut args = CoffArgs::default();
    parse_coff_args(
        &mut args,
        [
            "/subsystem:efi_application",
            "/entry:efi_main",
            "/base:0x00400000",
            "/nodefaultlib",
            "rv64_efi.obj",
        ]
        .into_iter(),
    )
    .expect("parse coff args");

    let image = elyld_pe::link_to_bytes(&args, &fs).expect("RISC-V64 PE32+ link succeeds");
    let parsed = PeFile64::parse(image.as_slice()).expect("valid PE32+");
    assert_eq!(
        parsed.nt_headers().file_header().machine.get(LE),
        pe::IMAGE_FILE_MACHINE_RISCV64
    );

    let reloc_sec = parsed
        .section_by_name(".reloc")
        .expect(".reloc section present");
    let reloc_bytes = reloc_sec.data().expect(".reloc data");
    let mut base_reloc_types = Vec::new();
    let mut off = 0usize;
    while off + 8 <= reloc_bytes.len() {
        let block_size =
            u32::from_le_bytes(reloc_bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        assert!(block_size >= 8 && off + block_size <= reloc_bytes.len());
        let mut cur = off + 8;
        while cur + 2 <= off + block_size {
            let entry = u16::from_le_bytes(reloc_bytes[cur..cur + 2].try_into().unwrap());
            let typ = entry >> 12;
            if typ != pe::IMAGE_REL_BASED_ABSOLUTE.0 {
                base_reloc_types.push(typ);
            }
            cur += 2;
        }
        off += block_size;
    }

    assert!(base_reloc_types.contains(&pe::IMAGE_REL_BASED_DIR64.0));
    assert!(base_reloc_types.contains(&pe::IMAGE_REL_BASED_RISCV_HIGH20.0));
    assert!(base_reloc_types.contains(&pe::IMAGE_REL_BASED_RISCV_LOW12I.0));
    assert!(base_reloc_types.contains(&pe::IMAGE_REL_BASED_RISCV_LOW12S.0));

    let opt = parsed.nt_headers().optional_header();
    let base = opt.image_base();
    assert_eq!(base, 0x0040_0000);
}
