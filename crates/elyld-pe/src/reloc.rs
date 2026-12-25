//! COFF x86_64, AArch64, and RISC-V64 relocation application and PE32+ `.reloc` Base Relocation
//! Table generation.

use crate::input::PeMachine;
use crate::layout::{
    FILE_ALIGNMENT, ImageLayout, OutputSection, SECTION_ALIGNMENT, SymbolLocation,
    checked_align_up_u32,
};
use crate::resolve::ResolvedImage;
use elyld_args::coff::CoffArgs;
use elyld_error::error::Result;
use elyld_error::{bail, ensure};
pub use elyld_util::pe_invariants::{BaseReloc, BaseRelocKind, encode_base_relocations};
use hashbrown::HashMap;
use object::pe;

/// RISC-V psABI relocation type IDs supported for `IMAGE_FILE_MACHINE_RISCV64` (`0x5064`).
pub const R_RISCV_64: u16 = 2;
pub const R_RISCV_BRANCH: u16 = 16;
pub const R_RISCV_JAL: u16 = 17;
pub const R_RISCV_CALL: u16 = 18;
pub const R_RISCV_CALL_PLT: u16 = 19;
pub const R_RISCV_PCREL_HI20: u16 = 23;
pub const R_RISCV_PCREL_LO12_I: u16 = 24;
pub const R_RISCV_PCREL_LO12_S: u16 = 25;
pub const R_RISCV_HI20: u16 = 26;
pub const R_RISCV_LO12_I: u16 = 27;
pub const R_RISCV_LO12_S: u16 = 28;
pub const R_RISCV_RELAX: u16 = 51;

/// Relocated image ready for PE32+ serialization.
#[derive(Debug)]
pub struct RelocatedImage {
    pub image_base: u64,
    pub entry_rva: u32,
    pub sections: Vec<OutputSection>,
    /// `(rva, virtual_size)` of the `.reloc` Base Relocation directory, if emitted.
    pub base_reloc_dir: Option<(u32, u32)>,
    /// `(rva, virtual_size)` of the `.pdata` Exception directory, if present.
    pub exception_dir: Option<(u32, u32)>,
}

struct RelocContext<'a> {
    image_base: u64,
    fixed: bool,
    obj_name: &'a str,
    sec_name: &'a str,
    patch_off: usize,
    patch_rva: u32,
    target_loc: SymbolLocation,
}

/// Applies all COFF relocations in live sections and appends the `.reloc` Base Relocation section
/// (unless `/FIXED` was requested or no base relocations were required).
pub fn apply_relocations(
    args: &CoffArgs,
    resolved: &ResolvedImage,
    mut layout: ImageLayout,
) -> Result<RelocatedImage> {
    let _span = tracing::info_span!("Apply PE/COFF relocations").entered();

    let mut base_relocs: Vec<BaseReloc> = Vec::new();

    for &sec_ref in &resolved.live_sections {
        let obj = &resolved.objects[sec_ref.obj_idx];
        let sec = &obj.sections[sec_ref.sec_idx];
        if sec.relocations.is_empty() {
            continue;
        }
        let placement = *layout.placements.get(&sec_ref).ok_or_else(|| {
            elyld_error::error!(
                "missing layout placement for live section `{}` in `{}`",
                sec.name,
                obj.name
            )
        })?;

        let mut riscv_pcrel_hi: HashMap<u32, i64> = HashMap::new();

        for reloc in &sec.relocations {
            let resolved_sym = resolved.resolve_obj_symbol(sec_ref.obj_idx, reloc.symbol_index)?;
            let target_loc = layout.symbol_location(resolved_sym)?;

            let patch_off_u32 = placement
                .offset_in_output
                .checked_add(reloc.offset)
                .ok_or_else(|| {
                    elyld_error::error!("relocation offset overflow in `{}`", obj.name)
                })?;
            let patch_off = usize::try_from(patch_off_u32)
                .map_err(|_| elyld_error::error!("relocation offset overflow"))?;
            let patch_rva = placement
                .rva
                .checked_add(reloc.offset)
                .ok_or_else(|| elyld_error::error!("relocation RVA overflow in `{}`", obj.name))?;

            let out_sec = &mut layout.sections[placement.output_sec_idx];
            let ctx = RelocContext {
                image_base: layout.image_base,
                fixed: args.fixed,
                obj_name: &obj.name,
                sec_name: &sec.name,
                patch_off,
                patch_rva,
                target_loc,
            };

            match resolved.machine {
                PeMachine::X86_64 => {
                    apply_x86_64_reloc(reloc.typ, &ctx, &mut out_sec.data, &mut base_relocs)?;
                }
                PeMachine::AArch64 => {
                    apply_arm64_reloc(reloc.typ, &ctx, &mut out_sec.data, &mut base_relocs)?;
                }
                PeMachine::Riscv64 => {
                    apply_riscv64_reloc(
                        reloc.typ,
                        &ctx,
                        &mut out_sec.data,
                        &mut base_relocs,
                        &mut riscv_pcrel_hi,
                    )?;
                }
            }
        }
    }

    let exception_dir = layout
        .sections
        .iter()
        .find(|s| s.name == ".pdata")
        .map(|s| (s.rva, s.virtual_size));

    let base_reloc_dir = if !args.fixed && !base_relocs.is_empty() {
        let reloc_bytes = encode_base_relocations(&mut base_relocs);
        let reloc_vsize = u32::try_from(reloc_bytes.len())
            .map_err(|_| elyld_error::error!(".reloc section exceeded 4 GiB"))?;
        let next_rva = match layout.sections.last() {
            Some(last) => {
                let end = last
                    .rva
                    .checked_add(last.virtual_size)
                    .ok_or_else(|| elyld_error::error!("PE32+ RVA overflow before `.reloc`"))?;
                checked_align_up_u32(end, SECTION_ALIGNMENT)
                    .ok_or_else(|| elyld_error::error!("PE32+ aligned RVA overflow for `.reloc`"))?
            }
            None => SECTION_ALIGNMENT,
        };
        let reloc_raw_size = checked_align_up_u32(reloc_vsize, FILE_ALIGNMENT)
            .ok_or_else(|| elyld_error::error!(".reloc raw size overflow"))?;
        layout.sections.push(OutputSection {
            name: ".reloc".to_owned(),
            characteristics: pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
                | pe::IMAGE_SCN_MEM_DISCARDABLE.0
                | pe::IMAGE_SCN_MEM_READ.0,
            rva: next_rva,
            virtual_size: reloc_vsize,
            raw_data_offset: 0,
            raw_data_size: reloc_raw_size,
            data: reloc_bytes,
        });
        Some((next_rva, reloc_vsize))
    } else {
        None
    };

    Ok(RelocatedImage {
        image_base: layout.image_base,
        entry_rva: layout.entry_rva,
        sections: layout.sections,
        base_reloc_dir,
        exception_dir,
    })
}

fn apply_x86_64_reloc(
    typ: u16,
    ctx: &RelocContext<'_>,
    data: &mut [u8],
    base_relocs: &mut Vec<BaseReloc>,
) -> Result {
    match typ {
        t if t == pe::IMAGE_REL_AMD64_ABSOLUTE.0 => Ok(()),
        t if t == pe::IMAGE_REL_AMD64_ADDR64.0 => apply_addr64(ctx, data, base_relocs),
        t if t == pe::IMAGE_REL_AMD64_ADDR32.0 => apply_addr32(ctx, data, base_relocs),
        t if t == pe::IMAGE_REL_AMD64_ADDR32NB.0 => apply_addr32nb(ctx, data),
        t if (pe::IMAGE_REL_AMD64_REL32.0..=pe::IMAGE_REL_AMD64_REL32_5.0).contains(&t) => {
            let extra = i64::from(t - pe::IMAGE_REL_AMD64_REL32.0);
            apply_rel32(ctx, data, extra)
        }
        t if t == pe::IMAGE_REL_AMD64_SECTION.0 => apply_section_index(ctx, data),
        t if t == pe::IMAGE_REL_AMD64_SECREL.0 => apply_secrel(ctx, data),
        other => bail!(
            "unsupported x86_64 COFF relocation type 0x{other:04x} in `{}`:`{}`",
            ctx.obj_name,
            ctx.sec_name
        ),
    }
}

fn apply_arm64_reloc(
    typ: u16,
    ctx: &RelocContext<'_>,
    data: &mut [u8],
    base_relocs: &mut Vec<BaseReloc>,
) -> Result {
    match typ {
        t if t == pe::IMAGE_REL_ARM64_ABSOLUTE.0 => Ok(()),
        t if t == pe::IMAGE_REL_ARM64_ADDR64.0 => apply_addr64(ctx, data, base_relocs),
        t if t == pe::IMAGE_REL_ARM64_ADDR32.0 => apply_addr32(ctx, data, base_relocs),
        t if t == pe::IMAGE_REL_ARM64_ADDR32NB.0 => apply_addr32nb(ctx, data),
        t if t == pe::IMAGE_REL_ARM64_REL32.0 => apply_rel32(ctx, data, 0),
        t if t == pe::IMAGE_REL_ARM64_SECTION.0 => apply_section_index(ctx, data),
        t if t == pe::IMAGE_REL_ARM64_SECREL.0 => apply_secrel(ctx, data),

        // B / BL: 26-bit signed instruction-word offset in bits [25:0].
        t if t == pe::IMAGE_REL_ARM64_BRANCH26.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let addend = sign_extend_i64(u64::from(insn & 0x03FF_FFFF), 26) << 2;
            let target = target_rva_i64(ctx.target_loc);
            let delta = target - i64::from(ctx.patch_rva) + addend;
            ensure!(
                (delta & 3) == 0 && (-(1 << 27)..(1 << 27)).contains(&delta),
                "IMAGE_REL_ARM64_BRANCH26 target delta {delta} out of range in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
            let patched = (insn & 0xFC00_0000) | imm26;
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // ADRP: 21-bit signed 4 KiB page delta (`immlo` [30:29], `immhi` [23:5]).
        t if t == pe::IMAGE_REL_ARM64_PAGEBASE_REL21.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let orig_imm21 = u64::from(((insn >> 29) & 0x3) | (((insn >> 5) & 0x7_FFFF) << 2));
            let addend = sign_extend_i64(orig_imm21, 21);
            let target = target_rva_i64(ctx.target_loc) + addend;
            let page_delta = ((target & !0xFFF) - (i64::from(ctx.patch_rva) & !0xFFF)) >> 12;
            ensure!(
                (-(1 << 20)..(1 << 20)).contains(&page_delta),
                "IMAGE_REL_ARM64_PAGEBASE_REL21 page delta {page_delta} out of range in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let patched = encode_arm64_imm21(insn, page_delta as u32);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // ADR: 21-bit signed byte delta (`immlo` [30:29], `immhi` [23:5]).
        t if t == pe::IMAGE_REL_ARM64_REL21.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let orig_imm21 = u64::from(((insn >> 29) & 0x3) | (((insn >> 5) & 0x7_FFFF) << 2));
            let addend = sign_extend_i64(orig_imm21, 21);
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva) + addend;
            ensure!(
                (-(1 << 20)..(1 << 20)).contains(&delta),
                "IMAGE_REL_ARM64_REL21 delta {delta} out of range in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let patched = encode_arm64_imm21(insn, delta as u32);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // ADD/SUB (immediate): 12-bit unsigned page offset in bits [21:10].
        t if t == pe::IMAGE_REL_ARM64_PAGEOFFSET_12A.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let orig_imm = (insn >> 10) & 0xFFF;
            let addend = if ((insn >> 22) & 1) != 0 {
                orig_imm << 12
            } else {
                orig_imm
            };
            let target = (target_rva_i64(ctx.target_loc) as u32).wrapping_add(addend);
            let page_off = target & 0xFFF;
            let patched = (insn & !(0xFFF << 10)) | (page_off << 10);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // LDR/STR (unsigned offset): scaled 12-bit page offset in bits [21:10].
        t if t == pe::IMAGE_REL_ARM64_PAGEOFFSET_12L.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let shift = arm64_ldst_shift(insn);
            let orig_scaled = (insn >> 10) & 0xFFF;
            let addend = orig_scaled << shift;
            let target = (target_rva_i64(ctx.target_loc) as u32).wrapping_add(addend);
            let page_off = target & 0xFFF;
            ensure!(
                (page_off & ((1u32 << shift) - 1)) == 0,
                "IMAGE_REL_ARM64_PAGEOFFSET_12L offset 0x{page_off:x} misaligned for shift {shift} in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let scaled = (page_off >> shift) & 0xFFF;
            let patched = (insn & !(0xFFF << 10)) | (scaled << 10);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Section-relative immediate variants (TLS / static offsets).
        t if t == pe::IMAGE_REL_ARM64_SECREL_LOW12A.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let addend = (insn >> 10) & 0xFFF;
            let sec_off = target_sec_offset(ctx.target_loc).wrapping_add(addend);
            let patched = (insn & !(0xFFF << 10)) | ((sec_off & 0xFFF) << 10);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }
        t if t == pe::IMAGE_REL_ARM64_SECREL_HIGH12A.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let addend = ((insn >> 10) & 0xFFF) << 12;
            let sec_off = target_sec_offset(ctx.target_loc).wrapping_add(addend);
            let hi12 = (sec_off >> 12) & 0xFFF;
            let patched = (insn & !(0xFFF << 10)) | (hi12 << 10);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }
        t if t == pe::IMAGE_REL_ARM64_SECREL_LOW12L.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let shift = arm64_ldst_shift(insn);
            let addend = ((insn >> 10) & 0xFFF) << shift;
            let sec_off = target_sec_offset(ctx.target_loc).wrapping_add(addend) & 0xFFF;
            let scaled = (sec_off >> shift) & 0xFFF;
            let patched = (insn & !(0xFFF << 10)) | (scaled << 10);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // B.cond / CBZ / CBNZ: 19-bit signed word offset in bits [23:5].
        t if t == pe::IMAGE_REL_ARM64_BRANCH19.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let addend = sign_extend_i64(u64::from((insn >> 5) & 0x7_FFFF), 19) << 2;
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva) + addend;
            ensure!(
                (delta & 3) == 0 && (-(1 << 20)..(1 << 20)).contains(&delta),
                "IMAGE_REL_ARM64_BRANCH19 delta {delta} out of range in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let imm19 = ((delta >> 2) as u32) & 0x7_FFFF;
            let patched = (insn & !(0x7_FFFF << 5)) | (imm19 << 5);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // TBZ / TBNZ: 14-bit signed word offset in bits [18:5].
        t if t == pe::IMAGE_REL_ARM64_BRANCH14.0 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let addend = sign_extend_i64(u64::from((insn >> 5) & 0x3FFF), 14) << 2;
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva) + addend;
            ensure!(
                (delta & 3) == 0 && (-(1 << 15)..(1 << 15)).contains(&delta),
                "IMAGE_REL_ARM64_BRANCH14 delta {delta} out of range in `{}`:`{}`",
                ctx.obj_name,
                ctx.sec_name
            );
            let imm14 = ((delta >> 2) as u32) & 0x3FFF;
            let patched = (insn & !(0x3FFF << 5)) | (imm14 << 5);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        other => bail!(
            "unsupported AArch64 COFF relocation type 0x{other:04x} in `{}`:`{}`",
            ctx.obj_name,
            ctx.sec_name
        ),
    }
}

fn apply_addr64(
    ctx: &RelocContext<'_>,
    data: &mut [u8],
    base_relocs: &mut Vec<BaseReloc>,
) -> Result {
    ensure_bounds(data, ctx.patch_off, 8, ctx.obj_name, ctx.sec_name)?;
    let addend = u64::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 8].try_into().unwrap());
    let value = match ctx.target_loc {
        SymbolLocation::Virtual { rva, .. } => {
            if !ctx.fixed {
                base_relocs.push(BaseReloc {
                    rva: ctx.patch_rva,
                    kind: BaseRelocKind::Dir64,
                });
            }
            ctx.image_base
                .wrapping_add(u64::from(rva))
                .wrapping_add(addend)
        }
        SymbolLocation::Absolute(v) => v.wrapping_add(addend),
    };
    data[ctx.patch_off..ctx.patch_off + 8].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn apply_addr32(
    ctx: &RelocContext<'_>,
    data: &mut [u8],
    base_relocs: &mut Vec<BaseReloc>,
) -> Result {
    ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
    let addend = u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
    let value = match ctx.target_loc {
        SymbolLocation::Virtual { rva, .. } => {
            if !ctx.fixed {
                base_relocs.push(BaseReloc {
                    rva: ctx.patch_rva,
                    kind: BaseRelocKind::HighLow,
                });
            }
            let va = ctx
                .image_base
                .wrapping_add(u64::from(rva))
                .wrapping_add(u64::from(addend));
            u32::try_from(va).map_err(|_| {
                elyld_error::error!("ADDR32 overflow (0x{va:x}) in `{}`", ctx.obj_name)
            })?
        }
        SymbolLocation::Absolute(v) => (v as u32).wrapping_add(addend),
    };
    data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn apply_addr32nb(ctx: &RelocContext<'_>, data: &mut [u8]) -> Result {
    ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
    let addend = i64::from(i32::from_le_bytes(
        data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap(),
    ));
    let target_rva = target_rva_i64(ctx.target_loc);
    let val = u32::try_from(target_rva + addend).map_err(|_| {
        elyld_error::error!("ADDR32NB overflow in `{}`:`{}`", ctx.obj_name, ctx.sec_name)
    })?;
    data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn apply_rel32(ctx: &RelocContext<'_>, data: &mut [u8], extra: i64) -> Result {
    ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
    let addend = i64::from(i32::from_le_bytes(
        data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap(),
    ));
    let target_rva = target_rva_i64(ctx.target_loc);
    let delta = target_rva - (i64::from(ctx.patch_rva) + 4 + extra) + addend;
    let disp = i32::try_from(delta).map_err(|_| {
        elyld_error::error!(
            "REL32 displacement {delta} out of 32-bit range in `{}`:`{}`",
            ctx.obj_name,
            ctx.sec_name
        )
    })?;
    data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&disp.to_le_bytes());
    Ok(())
}

fn apply_section_index(ctx: &RelocContext<'_>, data: &mut [u8]) -> Result {
    ensure_bounds(data, ctx.patch_off, 2, ctx.obj_name, ctx.sec_name)?;
    let addend = u16::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 2].try_into().unwrap());
    let idx = match ctx.target_loc {
        SymbolLocation::Virtual {
            section_index_1based,
            ..
        } => section_index_1based,
        SymbolLocation::Absolute(_) => 0,
    };
    data[ctx.patch_off..ctx.patch_off + 2].copy_from_slice(&idx.wrapping_add(addend).to_le_bytes());
    Ok(())
}

fn apply_secrel(ctx: &RelocContext<'_>, data: &mut [u8]) -> Result {
    ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
    let addend = u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
    let sec_off = target_sec_offset(ctx.target_loc);
    data[ctx.patch_off..ctx.patch_off + 4]
        .copy_from_slice(&sec_off.wrapping_add(addend).to_le_bytes());
    Ok(())
}

const fn target_rva_i64(loc: SymbolLocation) -> i64 {
    match loc {
        SymbolLocation::Virtual { rva, .. } => rva as i64,
        SymbolLocation::Absolute(v) => v as i64,
    }
}

const fn target_sec_offset(loc: SymbolLocation) -> u32 {
    match loc {
        SymbolLocation::Virtual { section_offset, .. } => section_offset,
        SymbolLocation::Absolute(v) => v as u32,
    }
}

const fn sign_extend_i64(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

const fn encode_arm64_imm21(insn: u32, imm21: u32) -> u32 {
    let immlo = (imm21 & 0x3) << 29;
    let immhi = ((imm21 >> 2) & 0x7_FFFF) << 5;
    (insn & 0x9F00_001F) | immlo | immhi
}

/// Decodes the log2 access size (`0..=4`) of an AArch64 unsigned-offset `LDR`/`STR` instruction.
const fn arm64_ldst_shift(insn: u32) -> u32 {
    let size = (insn >> 30) & 0x3;
    let is_simd = ((insn >> 26) & 0x1) != 0;
    let opc = (insn >> 22) & 0x3;
    if size == 0 && is_simd && (opc & 0x2) != 0 {
        4
    } else {
        size
    }
}

fn apply_riscv64_reloc(
    typ: u16,
    ctx: &RelocContext<'_>,
    data: &mut [u8],
    base_relocs: &mut Vec<BaseReloc>,
    pcrel_hi: &mut HashMap<u32, i64>,
) -> Result {
    match typ {
        R_RISCV_RELAX => Ok(()),
        R_RISCV_64 => apply_addr64(ctx, data, base_relocs),

        // Conditional branch (B-type: BEQ/BNE/BLT/BGE/BLTU/BGEU).
        R_RISCV_BRANCH => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva);
            let patched = encode_riscv_b_imm13(insn, delta).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_BRANCH delta {delta} out of range or misaligned in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Unconditional jump (J-type: JAL).
        R_RISCV_JAL => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva);
            let patched = encode_riscv_j_imm21(insn, delta).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_JAL delta {delta} out of range or misaligned in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // 32-bit PC-relative call pair (`AUIPC` + `JALR`).
        R_RISCV_CALL | R_RISCV_CALL_PLT => {
            ensure_bounds(data, ctx.patch_off, 8, ctx.obj_name, ctx.sec_name)?;
            let auipc =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let jalr = u32::from_le_bytes(
                data[ctx.patch_off + 4..ctx.patch_off + 8]
                    .try_into()
                    .unwrap(),
            );
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva);
            let (hi20, lo12) = split_riscv_hi20_lo12(delta).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_CALL delta {delta} out of 32-bit signed range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            let patched_auipc = encode_riscv_u_imm20(auipc, hi20);
            let patched_jalr = encode_riscv_i_imm12(jalr, lo12);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched_auipc.to_le_bytes());
            data[ctx.patch_off + 4..ctx.patch_off + 8].copy_from_slice(&patched_jalr.to_le_bytes());
            Ok(())
        }

        // Upper 20 bits of PC-relative address (`AUIPC`), recorded for paired LO12 relocations.
        R_RISCV_PCREL_HI20 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let delta = target_rva_i64(ctx.target_loc) - i64::from(ctx.patch_rva);
            let (hi20, lo12) = split_riscv_hi20_lo12(delta).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_PCREL_HI20 delta {delta} out of range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            pcrel_hi.insert(ctx.patch_rva, i64::from(lo12));
            let patched = encode_riscv_u_imm20(insn, hi20);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Lower 12 bits of PC-relative address (I-type). Target symbol names the paired HI20 RVA.
        R_RISCV_PCREL_LO12_I => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let hi_rva = u32::try_from(target_rva_i64(ctx.target_loc)).map_err(|_| {
                elyld_error::error!(
                    "R_RISCV_PCREL_LO12_I target RVA out of range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            let lo12 = *pcrel_hi.get(&hi_rva).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_PCREL_LO12_I missing paired PCREL_HI20 at RVA 0x{hi_rva:x} in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            let patched = encode_riscv_i_imm12(insn, lo12 as i32);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Lower 12 bits of PC-relative address (S-type). Target symbol names the paired HI20 RVA.
        R_RISCV_PCREL_LO12_S => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let hi_rva = u32::try_from(target_rva_i64(ctx.target_loc)).map_err(|_| {
                elyld_error::error!(
                    "R_RISCV_PCREL_LO12_S target RVA out of range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            let lo12 = *pcrel_hi.get(&hi_rva).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_PCREL_LO12_S missing paired PCREL_HI20 at RVA 0x{hi_rva:x} in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            let patched = encode_riscv_s_imm12(insn, lo12 as i32);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Absolute upper 20 bits (`LUI`) with PE32+ base relocation entry.
        R_RISCV_HI20 => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let target_va = target_va_i64(ctx.image_base, ctx.target_loc)?;
            let (hi20, _) = split_riscv_hi20_lo12(target_va).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_HI20 target VA 0x{target_va:x} out of signed 32-bit range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            if !ctx.fixed && matches!(ctx.target_loc, SymbolLocation::Virtual { .. }) {
                base_relocs.push(BaseReloc {
                    rva: ctx.patch_rva,
                    kind: BaseRelocKind::RiscvHigh20,
                });
            }
            let patched = encode_riscv_u_imm20(insn, hi20);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Absolute lower 12 bits (I-type) with PE32+ base relocation entry.
        R_RISCV_LO12_I => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let target_va = target_va_i64(ctx.image_base, ctx.target_loc)?;
            let (_, lo12) = split_riscv_hi20_lo12(target_va).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_LO12_I target VA 0x{target_va:x} out of signed 32-bit range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            if !ctx.fixed && matches!(ctx.target_loc, SymbolLocation::Virtual { .. }) {
                base_relocs.push(BaseReloc {
                    rva: ctx.patch_rva,
                    kind: BaseRelocKind::RiscvLow12I,
                });
            }
            let patched = encode_riscv_i_imm12(insn, lo12);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        // Absolute lower 12 bits (S-type) with PE32+ base relocation entry.
        R_RISCV_LO12_S => {
            ensure_bounds(data, ctx.patch_off, 4, ctx.obj_name, ctx.sec_name)?;
            let insn =
                u32::from_le_bytes(data[ctx.patch_off..ctx.patch_off + 4].try_into().unwrap());
            let target_va = target_va_i64(ctx.image_base, ctx.target_loc)?;
            let (_, lo12) = split_riscv_hi20_lo12(target_va).ok_or_else(|| {
                elyld_error::error!(
                    "R_RISCV_LO12_S target VA 0x{target_va:x} out of signed 32-bit range in `{}`:`{}`",
                    ctx.obj_name,
                    ctx.sec_name
                )
            })?;
            if !ctx.fixed && matches!(ctx.target_loc, SymbolLocation::Virtual { .. }) {
                base_relocs.push(BaseReloc {
                    rva: ctx.patch_rva,
                    kind: BaseRelocKind::RiscvLow12S,
                });
            }
            let patched = encode_riscv_s_imm12(insn, lo12);
            data[ctx.patch_off..ctx.patch_off + 4].copy_from_slice(&patched.to_le_bytes());
            Ok(())
        }

        other => bail!(
            "unsupported RISC-V64 COFF relocation type 0x{other:04x} in `{}`:`{}`",
            ctx.obj_name,
            ctx.sec_name
        ),
    }
}

fn target_va_i64(image_base: u64, loc: SymbolLocation) -> Result<i64> {
    let va = match loc {
        SymbolLocation::Virtual { rva, .. } => image_base.wrapping_add(u64::from(rva)),
        SymbolLocation::Absolute(v) => v,
    };
    i64::try_from(va).map_err(|_| elyld_error::error!("RISC-V target VA 0x{va:x} overflowed i64"))
}

/// Splits a signed 32-bit-representable RISC-V offset/address into `(hi20, lo12)` such that
/// `((hi20 as i64) << 12) + (lo12 as i64) == value` with `lo12 in -2048..=2047`.
#[must_use]
pub const fn split_riscv_hi20_lo12(value: i64) -> Option<(i32, i32)> {
    // Upper bound accounts for the +0x800 carry rounding used by RISC-V HI20/LO12 pairs.
    let Some(rounded) = value.checked_add(0x800) else {
        return None;
    };
    if value < -(1i64 << 31) || rounded > ((1i64 << 31) - 1) {
        return None;
    }
    let hi20 = (rounded >> 12) as i32;
    let lo12 = (value - ((hi20 as i64) << 12)) as i32;
    Some((hi20, lo12))
}

/// Encodes a 20-bit upper immediate into a RISC-V U-type instruction (`LUI` / `AUIPC`).
#[must_use]
pub const fn encode_riscv_u_imm20(insn: u32, hi20: i32) -> u32 {
    (insn & 0x0000_0FFF) | ((hi20 as u32) << 12)
}

/// Encodes a signed 12-bit immediate into a RISC-V I-type instruction (`ADDI` / `LD` / `JALR`).
#[must_use]
pub const fn encode_riscv_i_imm12(insn: u32, lo12: i32) -> u32 {
    (insn & 0x000F_FFFF) | (((lo12 as u32) & 0x0FFF) << 20)
}

/// Encodes a signed 12-bit immediate into a RISC-V S-type instruction (`SW` / `SD`).
#[must_use]
pub const fn encode_riscv_s_imm12(insn: u32, lo12: i32) -> u32 {
    let imm = (lo12 as u32) & 0x0FFF;
    let imm_lo = (imm & 0x1F) << 7;
    let imm_hi = ((imm >> 5) & 0x7F) << 25;
    (insn & 0x01FF_F07F) | imm_lo | imm_hi
}

/// Encodes a 2-byte-aligned signed 13-bit delta (`-4096..=4094`) into a RISC-V B-type instruction.
#[must_use]
pub const fn encode_riscv_b_imm13(insn: u32, delta: i64) -> Option<u32> {
    if (delta & 1) != 0 || delta < -4096 || delta > 4094 {
        return None;
    }
    let imm = delta as u32;
    let bit12 = ((imm >> 12) & 0x1) << 31;
    let bits10_5 = ((imm >> 5) & 0x3F) << 25;
    let bits4_1 = ((imm >> 1) & 0xF) << 8;
    let bit11 = ((imm >> 11) & 0x1) << 7;
    Some((insn & 0x01FF_F07F) | bit12 | bits10_5 | bits4_1 | bit11)
}

/// Encodes a 2-byte-aligned signed 21-bit delta (`-1MiB..=+1MiB-2`) into a RISC-V J-type (`JAL`).
#[must_use]
pub const fn encode_riscv_j_imm21(insn: u32, delta: i64) -> Option<u32> {
    if (delta & 1) != 0 || delta < -(1i64 << 20) || delta > ((1i64 << 20) - 2) {
        return None;
    }
    let imm = delta as u32;
    let bit20 = ((imm >> 20) & 0x1) << 31;
    let bits10_1 = ((imm >> 1) & 0x3FF) << 21;
    let bit11 = ((imm >> 11) & 0x1) << 20;
    let bits19_12 = ((imm >> 12) & 0xFF) << 12;
    Some((insn & 0x0000_0FFF) | bit20 | bits10_1 | bit11 | bits19_12)
}

fn ensure_bounds(
    data: &[u8],
    offset: usize,
    width: usize,
    obj_name: &str,
    sec_name: &str,
) -> Result {
    ensure!(
        offset
            .checked_add(width)
            .is_some_and(|end| end <= data.len()),
        "relocation at offset 0x{offset:x} (+{width}) out of bounds in `{obj_name}`:`{sec_name}` (len 0x{:x})",
        data.len()
    );
    Ok(())
}

#[cfg(test)]
mod riscv_tests {
    use super::*;

    #[test]
    fn riscv_hi20_lo12_roundtrips_positive_negative_and_boundary() {
        for v in [
            0i64,
            1,
            2047,
            2048,
            -1,
            -2048,
            -2049,
            0x1400_1234,
            0x1400_0FF8,
            -(1i64 << 31),
            (1i64 << 31) - 0x801,
        ] {
            let (hi, lo) = split_riscv_hi20_lo12(v).expect("in range");
            assert!((-2048..=2047).contains(&lo));
            assert_eq!((i64::from(hi) << 12) + i64::from(lo), v);
        }
        assert_eq!(split_riscv_hi20_lo12(1i64 << 31), None);
        assert_eq!(split_riscv_hi20_lo12(-(1i64 << 31) - 1), None);
    }

    #[test]
    fn riscv_b_and_j_encoders_check_alignment_and_range() {
        let beq = 0x0000_0063u32;
        assert_eq!(encode_riscv_b_imm13(beq, 1), None);
        assert_eq!(encode_riscv_b_imm13(beq, -4098), None);
        assert_eq!(encode_riscv_b_imm13(beq, 4096), None);
        let enc_b = encode_riscv_b_imm13(beq, -4096).unwrap();
        assert_eq!(enc_b & 0x7F, 0x63);
        assert_eq!((enc_b >> 31) & 1, 1);

        let jal = 0x0000_00EFu32;
        assert_eq!(encode_riscv_j_imm21(jal, 3), None);
        assert_eq!(encode_riscv_j_imm21(jal, 1 << 20), None);
        let enc_j = encode_riscv_j_imm21(jal, 0x1024).unwrap();
        assert_eq!(enc_j & 0xFFF, 0x0EF);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_riscv_hi20_lo12_roundtrip() {
        let v: i64 = kani::any();
        if let Some((hi, lo)) = split_riscv_hi20_lo12(v) {
            assert!(lo >= -2048 && lo <= 2047);
            assert_eq!(((hi as i64) << 12) + (lo as i64), v);
        }
    }

    #[kani::proof]
    fn kani_riscv_b_type_encode_preserves_opcode() {
        let insn: u32 = kani::any();
        let delta: i64 = kani::any();
        if let Some(patched) = encode_riscv_b_imm13(insn, delta) {
            assert_eq!(delta & 1, 0);
            assert!(delta >= -4096 && delta <= 4094);
            assert_eq!(patched & 0x7F, insn & 0x7F);
            assert_eq!(patched & 0x01FF_F000, insn & 0x01FF_F000);
        }
    }

    #[kani::proof]
    fn kani_riscv_j_type_encode_preserves_opcode() {
        let insn: u32 = kani::any();
        let delta: i64 = kani::any();
        if let Some(patched) = encode_riscv_j_imm21(insn, delta) {
            assert_eq!(delta & 1, 0);
            assert!(delta >= -(1i64 << 20) && delta <= ((1i64 << 20) - 2));
            assert_eq!(patched & 0x0000_0FFF, insn & 0x0000_0FFF);
        }
    }

    #[kani::proof]
    fn kani_riscv_i_s_encode_preserve_low_bits() {
        let insn: u32 = kani::any();
        let lo12: i32 = kani::any();
        let enc_i = encode_riscv_i_imm12(insn, lo12);
        let enc_s = encode_riscv_s_imm12(insn, lo12);
        assert_eq!(enc_i & 0x000F_FFFF, insn & 0x000F_FFFF);
        assert_eq!(enc_s & 0x7F, insn & 0x7F);
        assert_eq!(enc_s & 0x01FF_F000, insn & 0x01FF_F000);
    }
}
