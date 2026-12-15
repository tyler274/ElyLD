//! COFF x86_64 and AArch64 relocation application and PE32+ `.reloc` Base Relocation Table
//! generation.

use crate::input::PeMachine;
use crate::layout::{
    FILE_ALIGNMENT, ImageLayout, OutputSection, SECTION_ALIGNMENT, SymbolLocation,
    checked_align_up_u32,
};
use crate::resolve::ResolvedImage;
use elyld_args::coff::CoffArgs;
use elyld_error::error::Result;
use elyld_error::{bail, ensure};
use object::pe;

/// Base relocation entry kind encoded in the upper 4 bits of each `.reloc` `u16` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum BaseRelocKind {
    HighLow = pe::IMAGE_REL_BASED_HIGHLOW.0,
    Dir64 = pe::IMAGE_REL_BASED_DIR64.0,
}

/// A single PE base relocation site collected during COFF relocation application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaseReloc {
    pub rva: u32,
    pub kind: BaseRelocKind,
}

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

/// Encodes base relocation sites into the PE32+ `.reloc` table format: 4 KiB page-grouped blocks
/// (`[u32 page_rva, u32 block_size, u16 entries...]`) padded to 4-byte block boundaries with
/// `IMAGE_REL_BASED_ABSOLUTE` (`0x0000`).
#[must_use]
pub fn encode_base_relocations(relocs: &mut [BaseReloc]) -> Vec<u8> {
    if relocs.is_empty() {
        return Vec::new();
    }
    relocs.sort_unstable();

    let mut out = Vec::with_capacity(relocs.len() * 2 + 24);
    let mut i = 0;
    while i < relocs.len() {
        let page_rva = relocs[i].rva & !0xFFF;
        let block_start = i;
        while i < relocs.len() && (relocs[i].rva & !0xFFF) == page_rva {
            i += 1;
        }
        let page_slice = &relocs[block_start..i];
        let mut unique_count: usize = 0;
        let mut prev: Option<BaseReloc> = None;
        for &entry in page_slice {
            if prev != Some(entry) {
                unique_count += 1;
                prev = Some(entry);
            }
        }
        let needs_pad = (unique_count & 1) == 1;
        let total_entries = unique_count + usize::from(needs_pad);
        let block_size = (8 + total_entries * 2) as u32;

        out.extend_from_slice(&page_rva.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        prev = None;
        for &entry in page_slice {
            if prev == Some(entry) {
                continue;
            }
            prev = Some(entry);
            let word = ((entry.kind as u16) << 12) | ((entry.rva & 0xFFF) as u16);
            out.extend_from_slice(&word.to_le_bytes());
        }
        if needs_pad {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    out
}
