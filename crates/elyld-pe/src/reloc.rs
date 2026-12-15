//! COFF x86_64 relocation application and PE32+ `.reloc` Base Relocation Table generation.

use crate::layout::{
    FILE_ALIGNMENT, ImageLayout, OutputSection, SECTION_ALIGNMENT, SymbolLocation, align_up_u32,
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

            let patch_off = usize::try_from(placement.offset_in_output + reloc.offset)
                .map_err(|_| elyld_error::error!("relocation offset overflow"))?;
            let patch_rva = placement
                .rva
                .checked_add(reloc.offset)
                .ok_or_else(|| elyld_error::error!("relocation RVA overflow in `{}`", obj.name))?;

            let out_sec = &mut layout.sections[placement.output_sec_idx];

            match reloc.typ {
                t if t == pe::IMAGE_REL_AMD64_ABSOLUTE.0 => {}

                t if t == pe::IMAGE_REL_AMD64_ADDR64.0 => {
                    ensure_bounds(&out_sec.data, patch_off, 8, &obj.name, &sec.name)?;
                    let addend = u64::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 8].try_into().unwrap(),
                    );
                    let value = match target_loc {
                        SymbolLocation::Virtual { rva, .. } => {
                            if !args.fixed {
                                base_relocs.push(BaseReloc {
                                    rva: patch_rva,
                                    kind: BaseRelocKind::Dir64,
                                });
                            }
                            layout
                                .image_base
                                .wrapping_add(u64::from(rva))
                                .wrapping_add(addend)
                        }
                        SymbolLocation::Absolute(v) => v.wrapping_add(addend),
                    };
                    out_sec.data[patch_off..patch_off + 8].copy_from_slice(&value.to_le_bytes());
                }

                t if t == pe::IMAGE_REL_AMD64_ADDR32.0 => {
                    ensure_bounds(&out_sec.data, patch_off, 4, &obj.name, &sec.name)?;
                    let addend = u32::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 4].try_into().unwrap(),
                    );
                    let value = match target_loc {
                        SymbolLocation::Virtual { rva, .. } => {
                            if !args.fixed {
                                base_relocs.push(BaseReloc {
                                    rva: patch_rva,
                                    kind: BaseRelocKind::HighLow,
                                });
                            }
                            let va = layout
                                .image_base
                                .wrapping_add(u64::from(rva))
                                .wrapping_add(u64::from(addend));
                            u32::try_from(va).map_err(|_| {
                                elyld_error::error!(
                                    "IMAGE_REL_AMD64_ADDR32 overflow (0x{va:x}) in `{}`",
                                    obj.name
                                )
                            })?
                        }
                        SymbolLocation::Absolute(v) => (v as u32).wrapping_add(addend),
                    };
                    out_sec.data[patch_off..patch_off + 4].copy_from_slice(&value.to_le_bytes());
                }

                t if t == pe::IMAGE_REL_AMD64_ADDR32NB.0 => {
                    ensure_bounds(&out_sec.data, patch_off, 4, &obj.name, &sec.name)?;
                    let addend = i64::from(i32::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 4].try_into().unwrap(),
                    ));
                    let target_rva = match target_loc {
                        SymbolLocation::Virtual { rva, .. } => i64::from(rva),
                        SymbolLocation::Absolute(v) => v as i64,
                    };
                    let val = u32::try_from(target_rva + addend).map_err(|_| {
                        elyld_error::error!(
                            "IMAGE_REL_AMD64_ADDR32NB overflow in `{}`:`{}`",
                            obj.name,
                            sec.name
                        )
                    })?;
                    out_sec.data[patch_off..patch_off + 4].copy_from_slice(&val.to_le_bytes());
                }

                t if (pe::IMAGE_REL_AMD64_REL32.0..=pe::IMAGE_REL_AMD64_REL32_5.0).contains(&t) => {
                    ensure_bounds(&out_sec.data, patch_off, 4, &obj.name, &sec.name)?;
                    let extra = i64::from(t - pe::IMAGE_REL_AMD64_REL32.0);
                    let addend = i64::from(i32::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 4].try_into().unwrap(),
                    ));
                    let target_rva = match target_loc {
                        SymbolLocation::Virtual { rva, .. } => i64::from(rva),
                        SymbolLocation::Absolute(v) => v as i64,
                    };
                    let delta = target_rva - (i64::from(patch_rva) + 4 + extra) + addend;
                    let disp = i32::try_from(delta).map_err(|_| {
                        elyld_error::error!(
                            "IMAGE_REL_AMD64_REL32 displacement {delta} out of 32-bit range in `{}`:`{}`",
                            obj.name,
                            sec.name
                        )
                    })?;
                    out_sec.data[patch_off..patch_off + 4].copy_from_slice(&disp.to_le_bytes());
                }

                t if t == pe::IMAGE_REL_AMD64_SECTION.0 => {
                    ensure_bounds(&out_sec.data, patch_off, 2, &obj.name, &sec.name)?;
                    let addend = u16::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 2].try_into().unwrap(),
                    );
                    let idx = match target_loc {
                        SymbolLocation::Virtual {
                            section_index_1based,
                            ..
                        } => section_index_1based,
                        SymbolLocation::Absolute(_) => 0,
                    };
                    out_sec.data[patch_off..patch_off + 2]
                        .copy_from_slice(&idx.wrapping_add(addend).to_le_bytes());
                }

                t if t == pe::IMAGE_REL_AMD64_SECREL.0 => {
                    ensure_bounds(&out_sec.data, patch_off, 4, &obj.name, &sec.name)?;
                    let addend = u32::from_le_bytes(
                        out_sec.data[patch_off..patch_off + 4].try_into().unwrap(),
                    );
                    let sec_off = match target_loc {
                        SymbolLocation::Virtual { section_offset, .. } => section_offset,
                        SymbolLocation::Absolute(v) => v as u32,
                    };
                    out_sec.data[patch_off..patch_off + 4]
                        .copy_from_slice(&sec_off.wrapping_add(addend).to_le_bytes());
                }

                other => {
                    bail!(
                        "unsupported x86_64 COFF relocation type 0x{other:04x} in `{}`:`{}`",
                        obj.name,
                        sec.name
                    );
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
        let next_rva = layout.sections.last().map_or(SECTION_ALIGNMENT, |last| {
            align_up_u32(last.rva + last.virtual_size, SECTION_ALIGNMENT)
        });
        layout.sections.push(OutputSection {
            name: ".reloc".to_owned(),
            characteristics: pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
                | pe::IMAGE_SCN_MEM_DISCARDABLE.0
                | pe::IMAGE_SCN_MEM_READ.0,
            rva: next_rva,
            virtual_size: reloc_vsize,
            raw_data_offset: 0,
            raw_data_size: align_up_u32(reloc_vsize, FILE_ALIGNMENT),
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

    let mut out = Vec::with_capacity(relocs.len() * 2 + 16);
    let mut i = 0;
    while i < relocs.len() {
        let page_rva = relocs[i].rva & !0xFFF;
        let block_start = i;
        while i < relocs.len() && (relocs[i].rva & !0xFFF) == page_rva {
            i += 1;
        }
        let entries = &relocs[block_start..i];
        let needs_pad = entries.len() % 2 == 1;
        let total_entries = entries.len() + usize::from(needs_pad);
        let block_size = (8 + total_entries * 2) as u32;

        out.extend_from_slice(&page_rva.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        for entry in entries {
            let word = ((entry.kind as u16) << 12) | ((entry.rva & 0xFFF) as u16);
            out.extend_from_slice(&word.to_le_bytes());
        }
        if needs_pad {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    out
}
