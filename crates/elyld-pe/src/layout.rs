//! PE32+ output section grouping (`$`-suffix ordering) and RVA / file-offset layout.

use crate::input::PeMachine;
use crate::resolve::{ResolvedImage, ResolvedSymbol, SectionRef};
use elyld_args::coff::CoffArgs;
use elyld_error::ensure;
use elyld_error::error::Result;
use hashbrown::HashMap;
use object::pe;

/// Standard PE32+ / UEFI page alignment (4 KiB).
pub const SECTION_ALIGNMENT: u32 = 0x1000;
/// Standard PE32+ file alignment (512 bytes).
pub const FILE_ALIGNMENT: u32 = 0x200;
/// DOS header + stub size (`e_lfanew`).
pub const PE_HEADER_OFFSET: u32 = 0x80;
/// Size of `PE\0\0` signature + COFF header + PE32+ Optional Header (`4 + 20 + 240`).
pub const NT_HEADERS_SIZE: u32 = 4 + 20 + 240;
/// Size of a single PE section header (`IMAGE_SECTION_HEADER`).
pub const SECTION_HEADER_SIZE: u32 = 40;

const _: () = {
    assert!(SECTION_ALIGNMENT.is_power_of_two());
    assert!(FILE_ALIGNMENT.is_power_of_two());
    assert!(SECTION_ALIGNMENT >= FILE_ALIGNMENT);
    assert!(PE_HEADER_OFFSET == 0x80);
    assert!(NT_HEADERS_SIZE == 264);
    assert!(SECTION_HEADER_SIZE == 40);
};

/// Mask of object-only COFF section flags that must be stripped from PE image section headers.
const OBJECT_ONLY_SCN_FLAGS: u32 = pe::IMAGE_SCN_ALIGN_MASK
    | pe::IMAGE_SCN_LNK_COMDAT.0
    | pe::IMAGE_SCN_LNK_NRELOC_OVFL.0
    | pe::IMAGE_SCN_LNK_INFO.0
    | pe::IMAGE_SCN_LNK_REMOVE.0
    | pe::IMAGE_SCN_LNK_OTHER.0;

/// Combined mask of `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE` used to enforce strict `W^X`.
pub const IMAGE_SCN_WX_MASK: u32 = pe::IMAGE_SCN_MEM_WRITE.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;

/// Returns `true` if `characteristics` marks a section both writable and executable (`W|X`).
#[must_use]
pub const fn has_wx_violation(characteristics: u32) -> bool {
    (characteristics & IMAGE_SCN_WX_MASK) == IMAGE_SCN_WX_MASK
}

/// Returns `true` if `name` is a UEFI/Authenticode metadata section that must remain strictly
/// read-only (neither writable nor executable).
#[must_use]
pub fn is_readonly_metadata_section(name: &str) -> bool {
    matches!(name, ".sbat" | ".osrel" | ".cmdline" | ".uname" | ".reloc")
}

/// Violation detected by [`check_section_characteristics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionCharacteristicsError {
    /// Section has both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` set.
    WxViolation,
    /// UEFI/Authenticode metadata section (`.sbat`, `.osrel`, `.cmdline`, `.uname`, `.reloc`)
    /// carries `IMAGE_SCN_MEM_WRITE` or `IMAGE_SCN_MEM_EXECUTE`.
    MetadataNotReadOnly,
}

/// Pure, zero-allocation section characteristics validator enforcing strict `W^X` and read-only
/// metadata invariants.
pub fn check_section_characteristics(
    name: &str,
    characteristics: u32,
) -> core::result::Result<(), SectionCharacteristicsError> {
    if has_wx_violation(characteristics) {
        return Err(SectionCharacteristicsError::WxViolation);
    }
    if is_readonly_metadata_section(name) && (characteristics & IMAGE_SCN_WX_MASK) != 0 {
        return Err(SectionCharacteristicsError::MetadataNotReadOnly);
    }
    Ok(())
}

/// Validates section characteristics against strict `W^X` and read-only metadata invariants.
pub fn validate_section_characteristics(name: &str, characteristics: u32) -> Result {
    match check_section_characteristics(name, characteristics) {
        Ok(()) => Ok(()),
        Err(SectionCharacteristicsError::WxViolation) => {
            elyld_error::bail!(
                "PE32+ W^X violation: output section `{name}` has both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE (0x{characteristics:08x})"
            )
        }
        Err(SectionCharacteristicsError::MetadataNotReadOnly) => {
            elyld_error::bail!(
                "PE32+ security violation: metadata section `{name}` must be read-only (characteristics 0x{characteristics:08x})"
            )
        }
    }
}

/// Placement of one live input section inside an output PE section.
#[derive(Debug, Clone, Copy)]
pub struct InputSectionPlacement {
    pub sec_ref: SectionRef,
    /// Index into `ImageLayout::sections`.
    pub output_sec_idx: usize,
    /// Byte offset from the start of the output section.
    pub offset_in_output: u32,
    /// Final RVA (`output_section.rva + offset_in_output`).
    pub rva: u32,
}

/// A merged output PE section (prior to `.reloc`, which is appended after relocation application).
#[derive(Debug, Clone)]
pub struct OutputSection {
    /// PE section name (up to 8 bytes for standard sections: `.text`, `.rdata`, `.data`, `.bss`,
    /// `.pdata`, `.xdata`, `.reloc`).
    pub name: String,
    pub characteristics: u32,
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_data_offset: u32,
    pub raw_data_size: u32,
    /// Mutable payload bytes (empty for pure-BSS sections).
    pub data: Vec<u8>,
}

/// Complete section and symbol layout prior to applying relocations and appending `.reloc`.
#[derive(Debug)]
pub struct ImageLayout {
    pub image_base: u64,
    pub sections: Vec<OutputSection>,
    pub placements: HashMap<SectionRef, InputSectionPlacement>,
    /// RVA and output section index for each common symbol (indexed by `common_idx`).
    pub common_placements: Vec<(usize, u32, u32)>,
    /// RVA of the entry point symbol.
    pub entry_rva: u32,
}

impl ImageLayout {
    /// Computes `(rva, output_sec_idx_1based, offset_in_output_sec)` for a [`ResolvedSymbol`].
    pub fn symbol_location(&self, sym: ResolvedSymbol) -> Result<SymbolLocation> {
        match sym {
            ResolvedSymbol::Section { sec, offset } => {
                let p = self.placements.get(&sec).ok_or_else(|| {
                    elyld_error::error!(
                        "symbol targets unplaced section ({}, {})",
                        sec.obj_idx,
                        sec.sec_idx
                    )
                })?;
                Ok(SymbolLocation::Virtual {
                    rva: p.rva.checked_add(offset).ok_or_else(|| {
                        elyld_error::error!("RVA overflow for section symbol offset {offset}")
                    })?,
                    section_index_1based: u16::try_from(p.output_sec_idx + 1)
                        .map_err(|_| elyld_error::error!("too many PE output sections"))?,
                    section_offset: p.offset_in_output.checked_add(offset).ok_or_else(|| {
                        elyld_error::error!("section offset overflow for symbol offset {offset}")
                    })?,
                })
            }
            ResolvedSymbol::Common { common_idx } => {
                let &(out_idx, rva, sec_off) =
                    self.common_placements.get(common_idx).ok_or_else(|| {
                        elyld_error::error!("missing layout for common symbol {common_idx}")
                    })?;
                Ok(SymbolLocation::Virtual {
                    rva,
                    section_index_1based: u16::try_from(out_idx + 1)
                        .map_err(|_| elyld_error::error!("too many PE output sections"))?,
                    section_offset: sec_off,
                })
            }
            ResolvedSymbol::ImageBase => Ok(SymbolLocation::Virtual {
                rva: 0,
                section_index_1based: 0,
                section_offset: 0,
            }),
            ResolvedSymbol::Absolute(val) => Ok(SymbolLocation::Absolute(val)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SymbolLocation {
    Virtual {
        rva: u32,
        section_index_1based: u16,
        section_offset: u32,
    },
    Absolute(u64),
}

/// Returns `true` if `align` is a non-zero power of two and `val` is a multiple of `align`.
#[must_use]
pub const fn is_aligned_u32(val: u32, align: u32) -> bool {
    align != 0 && align.is_power_of_two() && (val & (align - 1)) == 0
}

/// Rounds `val` up to the next multiple of power-of-two `align`, returning `None` on overflow or
/// non-power-of-two alignment.
#[must_use]
pub const fn checked_align_up_u32(val: u32, align: u32) -> Option<u32> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    if align == 1 {
        return Some(val);
    }
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

#[must_use]
pub const fn align_up_u32(val: u32, align: u32) -> u32 {
    if align <= 1 {
        return val;
    }
    let mask = align - 1;
    (val + mask) & !mask
}

/// Canonical section ordering in PE32+ images.
fn section_order_rank(name: &str) -> (u8, &str) {
    let rank = match name {
        ".text" => 0,
        ".rdata" => 1,
        ".data" => 2,
        ".pdata" => 3,
        ".xdata" => 4,
        ".bss" => 5,
        ".reloc" => 250,
        _ => 100,
    };
    (rank, name)
}

/// Groups live COFF sections into PE output sections, orders `$`-suffixed fragments, and assigns
/// page-aligned RVAs and initial section payloads.
pub fn layout_image(args: &CoffArgs, resolved: &ResolvedImage) -> Result<ImageLayout> {
    let _span = tracing::info_span!("Layout PE32+ sections").entered();
    let image_base = args.base_address.unwrap_or(0x1_4000_0000);

    // Group live input sections by base PE output section name (prefix before `$`).
    struct GroupEntry {
        sec_ref: SectionRef,
        suffix: String,
        discovery_order: usize,
    }
    let mut groups: HashMap<String, Vec<GroupEntry>> = HashMap::new();

    for (order, &sec_ref) in resolved.live_sections.iter().enumerate() {
        let sec = &resolved.objects[sec_ref.obj_idx].sections[sec_ref.sec_idx];
        let (base, suffix) = sec.split_group_name();
        // Normalize `.rodata` -> `.rdata` if any GNU-built object happens to be mixed in.
        let out_name = if base == ".rodata" { ".rdata" } else { base };
        groups
            .entry(out_name.to_owned())
            .or_default()
            .push(GroupEntry {
                sec_ref,
                suffix: suffix.to_owned(),
                discovery_order: order,
            });
    }

    // Ensure `.bss` exists if there are any common symbols.
    if !resolved.commons.is_empty() {
        groups.entry(".bss".to_owned()).or_default();
    }

    let mut group_names: Vec<String> = groups.keys().cloned().collect();
    group_names.sort_by(|a, b| section_order_rank(a).cmp(&section_order_rank(b)));

    // Reserve section RVAs starting at `SECTION_ALIGNMENT` (`0x1000`). Note: final
    // `raw_data_offset` is assigned in `pe_writer` once we know the final section count (including
    // optional `.reloc`).
    let mut current_rva = SECTION_ALIGNMENT;
    let mut output_sections: Vec<OutputSection> = Vec::with_capacity(group_names.len() + 1);
    let mut placements: HashMap<SectionRef, InputSectionPlacement> = HashMap::new();
    let mut common_placements: Vec<(usize, u32, u32)> = Vec::new();

    for name in group_names {
        let mut entries = groups.remove(&name).unwrap_or_default();
        // COFF `$`-suffix lexicographic ordering, preserving discovery order on ties.
        entries.sort_by(|a, b| {
            a.suffix
                .cmp(&b.suffix)
                .then_with(|| a.discovery_order.cmp(&b.discovery_order))
        });

        // Skip completely empty output sections before assigning an output section index (e.g.
        // empty default `.text`/`.data`/`.bss` stubs emitted by compilers).
        let has_commons = name == ".bss" && !resolved.commons.is_empty();
        let any_nonzero = entries
            .iter()
            .any(|e| resolved.objects[e.sec_ref.obj_idx].sections[e.sec_ref.sec_idx].size > 0);
        if !any_nonzero && !has_commons {
            continue;
        }

        let out_idx = output_sections.len();
        let is_pure_bss = name == ".bss"
            || (!entries.is_empty()
                && entries.iter().all(|e| {
                    resolved.objects[e.sec_ref.obj_idx].sections[e.sec_ref.sec_idx].is_bss()
                }));

        let mut characteristics: u32 = 0;
        let mut data: Vec<u8> = Vec::new();
        let mut cursor: u32 = 0;

        for entry in entries {
            let sec = &resolved.objects[entry.sec_ref.obj_idx].sections[entry.sec_ref.sec_idx];
            let align = sec.align.max(1);
            cursor = checked_align_up_u32(cursor, align).ok_or_else(|| {
                elyld_error::error!("PE32+ section `{name}` alignment overflow (align {align})")
            })?;

            let rva = current_rva.checked_add(cursor).ok_or_else(|| {
                elyld_error::error!("PE32+ RVA overflow while placing section `{}`", sec.name)
            })?;
            placements.insert(
                entry.sec_ref,
                InputSectionPlacement {
                    sec_ref: entry.sec_ref,
                    output_sec_idx: out_idx,
                    offset_in_output: cursor,
                    rva,
                },
            );

            characteristics |= sec.characteristics & !OBJECT_ONLY_SCN_FLAGS;

            if !is_pure_bss {
                let target_len = usize::try_from(cursor).unwrap_or(usize::MAX);
                if data.len() < target_len {
                    // Pad x86_64 code gaps with INT3 (`0xCC`); use zero bytes for AArch64 and
                    // data sections.
                    let pad = if resolved.machine == PeMachine::X86_64
                        && (sec.characteristics & pe::IMAGE_SCN_CNT_CODE.0) != 0
                    {
                        0xCC
                    } else {
                        0x00
                    };
                    data.resize(target_len, pad);
                }
                if sec.is_bss() {
                    data.resize(target_len + sec.size as usize, 0);
                } else {
                    data.extend_from_slice(&sec.data);
                }
            }

            cursor = cursor
                .checked_add(sec.size)
                .ok_or_else(|| elyld_error::error!("PE32+ section `{name}` exceeded 4 GiB"))?;
        }

        // Place common symbols into `.bss`.
        if name == ".bss" && !resolved.commons.is_empty() {
            characteristics |= pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA.0
                | pe::IMAGE_SCN_MEM_READ.0
                | pe::IMAGE_SCN_MEM_WRITE.0;
            common_placements.reserve(resolved.commons.len());
            for common in &resolved.commons {
                cursor = checked_align_up_u32(cursor, common.align.max(1)).ok_or_else(|| {
                    elyld_error::error!("PE32+ `.bss` alignment overflow for `{}`", common.name)
                })?;
                let rva = current_rva.checked_add(cursor).ok_or_else(|| {
                    elyld_error::error!("PE32+ RVA overflow placing common `{}`", common.name)
                })?;
                common_placements.push((out_idx, rva, cursor));
                cursor = cursor
                    .checked_add(common.size)
                    .ok_or_else(|| elyld_error::error!("PE32+ `.bss` exceeded 4 GiB"))?;
            }
        }

        // Ensure sensible default characteristics if all input sections had zero flags.
        if characteristics == 0 {
            characteristics = match name.as_str() {
                ".text" => {
                    pe::IMAGE_SCN_CNT_CODE.0
                        | pe::IMAGE_SCN_MEM_EXECUTE.0
                        | pe::IMAGE_SCN_MEM_READ.0
                }
                ".rdata" | ".pdata" | ".xdata" | ".sbat" | ".osrel" | ".cmdline" | ".uname" => {
                    pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 | pe::IMAGE_SCN_MEM_READ.0
                }
                ".bss" => {
                    pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA.0
                        | pe::IMAGE_SCN_MEM_READ.0
                        | pe::IMAGE_SCN_MEM_WRITE.0
                }
                _ => {
                    pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
                        | pe::IMAGE_SCN_MEM_READ.0
                        | pe::IMAGE_SCN_MEM_WRITE.0
                }
            };
        }

        // Fail closed on any `W|X` or writable/executable metadata section before emission.
        validate_section_characteristics(&name, characteristics)?;

        // For non-BSS sections, ensure `data.len() == cursor`.
        if !is_pure_bss && data.len() < cursor as usize {
            data.resize(cursor as usize, 0);
        }

        let raw_data_size = if is_pure_bss {
            0
        } else {
            checked_align_up_u32(cursor, FILE_ALIGNMENT)
                .ok_or_else(|| elyld_error::error!("PE32+ raw size overflow for `{name}`"))?
        };

        output_sections.push(OutputSection {
            name,
            characteristics,
            rva: current_rva,
            virtual_size: cursor,
            raw_data_offset: 0,
            raw_data_size,
            data: if is_pure_bss { Vec::new() } else { data },
        });

        let rva_end = current_rva
            .checked_add(cursor)
            .ok_or_else(|| elyld_error::error!("PE32+ image size exceeded 4 GiB"))?;
        current_rva = checked_align_up_u32(rva_end, SECTION_ALIGNMENT)
            .ok_or_else(|| elyld_error::error!("PE32+ aligned image size exceeded 4 GiB"))?;
    }

    ensure!(
        !output_sections.is_empty(),
        "PE32+ image has no non-empty output sections"
    );

    let mut layout = ImageLayout {
        image_base,
        sections: output_sections,
        placements,
        common_placements,
        entry_rva: 0,
    };

    let entry_loc = layout.symbol_location(resolved.entry_target)?;
    layout.entry_rva = match entry_loc {
        SymbolLocation::Virtual { rva, .. } => rva,
        SymbolLocation::Absolute(v) => u32::try_from(v).map_err(|_| {
            elyld_error::error!(
                "absolute entry point `{}` out of 32-bit RVA range",
                resolved.entry_name
            )
        })?,
    };

    Ok(layout)
}
