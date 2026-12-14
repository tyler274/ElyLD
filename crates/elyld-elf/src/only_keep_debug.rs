// Post-layout pass for --only-keep-debug.
// Zeroes file_size for alloc non-NOTE sections, then recalculates file offsets.

use crate as elf;
use crate::ElfClass;
use elyld_layout::output_section_id::OrderEvent;
use elyld_layout::{Layout, timing_phase};
use elyld_platform::SectionFlags as _;
use linker_utils::elf::{SectionType, sht};

/// Returns whether this section should be hollowed (file_size zeroed, sh_type set to SHT_NOBITS)
/// under `--only-keep-debug`. Allocatable sections are hollowed except for SHT_NULL and SHT_NOTE.
///
/// This predicate is shared between `zero_alloc_section_sizes` (post-layout file size zeroing),
/// section content writing, and section header emission to keep them in sync.
pub(crate) fn should_hollow_section(is_alloc: bool, section_type: SectionType) -> bool {
    is_alloc && section_type != sht::NULL && section_type != sht::NOTE
}

pub(crate) fn maybe_only_keep_debug_elf<C: ElfClass>(layout: &mut Layout<elf::Elf<C>>) {
    if !layout.args().only_keep_debug() {
        return;
    }
    timing_phase!("Only-keep-debug: zero alloc sections");
    zero_alloc_section_sizes(layout);
    compact_file_layout(layout);
}

fn zero_alloc_section_sizes<C: ElfClass>(layout: &mut Layout<elf::Elf<C>>) {
    // Don't zero linker-generated headers (file header, program headers, section headers).
    let header_ids = [
        elyld_layout::output_section_id::FILE_HEADER,
        elf::output_section_id::PROGRAM_HEADERS,
        elf::output_section_id::SECTION_HEADERS,
    ];
    for (section_id, _) in layout.output_sections.ids_with_info() {
        if header_ids.contains(&section_id) {
            continue;
        }
        let primary_id = layout.output_sections.primary_output_section(section_id);
        let flags = layout.output_sections.section_flags(primary_id);
        let section_type = layout
            .output_sections
            .output_info(primary_id)
            .section_attributes
            .ty;

        if !should_hollow_section(flags.is_alloc(), section_type) {
            continue;
        }

        for part_id in section_id.parts::<elf::Elf<C>>() {
            layout.section_part_layouts.get_mut(part_id).file_size = 0;
        }

        for group in &mut layout.group_layouts {
            for part_id in section_id.parts::<elf::Elf<C>>() {
                *group.file_sizes.get_mut(part_id) = 0;
            }
        }

        layout.section_layouts.get_mut(section_id).file_size = 0;
    }
}

/// Compacts section file ranges without adding alignment padding for empty sections.
fn compact_file_layout<C: ElfClass>(layout: &mut Layout<elf::Elf<C>>) {
    let mut file_offset = 0usize;
    let mut active = Vec::new();
    for event in &layout.output_order {
        match event {
            OrderEvent::SegmentStart(id) => {
                if let Some(index) = layout
                    .segment_layouts
                    .segments
                    .iter()
                    .position(|s| s.id == id)
                {
                    let sizes = &mut layout.segment_layouts.segments[index].sizes;
                    sizes.file_offset = file_offset;
                    sizes.file_size = 0;
                    active.push(index);
                }
            }
            OrderEvent::SegmentEnd(id) => {
                active.retain(|&index| layout.segment_layouts.segments[index].id != id);
            }
            OrderEvent::Section(section_id) => {
                let primary = layout.output_sections.primary_output_section(section_id);
                let has_data = section_id
                    .parts::<elf::Elf<C>>()
                    .any(|part| layout.section_part_layouts.get(part).file_size > 0);
                let section = layout.section_layouts.get_mut(section_id);
                if has_data {
                    file_offset = section.alignment.align_up_usize(file_offset);
                }
                section.file_offset = file_offset;
                for part in section_id.parts::<elf::Elf<C>>() {
                    let part = layout.section_part_layouts.get_mut(part);
                    part.file_offset = file_offset;
                    file_offset += part.file_size;
                }
                section.file_size = file_offset - section.file_offset;
                let merged = layout.merged_section_layouts.get_mut(primary);
                if primary == section_id {
                    merged.file_offset = section.file_offset;
                }
                merged.file_size = file_offset - merged.file_offset;
                if has_data {
                    for &index in &active {
                        let sizes = &mut layout.segment_layouts.segments[index].sizes;
                        sizes.file_size = file_offset - sizes.file_offset;
                    }
                }
            }
            _ => {}
        }
    }
    for segment in &layout.segment_layouts.segments {
        if layout.program_segments.is_tls_segment(segment.id) {
            layout.segment_layouts.tls_layout = Some(segment.sizes);
        }
    }
}
