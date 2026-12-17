use crate::expression_eval::{ResolvedLocationCounter, evaluate_early_expression, section_mem_end};
use crate::output_section_id::{OrderEvent, OutputOrder, OutputSectionId, OutputSections};
use crate::output_section_part_map::OutputSectionPartMap;
use crate::parsing::SymbolLoc;
use crate::part_id::PartId;
use crate::symbol_db::SymbolDb;
use crate::{
    EnginePlatform, GroupState, MemoryRegion, OutputRecordLayout, collect_const_script_symbols,
    compute_segment_alignments, layout_section_from_part_layouts, packed_span, timing_phase,
};
use elyld_error::error::{Context, Result};
use elyld_error::{bail, error};
use elyld_platform::output_section_map::OutputSectionMap;
use elyld_platform::program_segments::ProgramSegments;
use elyld_platform::{Args as _, SectionAttributes as _, SectionFlags as _};
use elyld_scripts::linker_script::Expression;
use elyld_util::alignment::{self, Alignment};
use elyld_util::layout::{align_vma_lma, gnu_default_lma};
use hashbrown::{HashMap, HashSet};
use std::cell::OnceCell;

pub fn compute_layout_sections<'data, P: EnginePlatform>(
    group_states: &[GroupState<'data, P>],
    sizes: &OutputSectionPartMap<u64>,
    output_sections: &OutputSections<'data, P>,
    program_segments: &ProgramSegments<P::ProgramSegmentDef>,
    output_order: &OutputOrder<'data>,
    symbol_db: &SymbolDb<'data, P>,
    memory_regions: &mut HashMap<&[u8], MemoryRegion>,
    memory_region_order: &[&[u8]],
    sizeof_headers: u64,
    input_order_sizes: &HashMap<PartId, Vec<(Alignment, u64)>>,
    merged_strings: Option<&OutputSectionMap<crate::string_merging::MergedStringsSection<'data>>>,
) -> Result<(
    OutputSectionPartMap<OutputRecordLayout>,
    OutputSectionMap<OutputRecordLayout>,
    Vec<ResolvedLocationCounter>,
)> {
    let args = symbol_db.args;
    let segment_alignments = compute_segment_alignments::<P>(
        sizes,
        program_segments,
        output_order,
        args,
        output_sections,
    );

    timing_phase!("Layout sections");

    let mut section_layouts = OutputSectionMap::with_size(output_sections.num_sections());

    let const_script_symbols = collect_const_script_symbols(symbol_db);

    let mut overlay_vma: HashMap<u32, u64> = HashMap::new();
    let mut overlay_lma_end: HashMap<u32, u64> = HashMap::new();
    let mut overlay_max_size: HashMap<u32, u64> = HashMap::new();
    let mut input_order_max_align: HashMap<OutputSectionId, Alignment> = HashMap::new();
    for (part_id, inputs) in input_order_sizes {
        let Some(max_align) = inputs.iter().map(|(alignment, _)| *alignment).max() else {
            continue;
        };
        let section_id = output_sections.primary_output_section(part_id.output_section_id::<P>());
        input_order_max_align
            .entry(section_id)
            .and_modify(|existing| *existing = (*existing).max(max_align))
            .or_insert(max_align);
    }

    let events: Vec<OrderEvent<'data>> = output_order.into_iter().collect();

    let expression_eval = |expr: &Expression<'data>,
                           loc: &SymbolLoc,
                           memory_regions: &HashMap<&[u8], MemoryRegion>,
                           section_layouts: &OutputSectionMap<OutputRecordLayout>,
                           resolved_lc: &[ResolvedLocationCounter],
                           laid_out_mem_offsets: &OutputSectionPartMap<Option<u64>>,
                           rest: &[OrderEvent<'data>]| {
        let bound;
        let expr = if expr.contains_next_section() {
            let (align, size) = next_allocated_section_metrics::<P>(
                rest,
                sizes,
                output_sections,
                output_order.script_section_order(),
                &input_order_max_align,
            );
            bound = expr.rewrite_next_section(align, size);
            &bound
        } else {
            expr
        };
        let mut visited_nodes = HashSet::new();
        let mut visiting = Vec::new();
        // Recompute per location-counter so object-symbol alignment sees the
        // part VMAs from sections already laid out.
        let section_positions = OnceCell::new();
        evaluate_early_expression(
            expr,
            loc,
            memory_regions,
            section_layouts,
            resolved_lc,
            laid_out_mem_offsets,
            group_states,
            sizes,
            output_sections,
            symbol_db,
            sizeof_headers,
            &section_positions,
            &mut visited_nodes,
            &const_script_symbols,
            &mut visiting,
        )
    };

    // Memory offsets of the output-section parts that have been laid out so far. Used to resolve
    // object symbols referenced from location-counter expressions.
    let mut laid_out_mem_offsets = output_sections.new_part_map::<Option<u64>>();
    let mut file_offset = 0;
    let mut mem_offset = expression_eval(
        &output_sections.base_address,
        &SymbolLoc::None,
        memory_regions,
        &section_layouts,
        &[],
        &laid_out_mem_offsets,
        &events,
    )?;
    let mut lma_offset = mem_offset;
    let mut nonalloc_mem_offsets: OutputSectionMap<u64> =
        OutputSectionMap::with_size(output_sections.num_sections());
    let mut reloc_alloc_mem_offsets: OutputSectionMap<u64> =
        OutputSectionMap::with_size(output_sections.num_sections());

    let mut pending_location = None;
    // VMA from `.text 0x2000 :`, kept separate from `. = expr` so a non-ALLOC
    // section can record ADDR without swallowing the next section's assignment.
    let mut pending_section_address = None;
    let mut resolved_lc = vec![Default::default(); output_order.num_location_counters()];
    if !resolved_lc.is_empty() {
        resolved_lc[0] = ResolvedLocationCounter {
            value: mem_offset,
            section_offset: None,
        };
    }

    let mut records_out = output_sections.new_part_map();

    // TLS sections without data (like .tbss) overlap normal sections in both VMA and
    // file offset (GNU ld). The thread copies only the TLS PHDR template; NOBITS TLS is
    // zero-filled per thread and must not advance the location counter used by `.init_array`
    // / `.dynamic`. Save both counters so a high `.tbss` alignment cannot leave later
    // PROGBITS with `sh_offset` that disagrees with `p_offset ≡ p_vaddr`.
    let mut tls_memsave: Option<(u64, usize)> = None;
    // x86-64 dlopen places a DSO's TLS block on `p_align` and adds `st_value`.
    // That offset stays aligned only when the first TLS section is aligned to every
    // TLS section, not merely to its own input alignment. `.tdata` is often 4 or 8
    // while `.tbss` is 16 or 64; a 16-byte `thread_local` then lands 8 bytes off
    // and `vmovdqa` faults.
    let tls_segment_alignment = tls_segment_alignment::<P>(sizes, output_sections);
    let mut tls_segment_aligned = false;

    // ALLOC sections not covered by a PT_LOAD (typical: ELF file/program/section headers when
    // the linker script's PHDRS omit FILEHDR) occupy file space only. GNU ld does not put them
    // in the process VMA, so the first loadable section keeps the script address. When those
    // file-only headers precede the first LOAD, pad the file offset so `p_offset ≡ p_vaddr`.
    let mut load_segment_depth = 0u32;
    let mut pad_file_at_next_load = false;
    // `(vma, lma, file_offset, seg_align, has_section)` for each active PT_LOAD.
    let mut load_origins: Vec<(u64, u64, usize, Alignment, bool)> = Vec::new();

    for (i, event) in events.iter().cloned().enumerate() {
        match event {
            OrderEvent::SetLocation(expr, mut loc, idx) => {
                if matches!(loc, SymbolLoc::SectionEnd(_)) {
                    resolved_lc[idx] = ResolvedLocationCounter {
                        value: mem_offset,
                        section_offset: None,
                    };
                    loc = SymbolLoc::LocationCounter(idx, None);
                }
                let value = expression_eval(
                    &expr,
                    &loc,
                    memory_regions,
                    &section_layouts,
                    &resolved_lc,
                    &laid_out_mem_offsets,
                    &events[i + 1..],
                )?;
                pending_location = Some(value);
                resolved_lc[idx] = ResolvedLocationCounter {
                    value,
                    section_offset: None,
                };
            }
            OrderEvent::SetLocationRelative(expr, section_id, mut loc, idx) => {
                let primary_id = output_sections.primary_output_section(section_id);
                let section_base = section_layouts.get(primary_id).mem_offset;
                // Seed `.` as a section offset before evaluating `. += N`. The
                // counter is overwritten with the result below. `SectionEndRelative`
                // of a not-yet-placed section is 0, so retarget `.` at this LC.
                let current = if args.should_output_partial_object() {
                    section_mem_end(primary_id, &section_layouts, output_sections)
                } else {
                    mem_offset.max(section_mem_end(
                        primary_id,
                        &section_layouts,
                        output_sections,
                    ))
                };
                resolved_lc[idx] = ResolvedLocationCounter {
                    value: current,
                    section_offset: Some(current.saturating_sub(section_base)),
                };
                if matches!(
                    loc,
                    SymbolLoc::SectionStartRelative(_) | SymbolLoc::SectionEndRelative(_)
                ) {
                    loc = SymbolLoc::LocationCounter(idx, Some(primary_id));
                }
                let value = expression_eval(
                    &expr,
                    &loc,
                    memory_regions,
                    &section_layouts,
                    &resolved_lc,
                    &laid_out_mem_offsets,
                    &events[i + 1..],
                )?;
                // `. += N` is `. = . + N`. Inside a section, `.` is a section offset, so
                // `evaluate_expression` returns `section_base + N` when the RHS is relative.
                // If the RHS mentions a symbol (`text_size`), the expression is treated as
                // absolute and we get just `N`. Convert that back into an absolute VMA.
                let value = if value >= section_base {
                    value
                } else {
                    section_base.wrapping_add(value)
                };
                // Inputs live on secondaries when `. = N` precedes `*(.text)`, so
                // the primary's mem_size can still be 0 here.
                let current = if args.should_output_partial_object() {
                    section_mem_end(primary_id, &section_layouts, output_sections)
                } else {
                    mem_offset.max(section_mem_end(
                        primary_id,
                        &section_layouts,
                        output_sections,
                    ))
                };
                if value < current {
                    bail!(
                        "cannot move location counter backwards from 0x{current:x} to 0x{value:x}"
                    );
                }
                let offset = value - section_base;
                pending_location = Some(value);
                resolved_lc[idx] = ResolvedLocationCounter {
                    value,
                    section_offset: Some(offset),
                };
            }
            OrderEvent::SetSectionAddress(expr) => {
                // GNU: `.data ALIGN(0x2000) :` is ALIGN of the current VMA.
                // `.` is a pending `. = expr` if one is in flight
                // (`. = 0x400004; .text ALIGN(0) :`), otherwise the VMA after
                // the previous section.
                let current_vma = pending_location.unwrap_or(mem_offset);
                resolved_lc.push(ResolvedLocationCounter {
                    value: current_vma,
                    section_offset: None,
                });
                let loc = SymbolLoc::LocationCounter(resolved_lc.len() - 1, None);
                let result = expression_eval(
                    &expr,
                    &loc,
                    memory_regions,
                    &section_layouts,
                    &resolved_lc,
                    &laid_out_mem_offsets,
                    &events[i + 1..],
                );
                resolved_lc.pop();
                let addr = result?;
                pending_section_address = Some(addr);
                // ALLOC sections also need this as `. = addr` so the file offset
                // tracks the VMA. A non-ALLOC section (empty `.text` after GC,
                // `.comment 0`) must not swallow a pending `. = ALIGN(...)`.
                let next_is_nonalloc = events[i + 1..].iter().find_map(|event| match event {
                    OrderEvent::Section(id) => Some(
                        !output_sections
                            .output_info(*id)
                            .section_attributes
                            .is_alloc(),
                    ),
                    _ => None,
                });
                if next_is_nonalloc != Some(true) {
                    pending_location = Some(addr);
                }
            }
            OrderEvent::SegmentStart(segment_id) => {
                if program_segments.is_load_segment(segment_id) {
                    let segment_alignment = segment_alignments
                        .get(&segment_id)
                        .copied()
                        .unwrap_or_else(|| args.loadable_segment_alignment());
                    if let Some(addr) = pending_location {
                        // The OrderEvent::SetLocation is ELF-specific only.
                        mem_offset = addr;
                        lma_offset = mem_offset;
                        file_offset =
                            segment_alignment.align_modulo(mem_offset, file_offset as u64) as usize;
                        pad_file_at_next_load = false;
                    } else if pad_file_at_next_load {
                        // Keep the script VMA; pad the file so p_offset ≡ p_vaddr.
                        file_offset =
                            segment_alignment.align_modulo(mem_offset, file_offset as u64) as usize;
                        lma_offset = mem_offset;
                        pad_file_at_next_load = false;
                    } else if load_origins.is_empty()
                        && file_offset == 0
                        && sizeof_headers > 0
                        && mem_offset % segment_alignment.value() != 0
                        && mem_offset % segment_alignment.value() >= sizeof_headers
                    {
                        // A script that opens with `. = SIZEOF_HEADERS;` (vDSO) or
                        // `. = 0x400000 + SIZEOF_HEADERS;` puts the file headers in the first
                        // load *before* `.`. GNU ld starts that load on the page holding `.`,
                        // so headers land at its base rather than one page past it.
                        mem_offset = segment_alignment.align_down(mem_offset);
                        lma_offset = mem_offset;
                    } else if args.separate_code() && file_offset > 0 {
                        file_offset = segment_alignment.align_up(file_offset as u64) as usize;
                        mem_offset = segment_alignment.align_up(mem_offset);
                        lma_offset = segment_alignment.align_up(lma_offset);
                    } else {
                        let segment_def = *program_segments.segment_def(segment_id);
                        P::align_load_segment_start(
                            segment_def,
                            segment_alignment,
                            &mut file_offset,
                            &mut mem_offset,
                        );
                        P::align_load_segment_start(
                            segment_def,
                            segment_alignment,
                            &mut file_offset,
                            &mut lma_offset,
                        );
                    }
                    load_origins.push((
                        mem_offset,
                        lma_offset,
                        file_offset,
                        segment_alignment,
                        false,
                    ));
                    load_segment_depth += 1;
                }
            }
            OrderEvent::SegmentEnd(segment_id) => {
                if program_segments.is_load_segment(segment_id) {
                    load_origins.pop();
                    load_segment_depth = load_segment_depth.saturating_sub(1);
                }
            }
            OrderEvent::Section(section_id) => {
                let section_info = output_sections.output_info(section_id);
                let merge_target = output_sections.primary_output_section(section_id);
                let primary_info = output_sections.output_info(merge_target);
                // `.comment 0 :` / `.symtab 0 :` have an explicit VMA of 0 and are not ALLOC.
                // They must not consume a pending `. = ALIGN(...)` or follow the location
                // counter into a PT_LOAD. Only custom script sections (empty markers like
                // `.init.begin`) follow `.` when they inherit a LOAD without SHF_ALLOC.
                let has_explicit_nonalloc_vma = !primary_info.section_attributes.is_alloc()
                    && primary_info
                        .location_info
                        .as_ref()
                        .and_then(|info| info.location.as_ref())
                        .is_some();
                let section_offset = if has_explicit_nonalloc_vma {
                    None
                } else {
                    pending_location.take()
                };
                let mut follow_location_counter = load_segment_depth > 0
                    && !has_explicit_nonalloc_vma
                    && merge_target.is_custom::<P>();

                if section_info
                    .section_attributes
                    .occupies_only_tls_address_space()
                {
                    // Save our current VMA and file offset as we enter our first nobits TLS section
                    if tls_memsave.is_none() {
                        tls_memsave = Some((mem_offset, file_offset));
                    }
                } else if let Some((saved_mem, saved_file)) = tls_memsave.take() {
                    // Restore offsets when exiting nobits TLS sections
                    mem_offset = saved_mem;
                    file_offset = saved_file;
                }

                let part_id_range = section_id.part_id_range::<P>();
                let mut max_alignment = crate::output_section_part_map::max_alignment(
                    sizes,
                    part_id_range.clone(),
                    output_sections,
                );
                let overlay = section_info
                    .location_info
                    .as_ref()
                    .and_then(|info| info.overlay);

                let region_name = section_info.region_name.or_else(|| {
                    // Only auto-pick MEMORY regions for sections that appear in the linker script.
                    // Linker-generated sections keep the default layout.
                    section_info.location_info.as_ref().and_then(|_| {
                        pick_compatible_memory_region(
                            memory_regions,
                            memory_region_order,
                            section_info.section_attributes.is_alloc(),
                            section_info.section_attributes.is_writable(),
                            section_info.section_attributes.is_executable(),
                        )
                    })
                });
                let region = region_name
                    .map(|region_name| {
                        memory_regions.get(region_name).with_context(|| {
                            format!(
                                "Memory region '{}' not declared",
                                String::from_utf8_lossy(region_name),
                            )
                        })
                    })
                    .transpose()?;
                if let Some(region) = region {
                    let prev_mem = mem_offset;
                    let region_mem = region.origin + region.used;
                    mem_offset = region_mem;
                    let target_mem = section_offset
                        .filter(|&off| off >= region_mem)
                        .unwrap_or(region_mem);
                    if target_mem != prev_mem
                        && let Some((load_vma, load_lma, load_file, seg_align, _)) =
                            load_origins.last_mut()
                    {
                        file_offset =
                            seg_align.align_modulo(target_mem, file_offset as u64) as usize;
                        *load_vma = target_mem;
                        *load_lma = target_mem;
                        *load_file = file_offset;
                    }
                }

                let at_region = section_info
                    .location_info
                    .as_ref()
                    .and_then(|info| info.at_region)
                    .map(|region_name| {
                        memory_regions.get(region_name).with_context(|| {
                            format!(
                                "Memory region '{}' not declared",
                                String::from_utf8_lossy(region_name),
                            )
                        })
                    })
                    .transpose()?;
                if let Some(region) = at_region {
                    lma_offset = region.origin + region.used_lma;
                }

                if let Some(ov) = overlay {
                    if ov.member == 0 {
                        overlay_vma.insert(ov.group, mem_offset);
                    } else if let Some(&vma) = overlay_vma.get(&ov.group) {
                        mem_offset = vma;
                        if let Some(&lma) = overlay_lma_end.get(&ov.group) {
                            lma_offset = lma;
                        }
                    }
                }

                let explicit_nonalloc_vma = if has_explicit_nonalloc_vma {
                    pending_section_address.take()
                } else {
                    pending_section_address = None;
                    None
                };
                if let Some(offset) = section_offset {
                    let merge_target = output_sections.primary_output_section(section_id);
                    let is_top_level = section_info
                        .location_info
                        .as_ref()
                        .is_some_and(|info| info.is_top_level);
                    if is_top_level
                        && let Some(region) = region
                        && (offset < mem_offset || offset > mem_offset + region.length)
                    {
                        bail!(
                            "address 0x{offset:x} of section '{}' is not within region `{}'",
                            output_sections.display_name(section_id),
                            String::from_utf8_lossy(section_info.region_name.unwrap()),
                        );
                    }
                    if offset >= mem_offset {
                        if args.should_output_partial_object() && !is_top_level {
                            let reloc_offset = reloc_alloc_mem_offsets.get_mut(merge_target);
                            if offset > *reloc_offset {
                                *reloc_offset = offset;
                            }
                        }
                        if (section_id == merge_target || !is_top_level)
                            && output_sections.has_data_in_file(merge_target)
                        {
                            if load_segment_depth > 0 {
                                // Grow the file by the VMA hole, but measure it from the
                                // enclosing PT_LOAD. `mem_offset` may still be the 0 of a
                                // preceding `.comment 0 :`, and `offset` a kernel VMA.
                                let hole = match load_origins.last() {
                                    Some(&(load_vma, _, load_file, _, _)) if offset >= load_vma => {
                                        (load_file + (offset - load_vma) as usize)
                                            .saturating_sub(file_offset)
                                            .min((offset - mem_offset) as usize)
                                    }
                                    _ => (offset - mem_offset) as usize,
                                };
                                file_offset += hole;
                            } else if args.should_output_partial_object() && !is_top_level {
                                // Relocatable output has no PT_LOAD, so `. += N` /
                                // BYTE cannot open a VMA hole that later sections
                                // skip. Advance past bytes this output section has
                                // not already claimed in the file.
                                let already = file_offset
                                    .saturating_sub(section_layouts.get(merge_target).file_offset)
                                    as u64;
                                if offset > already {
                                    file_offset += (offset - already) as usize;
                                }
                            }
                        }
                        if load_segment_depth > 0 || is_top_level {
                            // A replacing script can give `.text` an address and then
                            // GC its contents. The section may no longer be SHF_ALLOC,
                            // but `ADDR` / `LOADADDR` still see that address.
                            mem_offset = offset;
                        }
                    } else {
                        // Explicit VMA behind the location counter (`.comment 0 :`).
                        follow_location_counter = false;
                    }
                }
                let has_explicit_section_addr = section_info
                    .location_info
                    .as_ref()
                    .and_then(|info| info.location.as_ref())
                    .is_some();
                let mut keep_running_lma = false;
                if at_region.is_none()
                    && overlay.is_none_or(|ov| ov.member == 0)
                    && section_info
                        .location_info
                        .as_ref()
                        .and_then(|info| info.at_location.as_ref())
                        .is_none()
                {
                    let vma_region_has_lma_delta = region.is_some_and(|r| {
                        matches!(
                            (r.last_section_vma, r.last_section_lma),
                            (Some(vma), Some(lma)) if vma != lma
                        )
                    });
                    let region_lma_end = region.and_then(|r| r.last_lma_end);
                    // Script output sections without `AT()` get LMA = VMA when there
                    // is no MEMORY region. Orphans placed after an `AT()` section
                    // (`.note.gnu.property`, `.eh_frame`) keep that section's delta.
                    let packed_orphan_lma = program_segments.pack_script_loads()
                        && section_info.location_info.is_none()
                        && primary_info.section_attributes.is_alloc()
                        && lma_offset != mem_offset;
                    keep_running_lma = primary_info.section_attributes.is_alloc()
                        && !has_explicit_section_addr
                        && (vma_region_has_lma_delta || packed_orphan_lma);
                    let lma_base = if packed_orphan_lma {
                        Some(lma_offset)
                    } else {
                        region_lma_end
                    };
                    lma_offset = gnu_default_lma(mem_offset, lma_base, keep_running_lma);
                }

                let is_top_level = section_info
                    .location_info
                    .as_ref()
                    .is_some_and(|info| info.is_top_level);
                let align_with_input = section_info
                    .location_info
                    .as_ref()
                    .is_some_and(|info| info.align_with_input);
                // GNU ld aligns a script output section to the max input sh_addralign
                // even after `. = ALIGN(n)` (kernel `. = ALIGN(8); .exit.text` with
                // 16-byte inputs). An explicit section address (`.foo 0x1000 :`)
                // still wins. `ALIGN_WITH_INPUT` applies the same pad to LMA.
                if let Some(&max_input_align) = input_order_max_align.get(&section_id) {
                    if args.should_output_partial_object() {
                        max_alignment = max_alignment.max(max_input_align);
                    } else if is_top_level && !has_explicit_section_addr {
                        let (new_mem, new_lma) = align_vma_lma(
                            mem_offset,
                            lma_offset,
                            max_input_align,
                            align_with_input,
                            keep_running_lma,
                        );
                        mem_offset = new_mem;
                        lma_offset = new_lma;
                        if output_sections.has_data_in_file(merge_target) {
                            file_offset = max_input_align.align_up_usize(file_offset);
                        }
                    }
                }

                let place_tls_segment = !tls_segment_aligned
                    && !has_explicit_section_addr
                    && section_info.section_attributes.is_tls();
                if place_tls_segment {
                    max_alignment = max_alignment.max(tls_segment_alignment);
                    tls_segment_aligned = true;
                }

                let mut is_first_part = true;

                let merge_target = output_sections.primary_output_section(section_id);
                let section_flags = output_sections.section_flags(merge_target);

                let section_is_empty = sizes
                    .in_range(part_id_range.clone())
                    .all(|(id, &size)| size == 0 && !input_order_sizes.contains_key(&id));

                let mut part_sizes = sizes
                    .in_range(part_id_range.clone())
                    .map(|(id, &size)| (id, size))
                    .peekable();

                // For sections with only empty parts, make sure we run the loop below at least once
                // so as to properly initialise the section's layout.
                let empty_part = part_sizes
                    .peek()
                    .is_none()
                    .then_some((part_id_range.start, 0));

                let is_packed_section = P::PACKED_SECTION_IDS.contains(&merge_target)
                    || P::INTERP_SECTION_ID
                        .and_then(|id| output_sections.name(id))
                        .is_some_and(|interp_name| {
                            output_sections.name(merge_target) == Some(interp_name)
                        });

                for (part_id, part_size) in part_sizes.chain(empty_part) {
                    let part_layout = records_out.get_mut(part_id);
                    let part_alignment = if is_first_part {
                        max_alignment
                    } else {
                        output_sections
                            .part_alignment::<P>(part_id)
                            .min(max_alignment)
                    };
                    // Non-first parts of packed sections (`.init`, `.fini`, `.interp`) and empty
                    // intermediate alignment buckets must not advance `mem_offset`/`file_offset`,
                    // because `Section::capacity` does not tail-pad packed parts and
                    // `split_buffers_by_alignment` slices parts back-to-back by `file_size`.
                    // Keep `part_alignment` on `part_layout.alignment` so the output section's
                    // `sh_addralign` still reflects the max alignment of its non-empty parts.
                    let alignment = if !is_first_part
                        && (is_packed_section
                            || part_id.should_pack::<P>()
                            || (part_size == 0 && !input_order_sizes.contains_key(&part_id)))
                        || (section_is_empty
                            && section_info.location_info.is_none()
                            && !output_sections.will_emit_section(merge_target))
                    {
                        alignment::MIN
                    } else {
                        part_alignment
                    };
                    // Compute `mem_size` from the exact `mem_offset` stored on `part_layout`
                    // so `packed_span` matches `redistribute_input_order_sizes` and buffer
                    // splitting in every layout mode (including `-r`, outside-PT_LOAD, and
                    // non-ALLOC sections).
                    let part_mem_size = |start_mem_offset: u64| {
                        if Some(section_id) == P::RELRO_PADDING_SECTION_ID {
                            // A replacing script with no PHDRS keeps one PT_LOAD across
                            // permission changes. Page-sized RELRO padding would split
                            // that range and mark the executable load writable. Also emit
                            // zero padding when no PT_GNU_RELRO segment is kept.
                            if program_segments.pack_script_loads()
                                || !output_sections.will_emit_section(section_id)
                            {
                                0
                            } else {
                                let page_alignment = args.loadable_segment_alignment();
                                elyld_verify_kernels::segments::compute_relro_padding_size(
                                    start_mem_offset,
                                    page_alignment.value(),
                                )
                            }
                        } else if let Some(inputs) = input_order_sizes.get(&part_id) {
                            packed_span(start_mem_offset, inputs)
                        } else if let Some(merged) = merged_strings.map(|map| map.get(section_id))
                            && !merged.is_empty()
                            && part_id == section_id.part_id_with_alignment::<P>(alignment::MIN)
                            && part_size == merged.len()
                        {
                            // Place pure merge fragments in script order. A changed
                            // prefix must reach the next fragment in this pass.
                            merged.span_at(start_mem_offset)
                        } else {
                            part_size
                        }
                    };

                    // Note, we align up even if our size is zero, otherwise our section will
                    // start at an unaligned address. We don't however align up for NOBITS
                    // sections.
                    if output_sections.has_data_in_file(merge_target) {
                        file_offset = alignment.align_up_usize(file_offset);
                    }

                    if section_flags.is_alloc() && args.should_output_partial_object() {
                        let part_mem_offset =
                            alignment.align_up(*reloc_alloc_mem_offsets.get(merge_target));
                        let mem_size = part_mem_size(part_mem_offset);
                        let file_size = if output_sections.has_data_in_file(merge_target) {
                            mem_size as usize
                        } else {
                            0
                        };
                        *reloc_alloc_mem_offsets.get_mut(merge_target) = part_mem_offset + mem_size;

                        *part_layout = OutputRecordLayout {
                            file_size,
                            mem_size,
                            alignment: part_alignment,
                            file_offset,
                            mem_offset: part_mem_offset,
                            lma_offset: part_mem_offset,
                        };

                        file_offset += file_size;
                    } else if section_flags.is_alloc() && load_segment_depth == 0 {
                        // Headers (and any other ALLOC content) outside PT_LOAD occupy the
                        // file only, matching GNU ld PHDRS without FILEHDR.
                        pad_file_at_next_load = true;
                        // `:NONE` sections still take their VMA from `.` (GNU ld); only
                        // headers outside every LOAD sit at 0.
                        let is_phdr_none = output_sections
                            .section_infos
                            .get(merge_target)
                            .phdrs
                            .iter()
                            .any(|p| *p == b"NONE");
                        let (placed, mem_size) = if has_explicit_section_addr {
                            (mem_offset, part_mem_size(mem_offset))
                        } else if is_phdr_none {
                            let (new_mem, new_lma) = align_vma_lma(
                                mem_offset,
                                lma_offset,
                                alignment,
                                align_with_input,
                                keep_running_lma,
                            );
                            let mem_size = part_mem_size(new_mem);
                            mem_offset = new_mem + mem_size;
                            lma_offset = new_lma + mem_size;
                            (new_mem, mem_size)
                        } else {
                            (0, part_mem_size(0))
                        };
                        let file_size = if output_sections.has_data_in_file(merge_target) {
                            mem_size as usize
                        } else {
                            0
                        };
                        *part_layout = OutputRecordLayout {
                            file_size,
                            mem_size,
                            alignment: part_alignment,
                            file_offset,
                            mem_offset: placed,
                            lma_offset: placed,
                        };
                        file_offset += file_size;
                    } else if section_flags.is_alloc() || follow_location_counter {
                        // ALLOC sections in a PT_LOAD, and empty/non-ALLOC custom sections that
                        // inherit that LOAD, follow the location-counter VMA (GNU ld).
                        let (new_mem, new_lma) = align_vma_lma(
                            mem_offset,
                            lma_offset,
                            alignment,
                            align_with_input,
                            keep_running_lma,
                        );
                        mem_offset = new_mem;
                        lma_offset = new_lma;
                        let mem_size = part_mem_size(mem_offset);

                        let file_size = if output_sections.has_data_in_file(merge_target) {
                            mem_size as usize
                        } else {
                            0
                        };

                        let contributes_to_load = section_flags.is_alloc()
                            && !section_info
                                .section_attributes
                                .occupies_only_tls_address_space()
                            && !(Some(merge_target) == P::RELRO_PADDING_SECTION_ID
                                && mem_size == 0)
                            && (mem_size > 0
                                || file_size > 0
                                || output_sections.will_emit_section(merge_target));

                        // When a NOBITS section (e.g. `.bss`) is the very first section
                        // contributing to a PT_LOAD and its alignment advances `mem_offset`
                        // within a page, advance `file_offset` by the minimal congruence delta
                        // `< seg_align` so `(p_vaddr - p_offset) % p_align == 0` (glibc
                        // `dl-load.c`) without ever producing `p_filesz > p_memsz`. Large
                        // over-page alignments are adjusted in `compute_segment_layout` without
                        // padding the file.
                        if is_first_part
                            && contributes_to_load
                            && !section_is_empty
                            && file_size == 0
                            && let Some((load_vma, _, load_file, seg_align, load_has_section)) =
                                load_origins.last_mut()
                            && !*load_has_section
                            && file_offset == *load_file
                            && alignment <= *seg_align
                        {
                            let delta = elyld_verify_kernels::segments::minimal_congruence_delta(
                                seg_align.value(),
                                mem_offset,
                                file_offset as u64,
                            );
                            if delta != 0 {
                                file_offset += delta as usize;
                                *load_vma = mem_offset;
                                *load_file = file_offset;
                            }
                        }

                        // Skip file space for NOBITS in this LOAD (`p_offset ≡ p_vaddr`). Never
                        // rewind: disjoint MEMORY VMAs in one LOAD stay packed in the file.
                        if file_size > 0
                            && let Some(&(load_vma, load_lma, load_file, _, _)) =
                                load_origins.last()
                        {
                            let delta = if overlay.is_some_and(|ov| ov.member > 0) {
                                lma_offset.checked_sub(load_lma)
                            } else {
                                mem_offset.checked_sub(load_vma)
                            };
                            if let Some(delta) = delta {
                                let candidate = load_file.saturating_add(delta as usize);
                                if candidate > file_offset {
                                    file_offset = candidate;
                                }
                            }
                        }

                        if contributes_to_load
                            && let Some((_, _, _, _, load_has_section)) = load_origins.last_mut()
                        {
                            *load_has_section = true;
                        }

                        *part_layout = OutputRecordLayout {
                            file_size,
                            mem_size,
                            alignment: part_alignment,
                            file_offset,
                            mem_offset,
                            lma_offset,
                        };

                        file_offset += file_size;
                        mem_offset += mem_size;
                        lma_offset += mem_size;
                    } else {
                        let section_id = part_id.output_section_id::<P>();
                        let (part_mem_offset, mem_size) = if let Some(addr) = explicit_nonalloc_vma
                        {
                            (addr, part_mem_size(addr))
                        } else if has_explicit_section_addr {
                            (mem_offset, part_mem_size(mem_offset))
                        } else {
                            let aligned = alignment.align_up(*nonalloc_mem_offsets.get(section_id));
                            let mem_size = part_mem_size(aligned);
                            *nonalloc_mem_offsets.get_mut(section_id) = aligned + mem_size;
                            (aligned, mem_size)
                        };
                        let file_size = if output_sections.has_data_in_file(merge_target) {
                            mem_size as usize
                        } else {
                            0
                        };

                        *part_layout = OutputRecordLayout {
                            file_size,
                            mem_size,
                            alignment: part_alignment,
                            file_offset,
                            mem_offset: part_mem_offset,
                            lma_offset: part_mem_offset,
                        };
                        file_offset += file_size;
                    }

                    *laid_out_mem_offsets.get_mut(part_id) = Some(part_layout.mem_offset);

                    layout_section_from_part_layouts(
                        part_layout,
                        section_layouts.get_mut(section_id),
                        section_info,
                        is_first_part,
                    );

                    if let Some(expr) = section_info
                        .location_info
                        .as_ref()
                        .and_then(|info| info.at_location.as_ref())
                        && overlay.is_none_or(|ov| ov.member == 0)
                    {
                        let prev_lma_offset = lma_offset;
                        lma_offset = expression_eval(
                            expr,
                            &SymbolLoc::None,
                            memory_regions,
                            &section_layouts,
                            &resolved_lc,
                            &laid_out_mem_offsets,
                            &events[i + 1..],
                        )?;
                        part_layout.lma_offset = lma_offset;
                        let section_layout = section_layouts.get_mut(section_id);
                        section_layout.lma_offset = lma_offset;
                        // An empty `AT()` section still has `LOADADDR`, but GNU ld does
                        // not carry that delta onto the next orphan.
                        if section_layout.mem_size == 0 {
                            lma_offset = prev_lma_offset;
                        } else {
                            lma_offset = section_layout.lma_offset + section_layout.mem_size;
                        }
                    }

                    is_first_part = false;
                }

                let _ = place_tls_segment;

                if let Some(region_name) = region_name
                    && let Some(region) = memory_regions.get_mut(region_name)
                {
                    let max_offset = region.origin + region.length;
                    if mem_offset > max_offset {
                        bail!(
                            "region '{}' overflowed by {} bytes",
                            String::from_utf8_lossy(region_name),
                            mem_offset - max_offset
                        )
                    }
                    region.used = mem_offset - region.origin;
                }
                if let Some(region_name) = section_info
                    .location_info
                    .as_ref()
                    .and_then(|info| info.at_region)
                    && let Some(region) = memory_regions.get_mut(region_name)
                {
                    region.used_lma = lma_offset.saturating_sub(region.origin);
                }

                if let Some(ov) = overlay {
                    overlay_lma_end.insert(ov.group, lma_offset);
                    let size = section_layouts.get(section_id).mem_size;
                    overlay_max_size
                        .entry(ov.group)
                        .and_modify(|m| *m = (*m).max(size))
                        .or_insert(size);
                    if ov.is_last
                        && let Some(&vma) = overlay_vma.get(&ov.group)
                        && let Some(&max_size) = overlay_max_size.get(&ov.group)
                    {
                        mem_offset = vma + max_size;
                    } else if overlay.is_some()
                        && let Some(&vma) = overlay_vma.get(&ov.group)
                    {
                        mem_offset = vma;
                    }
                }

                if is_top_level
                    && overlay.is_none_or(|ov| ov.member == 0)
                    && section_info.section_attributes.is_alloc()
                {
                    let layout = section_layouts.get(section_id);
                    if let Some(name) = region_name
                        && let Some(region) = memory_regions.get_mut(name)
                    {
                        region.last_section_vma = Some(layout.mem_offset);
                        region.last_section_lma = Some(layout.lma_offset);
                        region.last_lma_end = Some(lma_offset);
                    }
                }

                // `. = N` holes grow the section's VMA; keep the running file
                // offset in lockstep so the next section cannot overlap it.
                if load_segment_depth > 0
                    && (section_flags.is_alloc() || follow_location_counter)
                    && output_sections.has_data_in_file(merge_target)
                {
                    let layout = section_layouts.get(section_id);
                    file_offset = file_offset.max(layout.file_end());
                    if layout.mem_size as usize > layout.file_size {
                        file_offset = file_offset
                            .max(layout.file_offset.saturating_add(layout.mem_size as usize));
                    }
                    mem_offset = mem_offset.max(layout.mem_end());
                    lma_offset = lma_offset.max(layout.lma_offset.saturating_add(layout.mem_size));
                }
            }
        }
    }

    // Variant 2 (x86-64) initial-exec uses `st_value - p_memsz`. Rounding the TLS
    // image up to the segment alignment keeps that difference aligned once `st_value`
    // itself is. The extra bytes are NOBITS, so only the TLS memory size grows.
    pad_tls_segment_end::<P>(output_sections, &mut section_layouts, tls_segment_alignment);

    validate_all_non_empty_sections_emitted(sizes, output_sections, output_order)?;

    Ok((records_out, section_layouts, resolved_lc))
}

fn tls_segment_alignment<P: EnginePlatform>(
    sizes: &OutputSectionPartMap<u64>,
    output_sections: &OutputSections<P>,
) -> Alignment {
    output_sections
        .ids_with_info()
        .filter(|(_, info)| info.section_attributes.is_tls())
        .map(|(id, _)| {
            crate::output_section_part_map::max_alignment(
                sizes,
                id.part_id_range::<P>(),
                output_sections,
            )
        })
        .max()
        .unwrap_or(alignment::MIN)
}

fn pad_tls_segment_end<P: EnginePlatform>(
    output_sections: &OutputSections<P>,
    section_layouts: &mut OutputSectionMap<OutputRecordLayout>,
    tls_alignment: Alignment,
) {
    if tls_alignment <= alignment::MIN {
        return;
    }
    let Some((last, nobits)) = output_sections
        .ids_with_info()
        .filter(|(_, info)| info.section_attributes.is_tls())
        .map(|(id, info)| (id, info.section_attributes.is_no_bits()))
        .filter(|(id, _)| section_layouts.get(*id).mem_size > 0)
        .max_by_key(|(id, _)| section_layouts.get(*id).mem_end())
    else {
        return;
    };
    if !nobits {
        return;
    }
    let layout = section_layouts.get_mut(last);
    let end = layout.mem_end();
    let aligned_end = tls_alignment.align_up(end);
    layout.mem_size += aligned_end - end;
}

pub fn pick_compatible_memory_region<'data>(
    memory_regions: &HashMap<&[u8], MemoryRegion>,
    memory_region_order: &[&'data [u8]],
    alloc: bool,
    writable: bool,
    executable: bool,
) -> Option<&'data [u8]> {
    if !alloc || memory_region_order.is_empty() {
        return None;
    }
    for &name in memory_region_order {
        let Some(region) = memory_regions.get(name) else {
            continue;
        };
        if memory_flags_match(region.flags, writable, executable) {
            return Some(name);
        }
    }
    None
}

pub fn memory_flags_match(
    flags: Option<elyld_scripts::linker_script::MemoryFlags>,
    writable: bool,
    executable: bool,
) -> bool {
    let Some(flags) = flags else {
        return true;
    };
    if writable && !flags.write {
        return false;
    }
    if executable && !flags.exec {
        return false;
    }
    true
}

/// GNU `ALIGNOF(NEXT_SECTION)` / `SIZEOF(NEXT_SECTION)`: the next output section in script
/// order that has a non-zero allocation, or (0, 0) if there is none.
fn next_allocated_section_metrics<'data, P: EnginePlatform>(
    rest: &[OrderEvent<'data>],
    sizes: &OutputSectionPartMap<u64>,
    output_sections: &OutputSections<'data, P>,
    script_section_order: &[OutputSectionId],
    input_order_max_align: &HashMap<OutputSectionId, Alignment>,
) -> (u64, u64) {
    let rest_ids;
    let scan = if script_section_order.is_empty() {
        rest_ids = rest
            .iter()
            .filter_map(|event| match event {
                OrderEvent::Section(section_id) => Some(*section_id),
                _ => None,
            })
            .collect::<Vec<_>>();
        rest_ids.as_slice()
    } else {
        let start_pos = rest
            .iter()
            .find_map(|event| match event {
                OrderEvent::Section(section_id) => Some(*section_id),
                _ => None,
            })
            .and_then(|id| {
                script_section_order
                    .iter()
                    .position(|&section_id| section_id == id)
            })
            .unwrap_or(script_section_order.len());
        &script_section_order[start_pos..]
    };
    for &section_id in scan {
        let section_id = output_sections.primary_output_section(section_id);
        let range = section_id.part_id_range::<P>();
        let size: u64 = sizes.values_in_range(range.clone()).copied().sum();
        if size == 0 {
            continue;
        }
        let mut align =
            crate::output_section_part_map::max_alignment(sizes, range, output_sections);
        if let Some(&max_input_align) = input_order_max_align.get(&section_id) {
            align = align.max(max_input_align);
        }
        return (align.value(), size);
    }
    (0, 0)
}

/// Checks if we've allocated space to any sections which aren't listed in our output ordering.
/// Without this check, we'll fail in the write phase, but the failure message there is less
/// helpful. No-op if debug assertions are off.
pub fn validate_all_non_empty_sections_emitted<P: EnginePlatform>(
    sizes: &OutputSectionPartMap<u64>,
    output_sections: &OutputSections<P>,
    output_order: &OutputOrder,
) -> Result {
    if !cfg!(debug_assertions) {
        return Ok(());
    }

    let mut emitted_sections: OutputSectionMap<bool> =
        OutputSectionMap::with_size(output_sections.num_sections());

    for event in output_order {
        if let OrderEvent::Section(output_section_id) = event {
            *emitted_sections.get_mut(output_section_id) = true;
        }
    }

    let mut error = None;
    sizes.map(|part_id, &size| {
        if size > 0 && !emitted_sections.get(part_id.output_section_id::<P>()) {
            error = Some(error!(
                "Internal error: Section {section} has non-zero allocation, \
                but isn't in output order",
                section = output_sections.section_debug(part_id.output_section_id::<P>()),
            ));
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    Ok(())
}
