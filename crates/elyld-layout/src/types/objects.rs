use super::{GcLoadRequest, WorkItem};
use crate::output_section_id::OutputSections;
use crate::output_section_part_map::OutputSectionPartMap;
use crate::part_id::PartId;
use crate::resolution::{ScriptSortedSectionDetail, SectionSlot, UnloadedSection};
use crate::string_merging::get_merged_string_output_address;
use crate::symbol_db::{SymbolDb, SymbolId};
use crate::{
    CommonGroupState, EnginePlatform, FinaliseLayoutResources, FinaliseSizesResources,
    GraphResources, LocalWorkQueue, ObjectLayout, ObjectLayoutState, Resolution, ResolutionWriter,
    Section, SectionResolution, SortedSection, SymbolRequestHandler as _, advance_section_offset,
    can_export_symbol, export_dynamic, export_symbols_mode, section_debug,
};
use elyld_error::bail;
use elyld_error::error::{Context, Error, Result};
use elyld_platform::value_flags::{AtomicPerSymbolFlags, FlagsForSymbol as _, ValueFlags};
use elyld_platform::{Arch, Args as _, ObjectFile, Platform, SectionHeader as _, Symbol as _};
use linker_utils::relaxation::opt_input_to_output;
use object::SectionIndex;
use rayon::Scope;
use smallvec::SmallVec;
use std::num::NonZeroU32;

impl<'data, P: EnginePlatform> ObjectLayoutState<'data, P> {
    #[inline(always)]
    pub fn activate<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        resources: &'scope GraphResources<'data, 'scope, P>,
        queue: &mut LocalWorkQueue<P>,
        scope: &Scope<'scope>,
    ) -> Result {
        P::activate_object_gc::<A>(self, common, crate::platform_graph(resources), queue, scope)?;

        if let Some(mode) = export_symbols_mode(resources.symbol_db, &self.input) {
            self.load_non_hidden_symbols::<A>(common, resources, queue, mode, scope)?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSymbolsMode {
    Selected,
    All,
}

impl<'data, P> ObjectLayoutState<'data, P>
where
    P: EnginePlatform<GcUnit = SectionGcUnit>,
{
    pub fn activate_section_gc<'scope, A>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        resources: &'scope GraphResources<'data, 'scope, P>,
        queue: &mut LocalWorkQueue<P>,
        scope: &Scope<'scope>,
    ) -> Result
    where
        A: Arch<Platform = P>,
    {
        let mut frame_section_indices = SmallVec::<[SectionIndex; 2]>::new();
        let mut note_gnu_property_section = None;
        let mut riscv_attributes_section = None;
        let mut init_func_section_indices = SmallVec::<[SectionIndex; 1]>::new();

        let no_gc = !resources.symbol_db.args.should_gc_sections();
        let gc_merge = resources.symbol_db.args.gc_unreferenced_merge_sections();
        let mut comdat_alloc_cache = None;

        for (i, section) in self.sections.iter().enumerate() {
            match section {
                SectionSlot::MustLoad(..)
                | SectionSlot::UnloadedDebugInfo {
                    must_load: true, ..
                } => {
                    queue.send_gc_unit_request::<A>(
                        self.file_id,
                        SectionGcUnit::new(object::SectionIndex(i)),
                        resources,
                        scope,
                    );
                }
                SectionSlot::UnloadedDebugInfo {
                    must_load: false, ..
                } => {
                    if no_gc {
                        queue.send_gc_unit_request::<A>(
                            self.file_id,
                            SectionGcUnit::new(object::SectionIndex(i)),
                            resources,
                            scope,
                        );
                    } else if let Some(alloc_member) =
                        crate::resolution::cached_alloc_group_member::<P>(
                            self.object,
                            SectionIndex(i),
                            &mut comdat_alloc_cache,
                        )
                    {
                        self.link_order_dependents
                            .push((alloc_member, object::SectionIndex(i)));
                    }
                }
                SectionSlot::Unloaded(_) => {
                    if no_gc
                        && !(resources.symbol_db.args.emit_relocs()
                            && self
                                .object
                                .section(object::SectionIndex(i))
                                .is_ok_and(|s| s.is_reloc_section()))
                    {
                        queue.send_gc_unit_request::<A>(
                            self.file_id,
                            SectionGcUnit::new(object::SectionIndex(i)),
                            resources,
                            scope,
                        );
                    } else if !no_gc
                        && let Some(linked_to) = self
                            .object
                            .section(object::SectionIndex(i))?
                            .link_order_target()
                    {
                        self.link_order_dependents
                            .push((linked_to, object::SectionIndex(i)));
                    }
                }
                // Allocatable merge sections are collected only for an explicit
                // `--gc-sections`. Non-alloc ones (`.debug_str`, `.comment`) stay.
                SectionSlot::MergeStrings(_) => {
                    let header = self.object.section(object::SectionIndex(i))?;
                    if !gc_merge || !header.is_alloc() {
                        queue.send_gc_unit_request::<A>(
                            self.file_id,
                            SectionGcUnit::new(object::SectionIndex(i)),
                            resources,
                            scope,
                        );
                    }
                }
                SectionSlot::FrameData(index) => {
                    frame_section_indices.push(*index);
                }
                SectionSlot::NoteGnuProperty(index) => {
                    note_gnu_property_section = Some(*index);
                }
                SectionSlot::RiscvVAttributes(index) => {
                    riscv_attributes_section = Some(*index);
                }
                SectionSlot::InitFunc(index) => {
                    init_func_section_indices.push(*index);
                }
                _ => (),
            }
        }

        // Relocatable output copies unreferenced commons (`SHN_COMMON` or allocated with `-d`).
        if resources.symbol_db.args.should_output_partial_object() {
            for (sym_index, sym) in self.object.enumerate_symbols() {
                if !sym.is_common() {
                    continue;
                }
                let symbol_id = self.symbol_id_range.input_to_id(sym_index);
                if !resources.symbol_db.is_canonical(symbol_id) {
                    continue;
                }
                let old_flags = resources
                    .per_symbol_flags
                    .get_atomic(symbol_id)
                    .fetch_or(ValueFlags::DIRECT);
                if !old_flags.has_section_load() {
                    queue.send_symbol_request::<A>(symbol_id, resources, scope);
                }
            }
        }

        self.link_order_dependents
            .sort_unstable_by_key(|&(linked_to, _)| linked_to.0);

        for frame_data_section_index in frame_section_indices {
            <A::Platform as Platform>::load_exception_frame_data::<A>(
                self,
                common,
                frame_data_section_index,
                crate::platform_graph(resources),
                queue,
                scope,
            )?;
            P::load_associated_reloc_sections::<A>(
                self,
                common,
                queue,
                crate::platform_graph(resources),
                frame_data_section_index,
                scope,
            )?;
        }

        if let Some(section_index) = note_gnu_property_section {
            self.object
                .process_gnu_note_section(&mut self.format_specific, section_index)?;
        }

        if let Some(riscv_attributes_index) = riscv_attributes_section {
            A::process_riscv_attributes(
                self.object,
                &mut self.format_specific,
                riscv_attributes_index,
            )
            .context("Cannot parse .riscv.attributes section")?;
        }

        // Slot zero is the ELF null section, not a section accepted by section_name.
        // Look up the attributes by name instead of probing every slot (including zero).
        if let Some((index, _)) = self.object.section_by_name(".ARM.attributes") {
            A::process_aarch64_build_attributes(self.object, &mut self.format_specific, index)
                .context("Cannot parse .ARM.attributes section")?;
        }

        for init_function_section_index in init_func_section_indices {
            <A::Platform as Platform>::process_init_func_section::<A>(
                self,
                common,
                init_function_section_index,
                crate::platform_graph(resources),
                queue,
                scope,
            )?;
        }

        Ok(())
    }
}

impl<'data, P: EnginePlatform> ObjectLayoutState<'data, P> {
    pub fn handle_section_load_request<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        resources: &'scope GraphResources<'data, 'scope, P>,
        queue: &mut LocalWorkQueue<P>,
        section_index: SectionIndex,
        scope: &Scope<'scope>,
    ) -> Result<(), Error> {
        if let SectionSlot::MergeStrings(slot) = &mut self.sections[section_index.0] {
            // Individual strings inside a live merge section are still kept. The section
            // itself is omitted when nothing references it.
            slot.loaded = true;
        }
        if !self.link_order_dependents.is_empty() {
            let start = self
                .link_order_dependents
                .partition_point(|&(linked_to, _)| linked_to.0 < section_index.0);
            for &(_, dependent) in self.link_order_dependents[start..]
                .iter()
                .take_while(|&&(linked_to, _)| linked_to == section_index)
            {
                if matches!(self.sections[dependent.0], SectionSlot::Unloaded(_)) {
                    queue
                        .local_work
                        .push(crate::WorkItem::LoadGcUnit(crate::GcLoadRequest::new(
                            self.file_id,
                            P::gc_unit_for_section(dependent),
                        )));
                }
            }
        }

        match &self.sections[section_index.0] {
            SectionSlot::Unloaded(unloaded) | SectionSlot::MustLoad(unloaded) => {
                self.load_section::<A>(common, queue, *unloaded, section_index, resources, scope)?;
            }
            SectionSlot::UnloadedDebugInfo { unloaded, .. } => {
                // On RISC-V, the debug info sections contain relocations to local symbols (e.g.
                // labels).
                self.load_debug_section::<A>(
                    common,
                    queue,
                    *unloaded,
                    section_index,
                    resources,
                    scope,
                )?;
            }
            SectionSlot::Discard => {
                bail!(
                    "{self}: Don't know what segment to put `{}` in, but it's referenced",
                    self.object.section_display_name(section_index),
                );
            }
            SectionSlot::Loaded(_)
            | SectionSlot::IcfFolded(_)
            | SectionSlot::Sorted(_)
            | SectionSlot::PartialLinkSingleton(_)
            | SectionSlot::FrameData(..)
            | SectionSlot::LoadedDebugInfo(..)
            | SectionSlot::NoteGnuProperty(..)
            | SectionSlot::RiscvVAttributes(..)
            | SectionSlot::InitFunc(..) => {}
            SectionSlot::MergeStrings(_) => {
                let header = self.object.section(section_index)?;
                let part_id =
                    self.section_part_id(section_index, &resources.symbol_db.section_part_ids);
                common.store_section_attributes(part_id, header);
            }
        }

        Ok(())
    }

    pub fn load_section<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        queue: &mut LocalWorkQueue<P>,
        unloaded: UnloadedSection,
        section_index: SectionIndex,
        resources: &'scope GraphResources<'data, 'scope, P>,
        scope: &Scope<'scope>,
    ) -> Result {
        let part_id = self.section_part_id(section_index, &resources.symbol_db.section_part_ids);
        let header = self.object.section(section_index)?;

        let section = Section::create(header, self, part_id, resources.output_sections)?;

        let mut load_relocs = |common: &mut CommonGroupState<'data, P>| {
            <A::Platform as Platform>::load_object_section_relocations::<A>(
                self,
                common,
                queue,
                crate::platform_graph(resources),
                section,
                section_index,
                scope,
            )
        };
        if unloaded.needs_sorting {
            common.with_sorted_section_reloc_sizes(load_relocs)?;
        } else {
            load_relocs(common)?;
        }

        tracing::debug!(loaded_section = %self.object.section_display_name(section_index), file = %self.input);

        self.sections[section_index.0] = if unloaded.needs_sorting {
            self.script_sorted_sections.push(ScriptSortedSectionDetail {
                index: section_index,
                sort_by_init_priority: unloaded.sort_by_init_priority,
                sort_by_alignment: unloaded.sort_by_alignment,
                sort_by_name: unloaded.sort_by_name,
                sort_name_primary: unloaded.sort_name_primary,
                sort_reversed: unloaded.sort_reversed,
                sort_by_file_name: unloaded.sort_by_file_name,
                sort_files_reversed: unloaded.sort_files_reversed,
            });
            SectionSlot::Sorted(SortedSection {
                // Filled in later.
                address: 0,
                section,
                is_debug_info: false,
            })
        } else {
            // Space for the section is allocated by `finalise_sizes`, once we know that the section
            // is still loaded. See `allocate_loaded_sections`.
            SectionSlot::Loaded(section)
        };

        common.store_section_attributes(part_id, header);

        let section_id = part_id.output_section_id::<P>();

        if section.size > 0 {
            P::non_empty_section_loaded::<A>(
                self,
                common,
                queue,
                unloaded,
                crate::platform_graph(resources),
                scope,
            )?;
        } else if P::is_zero_sized_section_content(section_id) {
            resources.keep_section(section_id);
        }

        P::load_associated_reloc_sections::<A>(
            self,
            common,
            queue,
            crate::platform_graph(resources),
            section_index,
            scope,
        )?;

        // When writing a relocatable object, relocation sections are copied through like any other
        // input section. With GC nothing else refers to a relocation section, so request the one
        // that belongs to this section.
        if resources.symbol_db.args.should_output_partial_object()
            && resources.symbol_db.args.should_gc_sections()
            && let Some(rela_index) = P::relocation_section(&self.relocations, section_index)
            && matches!(self.sections[rela_index.0], SectionSlot::Unloaded(_))
        {
            queue
                .local_work
                .push(WorkItem::LoadGcUnit(GcLoadRequest::new(
                    self.file_id,
                    P::gc_unit_for_section(rela_index),
                )));
        }

        Ok(())
    }

    pub fn load_debug_section<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        queue: &mut LocalWorkQueue<P>,
        unloaded: UnloadedSection,
        section_index: SectionIndex,
        resources: &'scope GraphResources<'data, 'scope, P>,
        scope: &Scope<'scope>,
    ) -> Result {
        let part_id = self.section_part_id(section_index, &resources.symbol_db.section_part_ids);
        let header = self.object.section(section_index)?;
        let section = Section::create(header, self, part_id, resources.output_sections)?;

        // Note: We intentionally do NOT process debug relocations here. On some architectures (like
        // RISC-V and LoongArch64), debug sections reference local symbols (e.g. .LFB0, .LFE0) in
        // code sections. Processing those relocations during GC would send symbol requests that
        // load those code sections, defeating garbage collection. Instead, debug relocations are
        // resolved at write time in `apply_debug_relocation`, which uses tombstone values for
        // symbols in GC'd sections and computes addresses from section resolutions for symbols in
        // live sections.

        tracing::debug!(loaded_debug_section = %self.object.section_display_name(section_index),);
        self.sections[section_index.0] = if unloaded.needs_sorting {
            self.script_sorted_sections.push(ScriptSortedSectionDetail {
                index: section_index,
                sort_by_init_priority: unloaded.sort_by_init_priority,
                sort_by_alignment: unloaded.sort_by_alignment,
                sort_by_name: unloaded.sort_by_name,
                sort_name_primary: unloaded.sort_name_primary,
                sort_reversed: unloaded.sort_reversed,
                sort_by_file_name: unloaded.sort_by_file_name,
                sort_files_reversed: unloaded.sort_files_reversed,
            });
            SectionSlot::Sorted(SortedSection {
                // Filled in later.
                address: 0,
                section,
                is_debug_info: true,
            })
        } else {
            SectionSlot::LoadedDebugInfo(section)
        };
        common.store_section_attributes(part_id, header);
        P::load_associated_reloc_sections::<A>(
            self,
            common,
            queue,
            crate::platform_graph(resources),
            section_index,
            scope,
        )?;

        // When writing a relocatable object, relocation sections are copied through like any other
        // input section. With GC nothing else refers to a relocation section, so request the one
        // that belongs to this section.
        if resources.symbol_db.args.should_output_partial_object()
            && resources.symbol_db.args.should_gc_sections()
            && let Some(rela_index) = P::relocation_section(&self.relocations, section_index)
            && matches!(self.sections[rela_index.0], SectionSlot::Unloaded(_))
        {
            queue
                .local_work
                .push(WorkItem::LoadGcUnit(GcLoadRequest::new(
                    self.file_id,
                    P::gc_unit_for_section(rela_index),
                )));
        }

        Ok(())
    }

    pub fn finalise_sizes(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        per_symbol_flags: &AtomicPerSymbolFlags,
        resources: &FinaliseSizesResources<'data, '_, P>,
        output_sections: &OutputSections<P>,
    ) -> Result {
        if !resources.symbol_db.args.should_strip_all() {
            self.allocate_symtab_space(common, resources.symbol_db, per_symbol_flags)?;
        }
        self.allocate_common_symbol_sizes(common, resources, per_symbol_flags)?;
        self.allocate_loaded_sections(common, resources, output_sections);

        P::finalise_object_sizes(self, common);

        Ok(())
    }

    /// Allocates space for each of our sections that is still loaded. We do this here rather than
    /// when each section is loaded so that anything that runs between graph traversal and size
    /// finalisation (e.g. identical code folding) can drop a section without needing to undo an
    /// earlier allocation.
    fn allocate_loaded_sections(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        resources: &FinaliseSizesResources<'data, '_, P>,
        output_sections: &OutputSections<P>,
    ) {
        let symbol_db = resources.symbol_db;
        let part_ids = &symbol_db.section_part_ids[self.section_id_range.as_usize()];
        let mut primary_bytes = 0;

        for (slot, &part_id) in self.sections.iter().zip(part_ids) {
            match slot {
                SectionSlot::Loaded(section) => {
                    common.allocate(part_id, section.capacity(part_id, output_sections));

                    P::allocate_resolution(
                        ValueFlags::empty(),
                        &mut common.mem_sizes,
                        symbol_db.output_kind,
                        symbol_db.args,
                    );

                    if Some(part_id) == resources.thunk_primary_part_id {
                        primary_bytes += section.size;
                    }
                }
                // Space for sorted sections is allocated by the epilogue.
                SectionSlot::Sorted(sorted) => {
                    if Some(part_id) == resources.thunk_primary_part_id {
                        primary_bytes += sorted.section.size;
                    }
                }
                SectionSlot::LoadedDebugInfo(section) => {
                    common.allocate(part_id, section.capacity(part_id, output_sections));
                }
                _ => {}
            }
        }

        self.post_gc_primary_bytes = primary_bytes;
    }

    /// One BSS/TBSS reservation per canonical common that is actually used.
    /// `load_symbol` used to do this, but an export followed by a reference
    /// calls it twice (`EXPORT_DYNAMIC` is not a section load).
    fn allocate_common_symbol_sizes(
        &self,
        common: &mut CommonGroupState<'data, P>,
        resources: &FinaliseSizesResources<'data, '_, P>,
        per_symbol_flags: &AtomicPerSymbolFlags,
    ) -> Result {
        if !resources.symbol_db.args.should_allocate_common_symbols() {
            return Ok(());
        }
        for (sym_index, sym) in self.object.enumerate_symbols() {
            let Some(common_symbol) = sym.as_common() else {
                continue;
            };
            let symbol_id = self.symbol_id_range.input_to_id(sym_index);
            if !resources.symbol_db.is_canonical(symbol_id) {
                continue;
            }
            if !per_symbol_flags
                .flags_for_symbol(symbol_id)
                .has_resolution()
            {
                continue;
            }
            let common_symbol = resources
                .symbol_db
                .merged_common_symbol(symbol_id, common_symbol);
            let part_id = common_symbol.part_id::<P>();
            // The size comes from the input file, can't be trusted.
            common
                .allocated(part_id)
                .checked_add(common_symbol.size)
                .context("The combined size of COMMON symbols is too large")?;
            common.allocate(part_id, common_symbol.size);
        }
        Ok(())
    }

    pub fn allocate_symtab_space(
        &self,
        common: &mut CommonGroupState<'data, P>,
        symbol_db: &SymbolDb<'data, P>,
        per_symbol_flags: &AtomicPerSymbolFlags,
    ) -> Result {
        let _file_span = crate::span_for_file(symbol_db.args, self.file_id);
        P::allocate_object_symtab_space(self, common, symbol_db, per_symbol_flags)
    }

    pub fn finalise_layout(
        mut self,
        memory_offsets: &mut OutputSectionPartMap<u64>,
        resolutions_out: &mut ResolutionWriter<P>,
        resources: &FinaliseLayoutResources<'_, 'data, P>,
    ) -> Result<ObjectLayout<'data, P>> {
        let _file_span = crate::span_for_file(resources.symbol_db.args, self.file_id);
        let symbol_id_range = self.symbol_id_range;

        let sframe_section_id = P::SFRAME_SECTION_ID;
        let sframe_start_address = sframe_section_id
            .map(|section_id| resources.section_layouts.get(section_id).mem_offset);
        let mut sframe_ranges = Vec::new();

        let mut section_resolutions = Vec::with_capacity(self.sections.len());
        let section_id_range = self.section_id_range;
        let object_part_ids = &resources.symbol_db.section_part_ids[section_id_range.as_usize()];

        for (section_index, (slot, &part_id)) in
            self.sections.iter_mut().zip(object_part_ids).enumerate()
        {
            for pad in resources
                .thunk_landing_pads
                .pads_before_section(self.file_id, section_index)
            {
                let offset = memory_offsets.get_mut(pad.part_id);
                resources
                    .thunk_landing_pad_addresses
                    .lock()
                    .unwrap()
                    .insert(pad.target, *offset);
                *offset += pad.size;
            }
            let resolution = match slot {
                SectionSlot::Loaded(sec) => {
                    let mut offset = memory_offsets.get(part_id);
                    let address = advance_section_offset(
                        &mut offset,
                        *sec,
                        part_id,
                        resources.output_sections,
                    );
                    *memory_offsets.get_mut(part_id) = offset;

                    // TODO: We probably need to be able to handle sections that are ifuncs and
                    // sections that need a TLS GOT struct.

                    // Collect SFrame section ranges while we're already iterating
                    if Some(part_id.output_section_id::<P>()) == sframe_section_id {
                        let offset = (address - sframe_start_address.unwrap()) as usize;
                        let len = sec.size as usize;
                        sframe_ranges.push(offset..offset + len);
                    }

                    SectionResolution { address }
                }

                SectionSlot::Sorted(sec) => SectionResolution {
                    address: sec.address,
                },

                &mut SectionSlot::LoadedDebugInfo(sec) => {
                    let mut offset = memory_offsets.get(part_id);
                    let address = advance_section_offset(
                        &mut offset,
                        sec,
                        part_id,
                        resources.output_sections,
                    );
                    *memory_offsets.get_mut(part_id) = offset;
                    SectionResolution { address }
                }
                SectionSlot::FrameData(..) => {
                    let address = P::frame_data_base_address(memory_offsets);
                    SectionResolution { address }
                }
                SectionSlot::InitFunc(..) => SectionResolution::none(),
                _ => SectionResolution::none(),
            };
            section_resolutions.push(resolution);
        }

        for ((local_symbol_index, local_symbol), &flags) in self
            .object
            .enumerate_symbols()
            .zip(resources.per_symbol_flags.raw_range(symbol_id_range))
        {
            self.finalise_symbol(
                resources,
                flags.get(),
                local_symbol,
                local_symbol_index,
                &section_resolutions,
                memory_offsets,
                resolutions_out,
            )?;
        }

        P::finalise_object_layout(&self, memory_offsets);

        // If this object owns a ThunkBlock, assign addresses for the block's thunks and write
        // them directly into the shared output map.
        if self.owns_thunk_block
            && let Some(config) = P::file_thunk_config(self.object)
            && let Some(block) = resources.thunk_blocks.get(self.thunk_block_id.as_usize())
            && !block.symbols.is_empty()
        {
            let mut addresses = resources.thunk_block_addresses[self.thunk_block_id.as_usize()]
                .lock()
                .unwrap();

            let addr = memory_offsets.get_mut(config.primary_function_part_id);
            for &symbol_id in &block.symbols {
                addresses.insert(symbol_id, *addr);
                *addr += config.thunk_size;
            }
        }

        Ok(ObjectLayout {
            input: self.input,
            file_id: self.file_id,
            object: self.object,
            sections: self.sections,
            relocations: self.relocations,
            section_resolutions,
            symbol_id_range,
            section_id_range: self.section_id_range,
            sframe_ranges,
            section_relax_deltas: self.section_relax_deltas,
            thunk_block_id: self.thunk_block_id,
            owns_thunk_block: self.owns_thunk_block,
        })
    }

    pub fn finalise_symbol<'scope>(
        &self,
        resources: &FinaliseLayoutResources<'scope, 'data, P>,
        flags: ValueFlags,
        local_symbol: &P::SymtabEntry,
        local_symbol_index: object::SymbolIndex,
        section_resolutions: &[SectionResolution],
        memory_offsets: &mut OutputSectionPartMap<u64>,
        resolutions_out: &mut ResolutionWriter<P>,
    ) -> Result {
        let resolution = self.create_symbol_resolution(
            resources,
            flags,
            local_symbol,
            local_symbol_index,
            section_resolutions,
            memory_offsets,
        )?;

        resolutions_out.write(resolution)
    }

    pub fn create_symbol_resolution<'scope>(
        &self,
        resources: &FinaliseLayoutResources<'scope, 'data, P>,
        flags: ValueFlags,
        local_symbol: &P::SymtabEntry,
        local_symbol_index: object::SymbolIndex,
        section_resolutions: &[SectionResolution],
        memory_offsets: &mut OutputSectionPartMap<u64>,
    ) -> Result<Option<Resolution<P>>> {
        let symbol_id_range = self.symbol_id_range;
        let symbol_id = symbol_id_range.input_to_id(local_symbol_index);

        if !flags.has_resolution() || !resources.symbol_db.is_canonical(symbol_id) {
            return Ok(None);
        }

        let raw_value = if let Some(section_index) = self
            .object
            .symbol_section(local_symbol, local_symbol_index)?
        {
            if let Some(section_address) = section_resolutions[section_index.0].address() {
                let input_offset = self
                    .object
                    .symbol_offset_in_section(local_symbol, section_index)?;
                let output_offset = opt_input_to_output(
                    self.section_relax_deltas.get(section_index.0),
                    input_offset,
                );
                output_offset + section_address
            } else if matches!(self.sections[section_index.0], SectionSlot::IcfFolded(_)) {
                // Actual value is populated by resolve_icf_folded_layouts once all leaders have
                // their final addresses.
                0
            } else if let Some(x) = get_merged_string_output_address::<P>(
                local_symbol_index,
                0,
                self.object,
                &self.sections,
                &resources.symbol_db.section_part_ids,
                self.section_id_range,
                resources.merged_strings,
                resources.merged_string_start_addresses,
                true,
            )? {
                x
            } else {
                // Don't error for mapping symbols. They cannot have relocations refer to
                // them, so we don't need to produce a resolution.
                if resources.symbol_db.is_mapping_symbol(symbol_id) {
                    return Ok(None);
                }
                // A version script can localize a symbol after LTO copied
                // EXPORT_DYNAMIC onto it. GC then drops the unreferenced section.
                // That flag is not a real use, so there is no address to resolve.
                if flags.is_downgraded_to_local() && !flags.has_section_load() {
                    return Ok(None);
                }
                bail!(
                    "Symbol is in a section that we didn't load. \
                     Symbol: {} Section: {} Res: {flags}",
                    resources.symbol_debug(symbol_id),
                    section_debug::<P>(self.object, section_index),
                );
            }
        } else if let Some(common) = local_symbol.as_common() {
            let common = resources.symbol_db.merged_common_symbol(symbol_id, common);
            if resources.symbol_db.args.should_allocate_common_symbols() {
                let offset = memory_offsets.get_mut(common.part_id::<P>());
                let address = *offset;
                *offset += common.size;
                address
            } else {
                // GNU `SHN_COMMON`: `st_value` is the alignment, not an address.
                common.alignment.value()
            }
        } else {
            local_symbol.value()
        };

        let mut dynamic_symbol_index = None;
        if flags.is_dynamic() {
            // This is an undefined weak symbol. Emit it as a dynamic symbol so that it can be
            // overridden at runtime.
            let dyn_sym_index = P::take_dynsym_index(memory_offsets, resources.section_layouts)?;
            dynamic_symbol_index = Some(
                NonZeroU32::new(dyn_sym_index)
                    .context("Attempted to create dynamic symbol index 0")?,
            );
        }

        Ok(Some(P::create_resolution(
            flags,
            raw_value,
            dynamic_symbol_index,
            memory_offsets,
            resources.symbol_db.args,
            resources.symbol_db.output_kind,
        )))
    }

    pub fn load_non_hidden_symbols<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        resources: &'scope GraphResources<'data, 'scope, P>,
        queue: &mut LocalWorkQueue<P>,
        mode: ExportSymbolsMode,
        scope: &Scope<'scope>,
    ) -> Result {
        if resources.symbol_db.discard_dynamic_sections {
            // `/DISCARD/` dropped `.dynsym`, so there is no dynamic export.
            // Global symbols are still GC roots; otherwise `.input_keeps` disappears.
            for (sym_index, sym) in self.object.enumerate_symbols() {
                let symbol_id = self.symbol_id_range.input_to_id(sym_index);
                if let Some(section_index) = self.object.symbol_section(sym, sym_index)?
                    && matches!(self.sections[section_index.0], SectionSlot::Discard)
                {
                    continue;
                }
                if !can_export_symbol(sym, symbol_id, resources, mode) {
                    continue;
                }
                let old_flags = resources.per_symbol_flags.get_atomic(symbol_id).get();
                if !old_flags.has_section_load() {
                    self.load_symbol::<A>(common, symbol_id, resources, queue, scope)?;
                }
            }
            return Ok(());
        }
        for (sym_index, sym) in self.object.enumerate_symbols() {
            let symbol_id = self.symbol_id_range.input_to_id(sym_index);

            if let Some(section_index) = self.object.symbol_section(sym, sym_index)?
                && matches!(self.sections[section_index.0], SectionSlot::Discard)
            {
                continue;
            }

            if !can_export_symbol(sym, symbol_id, resources, mode) {
                continue;
            }

            let old_flags = resources
                .per_symbol_flags
                .get_atomic(symbol_id)
                .fetch_or(ValueFlags::EXPORT_DYNAMIC | ValueFlags::DYNSYM_ENTRY);

            if !old_flags.has_section_load() {
                self.load_symbol::<A>(common, symbol_id, resources, queue, scope)?;
            }

            if !old_flags.contains(ValueFlags::DYNSYM_ENTRY) {
                export_dynamic(common, symbol_id, resources.symbol_db)?;
            }
        }
        Ok(())
    }

    pub fn export_dynamic<'scope, A: Arch<Platform = P>>(
        &mut self,
        common: &mut CommonGroupState<'data, P>,
        symbol_id: SymbolId,
        resources: &'scope GraphResources<'data, 'scope, P>,
        queue: &mut LocalWorkQueue<P>,
        scope: &Scope<'scope>,
    ) -> Result {
        let sym_index = self.symbol_id_range.id_to_input(symbol_id);
        let sym = self.object.symbol(sym_index)?;

        if resources.symbol_db.discard_dynamic_sections {
            let old_flags = resources.per_symbol_flags.get_atomic(symbol_id).get();
            if !old_flags.has_section_load() {
                self.load_symbol::<A>(common, symbol_id, resources, queue, scope)?;
            }
            return Ok(());
        }

        if let Some(section_index) = self.object.symbol_section(sym, sym_index)?
            && matches!(self.sections[section_index.0], SectionSlot::Discard)
        {
            return Ok(());
        }

        // Shared objects that we're linking against sometimes define symbols that are also defined
        // in regular object. When that happens, if we resolve the symbol to the definition from the
        // regular object, then the shared object might send us a request to export the definition
        // provided by the regular object. This isn't always possible, since the symbol might be
        // hidden.
        if !can_export_symbol(sym, symbol_id, resources, ExportSymbolsMode::All) {
            return Ok(());
        }

        let old_flags = resources
            .per_symbol_flags
            .get_atomic(symbol_id)
            .fetch_or(ValueFlags::EXPORT_DYNAMIC | ValueFlags::DYNSYM_ENTRY);

        if !old_flags.has_section_load() {
            self.load_symbol::<A>(common, symbol_id, resources, queue, scope)?;
        }

        if !old_flags.contains(ValueFlags::DYNSYM_ENTRY) {
            export_dynamic(common, symbol_id, resources.symbol_db)?;
        }

        Ok(())
    }

    pub fn relocations(&self, index: SectionIndex) -> Result<P::RelocationList<'data>> {
        self.object.relocations(index, &self.relocations)
    }

    pub fn section_part_id(
        &self,
        section_index: SectionIndex,
        global_part_ids: &[PartId],
    ) -> PartId {
        global_part_ids[self.section_id_range.start().as_usize() + section_index.0]
    }
}

pub struct SymbolCopyInfo<'data> {
    pub name: &'data [u8],
}

impl<'data> SymbolCopyInfo<'data> {
    /// The primary purpose of this function is to determine whether a symbol should be copied into
    /// the symtab. In the process, we also return the name of the symbol, to avoid needing to read
    /// it again.
    #[inline(always)]
    pub fn new<P: EnginePlatform>(
        object: &P::File<'data>,
        sym_index: object::SymbolIndex,
        sym: &P::SymtabEntry,
        symbol_id: SymbolId,
        symbol_db: &SymbolDb<'data, P>,
        symbol_state: ValueFlags,
        sections: &[SectionSlot],
    ) -> Option<SymbolCopyInfo<'data>> {
        if !symbol_db.is_canonical(symbol_id) || sym.is_undefined() {
            return None;
        }

        if symbol_db.incremental && sym.is_file_symbol() {
            return None;
        }

        if let Ok(Some(section)) = object.symbol_section(sym, sym_index)
            && !sections[section.0].is_loaded()
        {
            // Symbol is in a discarded section.
            return None;
        }

        if sym.as_common().is_some() && !symbol_state.has_resolution() {
            return None;
        }

        if !symbol_state.has_resolution() && symbol_db.is_mapping_symbol(symbol_id) {
            return None;
        }

        // Reading the symbol name is slightly expensive, so we want to do that after all the other
        // checks. That's also the reason why we return the symbol name, so that the caller, if it
        // needs the name, doesn't have a go and read it again.
        let name = object.symbol_name(sym).ok()?;
        if name.is_empty()
            || (!symbol_db.args.should_output_partial_object()
                && !symbol_db.args.emit_relocs()
                && ((symbol_db.args.discard_all() && sym.is_local())
                    || (!symbol_db.args.discard_none() && sym.is_default_strippable(name))))
        {
            return None;
        }

        if !symbol_state.contains(ValueFlags::GROUP_SIGNATURE)
            && symbol_db.args.should_strip_symbol_named(name)
        {
            return None;
        }

        Some(SymbolCopyInfo { name })
    }
}

impl<'data, P: EnginePlatform> ObjectLayout<'data, P> {
    pub fn relocations(&self, index: SectionIndex) -> Result<P::RelocationList<'data>> {
        self.object.relocations(index, &self.relocations)
    }

    pub fn section_part_id(&self, section_index: SectionIndex, part_ids: &[PartId]) -> PartId {
        part_ids[self.section_id_range.input_to_id(section_index).as_usize()]
    }
}

/// A GC unit for use on platform where GC is done by section. Effectively an object::SectionIndex,
/// but stored as a u32 for compactness.
#[derive(Debug, Clone, Copy)]
pub struct SectionGcUnit(u32);

impl SectionGcUnit {
    pub fn new(section_index: object::SectionIndex) -> Self {
        Self(section_index.0 as u32)
    }

    pub fn section_index(self) -> object::SectionIndex {
        object::SectionIndex(self.0 as usize)
    }
}
