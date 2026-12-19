#[allow(unused_imports)]
use super::types::BuildVersionCommand;
use super::types::{
    BuiltInSectionDetails, CHAINED_FIXUP_IMPORT_ADDEND_SIZE, CHAINED_FIXUP_IMPORT_SIZE,
    CHAINED_FIXUP_PAGE_START_SIZE, CHAINED_FIXUP_TABLE_BASE_SIZE, CS_BLOCK_SIZE, CS_HASH_SIZE,
    CS_HEADERS_SIZE, CodeSignatureCommand, CommonGroupStateExt, DYLINKER_PATH,
    DyldChainedFixupsCommand, DylinkerCommand, DynamicTagValues, EntryPointCommand, FileHeader,
    FinaliseSizesExt, Fixup, GOT_ENTRY_SIZE, INIT_OFFSET_ENTRY_SIZE, ImportWithAddend,
    ImportedSymbolWithResolution, LE, LayoutExt, MACHO_COMMAND_ALIGNMENT, MAX_SEGMENT_COUNT,
    MachOSegmentType, NonAddressableIndexes, ObjectLayoutStateExt, PLT_ENTRY_SIZE, PreludeLayoutExt,
    ProgramSegmentDef, RawSymbolName, RelocationList, SectionAttributes, SectionEntry, SectionHeader,
    SegmentCommand, SegmentName, SymtabCommand, SymtabEntry, UuidCommand, VerneedTable,
    code_signature_padded_identifier_size, load_dylib_command_size,
};
use super::{
    DEFAULT_SECTION_RULES, DynamicLayoutExt, DynamicLayoutStateExt, EpilogueLayoutExt, File, MachO,
    ResolutionExt, SECTION_DEFINITIONS, SinglePartSectionId, add_sections_in_segment, allocate_got,
    allocate_plt, count_sections_for_segment, create_dynamic_layout_ext, install_name,
    output_section_id, part_id, process_relocation,
};
use crate::macho_writer;
use crate::output_section_id::{
    CHAINED_FIXUP_TABLE, CODE_SIGNATURE, EXPORTS_TRIE, LOAD_COMMANDS, STRTAB, SYMTAB_GLOBAL,
};
use anyhow::Context;
use elyld_args::macho::MachOArgs;
use elyld_error::error::Result;
use elyld_error::{bail, ensure, error};
use elyld_fs::fs::{FileReplacementMode, FileSystem};
use elyld_layout as layout;
use elyld_layout::layout_rules::SectionKind;
use elyld_layout::output_section_id::{
    FILE_HEADER, OutputOrderBuilder, OutputSectionId, SectionIdentity, SectionName,
    SectionOutputInfo,
};
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::symbol_db::SymbolId;
use elyld_layout::{
    OutputRecordLayout, Resolution, SectionGcUnit, StubLibraryLayoutState, SymbolCopyInfo,
    resolution, verbose_timing_phase,
};
use elyld_platform as platform;
use elyld_platform::output_section_map::OutputSectionMap;
use elyld_platform::program_segments::ProgramSegments;
use elyld_platform::{ObjectFile, OutputKind, SectionAttributes as _, Symbol as _};
use elyld_util::alignment;
use elyld_util::alignment::Alignment;
use itertools::Itertools;
use object::macho::S_THREAD_LOCAL_VARIABLES;
pub use object::macho::SectionFlags;
use object::read::macho::Section;
use object::{Endianness, macho};
use std::slice::Iter;

impl platform::Platform for MachO {
    const WEAK_SYMBOLS_OVERRIDE_COMMON: bool = true;

    const NUM_SINGLE_PART_SECTIONS: u32 = SinglePartSectionId::Count as u32;
    const NUM_BUILT_IN_REGULAR_SECTIONS: usize = 1;

    // The macOS kernel caches code signature state by vnode. Reusing a previously executed output's
    // inode after changing its contents can therefore cause the new executable to SIGKILL, even
    // though its new signature verifies successfully.
    const DEFAULT_FILE_REPLACEMENT_MODE: FileReplacementMode = if cfg!(target_os = "macos") {
        FileReplacementMode::UnlinkAndReplace
    } else {
        FileReplacementMode::UpdateInPlaceWithFallback
    };

    const COMMON_SECTION_ID: Option<OutputSectionId> = Some(output_section_id::COMMON);
    const STRTAB_SECTION_ID: Option<OutputSectionId> = Some(output_section_id::STRTAB);
    const SYMTAB_GLOBAL_SECTION_ID: Option<OutputSectionId> =
        Some(output_section_id::SYMTAB_GLOBAL);
    const GOT_SECTION_ID: Option<OutputSectionId> = Some(output_section_id::GOT);
    const PLT_GOT_SECTION_ID: Option<OutputSectionId> = Some(output_section_id::PLT_GOT);

    const VERIFY_IGNORE_ALIGNMENT_SECTION_IDS: &'static [OutputSectionId] =
        &[output_section_id::CODE_SIGNATURE, output_section_id::STRTAB];

    const VERIFY_IGNORE_SECTION_IDS: &'static [OutputSectionId] = &[
        elyld_layout::output_section_id::FILE_HEADER,
        output_section_id::LINK_EDIT_SEGMENT,
        output_section_id::LOAD_COMMANDS,
        output_section_id::CHAINED_FIXUP_TABLE,
        output_section_id::EXPORTS_TRIE,
        output_section_id::CODE_SIGNATURE,
    ];

    type File<'data> = File<'data>;
    type FileFlags = u32;
    type SymtabEntry = SymtabEntry;
    type PlatformSpecificSymbol = core::convert::Infallible;
    type SectionHeader = SectionHeader;
    type SectionFlags = SectionFlags;
    type SectionAttributes = SectionAttributes;
    type SectionType = macho::SectionType;
    type SegmentType = MachOSegmentType;
    type ProgramSegmentDef = ProgramSegmentDef;
    type BuiltInSectionDetails = BuiltInSectionDetails;
    type RelocationSections = ();
    type DynamicEntry = ();
    type DynamicSymbolDefinitionExt = ();
    type RelocationInfo = object::macho::RelocationInfo;
    type NonAddressableIndexes = NonAddressableIndexes;
    type NonAddressableCounts = ();
    type EpilogueLayoutExt = EpilogueLayoutExt;
    type GroupLayoutExt = ();
    type CommonGroupStateExt = CommonGroupStateExt;
    type StubLibraryLayoutStateExt = DynamicLayoutStateExt;
    type StubLibraryLayoutExt = DynamicLayoutExt;
    type ArchIdentifier = ();
    type Args = MachOArgs;
    type ResolutionExt = ResolutionExt;
    type SymtabShndxEntry = ();
    type SymbolVersionIndex = ();
    type FinaliseSizesExt<'data> = FinaliseSizesExt;
    type LayoutExt<'data> = LayoutExt;
    type GdbIndexScanResult<'data> = ();
    type SectionIterator<'a> = Iter<'a, SectionHeader>;
    type DynamicTagValues<'data> = DynamicTagValues<'data>;
    type RelocationList<'data> = RelocationList<'data>;
    type DynamicLayoutStateExt<'data> = DynamicLayoutStateExt;
    type DynamicLayoutExt<'data> = DynamicLayoutExt;
    type LayoutResourcesExt<'data> = ();
    type PreludeLayoutStateExt = PreludeLayoutExt;
    type PreludeLayoutExt = PreludeLayoutExt;
    type ObjectLayoutStateExt<'data> = ObjectLayoutStateExt;
    type RawSymbolName<'data> = RawSymbolName<'data>;
    type VersionNames<'data> = ();
    type VerneedTable<'data> = VerneedTable<'data>;
    type ResolvedObjectExt<'data> = ();
    type GcUnit = elyld_layout::SectionGcUnit;
    type Layout<'data> = elyld_layout::Layout<'data, Self>;
    type GroupLayout<'data> = elyld_layout::GroupLayout<'data, Self>;
    type SymbolDb<'data> = elyld_layout::symbol_db::SymbolDb<'data, Self>;
    type Resolver<'data> = elyld_layout::resolution::Resolver<'data, Self>;
    type ResolutionResources<'data, 'scope>
        = elyld_layout::resolution::ResolutionResources<'data, 'scope, Self>
    where
        'data: 'scope;
    type ObjectLayoutState<'data> = elyld_layout::ObjectLayoutState<'data, Self>;
    type CommonGroupState<'data> = elyld_layout::CommonGroupState<'data, Self>;
    type GroupState<'data> = elyld_layout::GroupState<'data, Self>;
    type DynamicLayoutState<'data> = elyld_layout::DynamicLayoutState<'data, Self>;
    type PreludeLayoutState<'data> = elyld_layout::PreludeLayoutState<'data, Self>;
    type StubLibraryLayoutState<'data> = elyld_layout::StubLibraryLayoutState<'data, Self>;
    type GraphResources<'data, 'scope>
        = elyld_layout::GraphResources<'data, 'scope, Self>
    where
        'data: 'scope;
    type LocalWorkQueue = elyld_layout::LocalWorkQueue<Self>;
    type FinaliseLayoutResources<'scope, 'data>
        = elyld_layout::FinaliseLayoutResources<'scope, 'data, Self>
    where
        'data: 'scope;
    type FinaliseSizesResources<'data, 'scope>
        = elyld_layout::FinaliseSizesResources<'data, 'scope, Self>
    where
        'data: 'scope;
    type ResolutionWriter<'writer, 'out>
        = elyld_layout::ResolutionWriter<'writer, 'out, Self>
    where
        'out: 'writer;
    type DynamicSymbolDefinition<'data> = elyld_layout::DynamicSymbolDefinition<'data, Self>;
    type OutputRecordLayout = elyld_layout::OutputRecordLayout;
    type SymbolResolutions = elyld_layout::SymbolResolutions<Self>;
    type LayoutSection = elyld_layout::Section;
    type HeaderInfo = elyld_layout::HeaderInfo;
    type Resolution = elyld_layout::Resolution<Self>;
    type UnloadedSection = elyld_layout::resolution::UnloadedSection;
    type LoadedMetrics = elyld_layout::resolution::LoadedMetrics;
    type ResolvedObject<'data> = elyld_layout::resolution::ResolvedObject<'data, Self>;
    type ResolvedDynamic<'data> = elyld_layout::resolution::ResolvedDynamic<'data, Self>;
    type ResolvedStubLibrary<'data> = elyld_layout::resolution::ResolvedStubLibrary<'data>;
    type LinkerPlugin<'data> = ();
    type LtoInput<'data> = elyld_layout::grouping::LtoInput<'data>;
    type Group<'data> = elyld_layout::grouping::Group<'data, Self>;
    type SequencedLinkerScript<'data> = elyld_layout::grouping::SequencedLinkerScript<'data, Self>;
    type FileLoader<'data, F: elyld_fs::fs::FileSystem> =
        elyld_layout::input_data::FileLoader<'data, F>;
    type LayoutRulesBuilder<'data> = elyld_layout::layout_rules::LayoutRulesBuilder<'data>;
    type InternalSymbolsBuilder<'data> = elyld_layout::parsing::InternalSymbolsBuilder<'data, Self>;
    type InternalSymDefInfo<'data> = elyld_layout::parsing::InternalSymDefInfo<'data, Self>;
    type OutputSections<'data> = elyld_layout::output_section_id::OutputSections<'data, Self>;
    type OutputOrder<'data> = elyld_layout::output_section_id::OutputOrder<'data>;
    type CustomSectionIds = elyld_layout::output_section_id::CustomSectionIds;
    type FileWriterOutput<F: elyld_fs::fs::FileSystem> = elyld_layout::file_writer::Output<F>;
    type LocationCounter<'data> = elyld_layout::layout_rules::LocationCounter<'data>;
    type SectionOutputInfo<'data> = elyld_layout::output_section_id::SectionOutputInfo<'data, Self>;

    /// Mach-O sections are associated with a SegmentName, while synthetic regions (FILE_HEADER,
    /// LOAD_COMMANDS, etc.) are not.
    type SectionIdentityExt = Option<SegmentName>;

    const HAS_NULL_SYMBOL_ENTRY: bool = true;

    fn write_output_file<'data, A: platform::Arch<Platform = Self>, F: FileSystem>(
        output: &elyld_layout::file_writer::Output<F>,
        layout: &elyld_layout::Layout<'data, Self>,
    ) -> Result {
        output.write(layout, macho_writer::write::<A>)
    }

    fn post_layout<'data>(layout: &mut elyld_layout::Layout<'data, Self>) -> Result {
        verbose_timing_phase!("Finalise Mach-O metadata layout");

        let exports_trie = prepare_exports_trie(layout)?;
        let signature_header_size =
            (CS_HEADERS_SIZE + code_signature_padded_identifier_size(layout.args())) as usize;
        layout_linkedit_tail(
            &mut layout.section_layouts,
            &mut layout.section_part_layouts,
            exports_trie.encoded_size(),
            signature_header_size,
        );

        let code_sig_part = layout.section_part_layouts.get(part_id::CODE_SIGNATURE);
        let prelude_group = &mut layout.group_layouts[0];
        *prelude_group.file_sizes.get_mut(part_id::CODE_SIGNATURE) = code_sig_part.file_size;
        *prelude_group.mem_sizes.get_mut(part_id::CODE_SIGNATURE) = code_sig_part.mem_size;

        let exports_part = layout.section_part_layouts.get(part_id::EXPORTS_TRIE);
        let epilogue_group = layout
            .group_layouts
            .last_mut()
            .expect("epilogue group must exist");
        *epilogue_group.file_sizes.get_mut(part_id::EXPORTS_TRIE) = exports_part.file_size;
        *epilogue_group.mem_sizes.get_mut(part_id::EXPORTS_TRIE) = exports_part.mem_size;

        layout.format_specific.exports_trie = exports_trie;
        layout.refresh_file_layouts()
    }

    fn section_attributes(header: &Self::SectionHeader) -> Self::SectionAttributes {
        SectionAttributes::new(
            header.flags.get(LE),
            Some(SegmentName::from_bytes(header.segment_name())),
        )
    }

    fn apply_force_keep_sections(
        _keep_sections: &mut elyld_platform::output_section_map::OutputSectionMap<bool>,
        _args: &Self::Args,
    ) {
    }

    fn is_zero_sized_section_content(
        _section_id: elyld_layout::output_section_id::OutputSectionId,
    ) -> bool {
        todo!()
    }

    fn built_in_section_details() -> &'static [Self::BuiltInSectionDetails] {
        &SECTION_DEFINITIONS
    }

    fn finalise_group_layout(
        _memory_offsets: &elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
    ) -> Self::GroupLayoutExt {
    }

    fn frame_data_base_address(
        _memory_offsets: &elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
    ) -> u64 {
        todo!()
    }

    fn activate_dynamic<'data>(
        _state: &mut elyld_layout::DynamicLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
    ) {
    }

    fn pre_finalise_sizes_prelude<'scope, 'data>(
        _prelude: &mut elyld_layout::PreludeLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
        _resources: &elyld_layout::GraphResources<'data, 'scope, Self>,
    ) {
    }

    fn finalise_sizes_dynamic<'data>(
        _object: &mut elyld_layout::DynamicLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
    ) -> Result {
        Ok(())
    }

    fn finalise_object_sizes<'data>(
        _object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
    ) {
    }

    fn finalise_object_layout<'data>(
        _object: &elyld_layout::ObjectLayoutState<'data, Self>,
        _memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
    ) {
    }

    fn finalise_layout_dynamic<'data>(
        state: &mut Self::DynamicLayoutState<'data>,
        memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        resources: &Self::FinaliseLayoutResources<'_, 'data>,
        resolutions_out: &mut Self::ResolutionWriter<'_, '_>,
    ) -> Result<Option<Self::DynamicLayoutExt<'data>>> {
        layout::default_create_resolutions(
            memory_offsets,
            resolutions_out,
            resources,
            state.symbol_id_range,
        )?;

        create_dynamic_layout_ext(state.file_id, resources)
    }

    fn finalise_layout_stub<'data>(
        state: layout::StubLibraryLayoutState<'data, Self>,
        memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        resources: &elyld_layout::FinaliseLayoutResources<'_, 'data, Self>,
        resolutions_out: &mut elyld_layout::ResolutionWriter<Self>,
    ) -> Result<Option<Self::StubLibraryLayoutExt>> {
        layout::default_create_resolutions(
            memory_offsets,
            resolutions_out,
            resources,
            state.symbol_id_range,
        )?;

        create_dynamic_layout_ext(state.file_id, resources)
    }

    fn take_dynsym_index(
        _memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _section_layouts: &elyld_platform::output_section_map::OutputSectionMap<
            elyld_layout::OutputRecordLayout,
        >,
    ) -> Result<u32> {
        todo!()
    }

    fn compute_object_addresses<'data>(
        _object: &elyld_layout::ObjectLayoutState<'data, Self>,
        _memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
    ) {
        todo!()
    }

    fn layout_resources_ext<'data>(
        _groups: &[Self::Group<'data>],
    ) -> Self::LayoutResourcesExt<'data> {
    }

    fn gc_unit_for_symbol<'data>(
        object: &Self::File<'data>,
        symbol: &Self::SymtabEntry,
        symbol_index: object::SymbolIndex,
    ) -> Result<Option<Self::GcUnit>> {
        Ok(object
            .symbol_section(symbol, symbol_index)?
            .map(SectionGcUnit::new))
    }

    fn activate_object_gc<'data, 'scope, A: platform::Arch<Platform = Self>>(
        object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        common: &mut elyld_layout::CommonGroupState<'data, Self>,
        resources: &'scope elyld_layout::GraphResources<'data, 'scope, Self>,
        queue: &mut elyld_layout::LocalWorkQueue<Self>,
        scope: &rayon::Scope<'scope>,
    ) -> Result {
        object.activate_section_gc::<A>(common, resources, queue, scope)
    }

    fn load_gc_unit<'data, 'scope, A: platform::Arch<Platform = Self>>(
        object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        common: &mut elyld_layout::CommonGroupState<'data, Self>,
        resources: &'scope elyld_layout::GraphResources<'data, 'scope, Self>,
        queue: &mut elyld_layout::LocalWorkQueue<Self>,
        unit: Self::GcUnit,
        scope: &rayon::Scope<'scope>,
    ) -> Result {
        object.handle_section_load_request::<A>(
            common,
            resources,
            queue,
            unit.section_index(),
            scope,
        )
    }

    fn load_object_section_relocations<'data, 'scope, A: platform::Arch<Platform = Self>>(
        state: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        common: &mut elyld_layout::CommonGroupState<'data, Self>,
        queue: &mut elyld_layout::LocalWorkQueue<Self>,
        resources: &'scope elyld_layout::GraphResources<'data, '_, Self>,
        _section: elyld_layout::Section,
        section_index: object::SectionIndex,
        scope: &rayon::Scope<'scope>,
    ) -> Result {
        // TODO
        for rel in state.relocations(section_index)?.relocations {
            process_relocation::<A>(state, common, rel, section_index, resources, queue, scope)?;
        }
        Ok(())
    }

    fn create_dynamic_symbol_definition<'data>(
        symbol_db: &Self::SymbolDb<'data>,
        symbol_id: elyld_layout::symbol_db::SymbolId,
    ) -> Result<Self::DynamicSymbolDefinition<'data>> {
        Ok(elyld_layout::DynamicSymbolDefinition {
            symbol_id,
            name: symbol_db.symbol_name(symbol_id)?.bytes(),
            format_specific: (),
        })
    }

    fn update_segment_keep_list(
        _program_segments: &elyld_platform::program_segments::ProgramSegments<
            Self::ProgramSegmentDef,
        >,
        _keep_segments: &mut [bool],
        _args: &Self::Args,
    ) {
    }

    fn program_segment_defs() -> &'static [Self::ProgramSegmentDef] {
        &[]
    }

    fn unconditional_segment_defs() -> &'static [Self::ProgramSegmentDef] {
        &[]
    }

    fn program_segment_should_include_section(
        segment_def: Self::ProgramSegmentDef,
        section_info: &elyld_layout::output_section_id::SectionOutputInfo<Self>,
        section_id: elyld_layout::output_section_id::OutputSectionId,
        _rosegment: bool,
    ) -> bool {
        match (section_id, section_info.kind) {
            (FILE_HEADER | LOAD_COMMANDS, _) => segment_def.name == SegmentName::TEXT,
            (STRTAB | CHAINED_FIXUP_TABLE | SYMTAB_GLOBAL | EXPORTS_TRIE | CODE_SIGNATURE, _) => {
                segment_def.name == SegmentName::LINKEDIT
            }
            (_, SectionKind::Primary(identity)) => {
                identity.format_specific() == Some(segment_def.name)
            }
            (_, SectionKind::Secondary(_)) => false,
        }
    }

    fn create_linker_defined_symbols(
        symbols: &mut elyld_layout::parsing::InternalSymbolsBuilder<Self>,
        _output_kind: elyld_platform::OutputKind,
        _args: &Self::Args,
    ) {
        // Mach-O object symbol names include the C ABI's leading underscore.
        symbols.section_start(FILE_HEADER, "___dso_handle").hide();
    }

    fn built_in_section_infos<'data>()
    -> Vec<elyld_layout::output_section_id::SectionOutputInfo<'data, Self>> {
        SECTION_DEFINITIONS
            .iter()
            .map(|d| {
                let segment = match d.kind {
                    SectionKind::Primary(identity) => identity.format_specific(),
                    SectionKind::Secondary(_) => None,
                };
                SectionOutputInfo {
                    section_attributes: SectionAttributes::new(d.section_flags, segment),
                    kind: d.kind,
                    min_alignment: d.min_alignment,
                    location_info: None,
                    secondary_order: None,
                    region_name: None,
                    fill: None,
                    phdrs: Vec::new(),
                    input_order: false,
                    subalign: None,
                }
            })
            .collect()
    }

    fn create_finalise_sizes_ext<'data, 'states, 'files, A: platform::Arch<Platform = Self>>(
        _args: &Self::Args,
        groups: &'files mut [layout::GroupState<'data, Self>],
        symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
    ) -> Result<Self::FinaliseSizesExt<'data>>
    where
        'data: 'files,
        'data: 'states,
    {
        let mut imported_libraries = Vec::new();
        let mut imported_symbols = Vec::new();
        let mut init_functions = Vec::new();
        let mut pending_fixups = Vec::new();

        for group in groups {
            pending_fixups.append(&mut group.common.format_specific.pending_fixups);
            for file in &group.files {
                match file {
                    layout::FileLayoutState::Object(state) => {
                        init_functions.extend(
                            state
                                .format_specific
                                .init_functions
                                .iter()
                                .map(|local_symbol_id| symbol_db.definition(*local_symbol_id)),
                        );
                    }
                    layout::FileLayoutState::StubLibrary(state) => {
                        if state.format_specific.loaded {
                            imported_libraries.push(state.file_id);
                        }
                        imported_symbols
                            .extend_from_slice(state.format_specific.imported_symbols.as_slice());
                    }
                    layout::FileLayoutState::Dynamic(state) => {
                        if state.format_specific.loaded {
                            imported_libraries.push(state.file_id);
                        }
                        imported_symbols
                            .extend_from_slice(state.format_specific.imported_symbols.as_slice());
                    }
                    _ => {}
                }
            }
        }

        let imports_with_addend = collect_imports_with_addend(&pending_fixups, symbol_db)?;

        Ok(FinaliseSizesExt {
            imported_libraries,
            imported_symbols,
            init_functions,
            pending_fixups,
            imports_with_addend,
        })
    }

    fn create_layout_ext<'data>(
        finalise_sizes_ext: Self::FinaliseSizesExt<'data>,
        resolutions: &Self::SymbolResolutions,
        group_layouts: &[Self::GroupLayout<'data>],
    ) -> Result<Self::LayoutExt<'data>> {
        let mut layout_ext = LayoutExt::default();

        let imported_symbols = finalise_sizes_ext
            .imported_symbols
            .iter()
            .map(|&symbol_id| {
                let resolution = resolutions
                    .get(symbol_id)
                    .with_context(|| "missing resolution for a stub library symbol".to_string())?;

                Ok(ImportedSymbolWithResolution {
                    symbol_id,
                    got_address: resolution.format_specific.got_address,
                    plt_address: resolution.format_specific.plt_address,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        // Tiebreak by both `got_address` and `symbol_id` for imports that don't have a GOT entry.
        layout_ext.imported_symbols = imported_symbols
            .into_iter()
            .sorted_by_key(|symbol| (symbol.got_address, symbol.symbol_id))
            .collect();
        layout_ext.init_function_addresses = finalise_sizes_ext
            .init_functions
            .iter()
            .map(|&symbol_id| {
                resolutions
                    .get(symbol_id)
                    .map(|resolution| resolution.raw_value)
                    .ok_or_else(|| {
                        error!("missing resolution for Mach-O initializer {symbol_id:?}")
                    })
            })
            .collect::<Result<Vec<_>>>()?;

        let mut fixups = Vec::with_capacity(finalise_sizes_ext.pending_fixups.len());

        for (ordinal, import) in layout_ext.imported_symbols.iter().enumerate() {
            if let Some(got_address) = import.got_address {
                fixups.push(Fixup {
                    ordinal: ordinal as u64,
                    fixup_address: got_address.get(),
                    inline_addend: 0,
                });
            }
        }

        for pending in finalise_sizes_ext.pending_fixups {
            let group = &group_layouts[pending.file_id.group()];
            let layout::FileLayout::Object(object) = &group.files[pending.file_id.file()] else {
                bail!("Fixup location belongs to a non-object input");
            };

            let section_address = object.section_resolutions[pending.section_index.0]
                .address()
                .context("Invalid section address for fixup")?;
            let fixup_address = section_address
                .checked_add(pending.offset_in_section)
                .context("Invalid fixup address")?;
            let (ordinal, inline_addend) = if let Ok(inline_addend) = u8::try_from(pending.addend) {
                let ordinal = layout_ext
                    .imported_symbols
                    .iter()
                    .position(|import| import.symbol_id == pending.symbol_id);
                (ordinal, inline_addend)
            } else {
                let ordinal = finalise_sizes_ext
                    .imports_with_addend
                    .binary_search_by_key(&(pending.symbol_id, pending.addend), |import| {
                        (import.symbol_id, i64::from(import.addend))
                    })
                    .ok()
                    .map(|index| layout_ext.imported_symbols.len() + index);
                (ordinal, 0)
            };

            fixups.push(Fixup {
                ordinal: ordinal.context("Invalid import ordinal for fixup")? as u64,
                fixup_address,
                inline_addend,
            });
        }

        layout_ext.imports_with_addend = finalise_sizes_ext.imports_with_addend;

        fixups.sort_unstable_by_key(|fixup| fixup.fixup_address);
        layout_ext.fixups = fixups;
        Ok(layout_ext)
    }

    fn load_exception_frame_data<'data, 'scope, A: platform::Arch<Platform = Self>>(
        _object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
        _eh_frame_section_index: object::SectionIndex,
        _resources: &'scope elyld_layout::GraphResources<'data, '_, Self>,
        _queue: &mut elyld_layout::LocalWorkQueue<Self>,
        _scope: &rayon::Scope<'scope>,
    ) -> Result {
        todo!()
    }

    fn process_init_func_section<'data, 'scope, A: platform::Arch<Platform = Self>>(
        object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        common: &mut elyld_layout::CommonGroupState<'data, Self>,
        section_index: object::SectionIndex,
        resources: &'scope elyld_layout::GraphResources<'data, '_, Self>,
        queue: &mut elyld_layout::LocalWorkQueue<Self>,
        scope: &rayon::Scope<'scope>,
    ) -> Result {
        let header = object.object.section(section_index)?;
        ensure!(
            header.flags.get(LE).typ() == macho::S_MOD_INIT_FUNC_POINTERS,
            "Mach-O __mod_init_func section has an unexpected section type"
        );

        for rel in object
            .relocations(section_index)?
            .relocations
            .iter()
            .sorted_unstable_by_key(|rel| rel.info(LE).r_address)
        {
            let info = rel.info(LE);
            ensure!(
                info.r_extern
                    && !info.r_pcrel
                    && info.r_length == 3
                    && info.r_type == macho::ARM64_RELOC_UNSIGNED,
                "unsupported Mach-O initializer relocation"
            );
            object.format_specific.init_functions.push(
                object
                    .symbol_id_range
                    .input_to_id(object::SymbolIndex(info.r_symbolnum as usize)),
            );
            process_relocation::<A>(object, common, rel, section_index, resources, queue, scope)?;
        }

        Ok(())
    }

    fn non_empty_section_loaded<'data, 'scope, A: platform::Arch<Platform = Self>>(
        _object: &mut elyld_layout::ObjectLayoutState<'data, Self>,
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
        _queue: &mut elyld_layout::LocalWorkQueue<Self>,
        _unloaded: elyld_layout::resolution::UnloadedSection,
        _resources: &'scope elyld_layout::GraphResources<'data, 'scope, Self>,
        _scope: &rayon::Scope<'scope>,
    ) -> Result {
        Ok(())
    }

    fn new_epilogue_layout<'data>(
        _args: &Self::Args,
        _output_kind: elyld_platform::OutputKind,
        _dynamic_symbol_definitions: &mut [elyld_layout::DynamicSymbolDefinition<'data, Self>],
        group_states: &[layout::GroupState<'data, Self>],
    ) -> Self::EpilogueLayoutExt {
        verbose_timing_phase!("Gather imported symbol IDs");

        let imported_symbols = group_states
            .iter()
            .flat_map(|group| {
                group.files.iter().flat_map(|file| match file {
                    layout::FileLayoutState::StubLibrary(file) => {
                        file.format_specific.imported_symbols.as_slice()
                    }
                    layout::FileLayoutState::Dynamic(file) => {
                        file.format_specific.imported_symbols.as_slice()
                    }
                    _ => &[],
                })
            })
            .copied()
            .collect();

        EpilogueLayoutExt { imported_symbols }
    }

    fn apply_non_addressable_indexes_epilogue(
        _counts: &mut Self::NonAddressableCounts,
        _state: &mut Self::EpilogueLayoutExt,
    ) {
    }

    fn apply_non_addressable_indexes<'data, 'groups>(
        _symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
        _counts: &Self::NonAddressableCounts,
        _mem_sizes_iter: impl Iterator<
            Item = &'groups mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        >,
    ) {
    }

    fn finalise_sizes_epilogue<'data>(
        state: &mut Self::EpilogueLayoutExt,
        mem_sizes: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        dynamic_symbol_definitions: &[elyld_layout::DynamicSymbolDefinition<'data, Self>],
        format_specific: &Self::FinaliseSizesExt<'data>,
        symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
    ) {
        let mut fixup_table_size = CHAINED_FIXUP_TABLE_BASE_SIZE;

        // The whole table uses the same import format.
        let import_size = if format_specific.imports_with_addend.is_empty() {
            CHAINED_FIXUP_IMPORT_SIZE
        } else {
            CHAINED_FIXUP_IMPORT_ADDEND_SIZE
        };
        fixup_table_size += format_specific.imports_with_addend.len() as u64 * import_size;

        fixup_table_size += state
            .imported_symbols
            .iter()
            .map(|&s| import_size + symbol_db.symbol_name(s).unwrap().bytes().len() as u64 + 1)
            .sum::<u64>();

        // TODO: Since we currently only support one page per segment, this is fine as a cap. But
        // once we support multiple pages, we should figure out how to find exactly how many
        // `page_start`s were emitted.
        fixup_table_size += CHAINED_FIXUP_PAGE_START_SIZE * MAX_SEGMENT_COUNT as u64;

        mem_sizes.increment(
            part_id::CHAINED_FIXUP_TABLE,
            alignment::USIZE.align_up(fixup_table_size),
        );

        let _ = dynamic_symbol_definitions;

        mem_sizes.increment(
            part_id::INIT_OFFSETS,
            format_specific.init_functions.len() as u64 * INIT_OFFSET_ENTRY_SIZE,
        );
    }

    fn finalise_sizes_all<'data>(
        _mem_sizes: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
    ) {
    }

    fn finalise_layout_epilogue<'data>(
        _epilogue_state: &mut Self::EpilogueLayoutExt,
        memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
        format_specific: &Self::FinaliseSizesExt<'data>,
        _dynsym_start_index: u32,
        _dynamic_symbol_defs: &[elyld_layout::DynamicSymbolDefinition<Self>],
    ) -> Result {
        memory_offsets.increment(
            part_id::INIT_OFFSETS,
            format_specific.init_functions.len() as u64 * INIT_OFFSET_ENTRY_SIZE,
        );
        Ok(())
    }

    fn is_symbol_non_interposable<'data>(
        _object: &Self::File<'data>,
        _args: &Self::Args,
        _sym: &Self::SymtabEntry,
        _output_kind: elyld_platform::OutputKind,
        _export_list: Option<&elyld_scripts::export_list::ExportList>,
        _lib_name: &[u8],
        _archive_semantics: bool,
        _is_undefined: bool,
    ) -> bool {
        // TODO
        true
    }

    fn allocate_header_sizes<'data>(
        prelude: &mut elyld_layout::PreludeLayoutState<'data, Self>,
        sizes: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        header_info: &elyld_layout::HeaderInfo,
        program_segments: &ProgramSegments<Self::ProgramSegmentDef>,
        output_sections: &elyld_layout::output_section_id::OutputSections<Self>,
        resources: &layout::FinaliseSizesResources<'data, '_, Self>,
        args: &Self::Args,
    ) {
        sizes.increment(
            elyld_layout::part_id::FILE_HEADER,
            size_of::<FileHeader>() as u64,
        );

        let mut allocate_load_cmd = |command_size| {
            sizes.increment(part_id::LOAD_COMMANDS, command_size as u64);
            prelude.format_specific.load_command_count += 1;
        };

        // Separately emitted __PAGEZERO.
        allocate_load_cmd(size_of::<SegmentCommand>());

        for &segment_id in &header_info.active_segment_ids {
            let segment = program_segments.segment_def(segment_id);
            allocate_load_cmd(
                size_of::<SegmentCommand>()
                    + size_of::<SectionEntry>()
                        * count_sections_for_segment(output_sections, *segment),
            );
        }

        if resources.symbol_db.output_kind.is_executable() {
            allocate_load_cmd(size_of::<EntryPointCommand>());
        }
        allocate_load_cmd(
            (size_of::<DylinkerCommand>() + DYLINKER_PATH.len())
                .next_multiple_of(MACHO_COMMAND_ALIGNMENT),
        );

        prelude.format_specific.imported_library_file_ids =
            resources.format_specific.imported_libraries.clone();

        prelude.format_specific.load_dylib_command_sizes = prelude
            .format_specific
            .imported_library_file_ids
            .iter()
            .map(|&file_id| load_dylib_command_size(install_name(file_id, resources.symbol_db)))
            .collect();
        let load_dylib_command_sizes = prelude.format_specific.load_dylib_command_sizes.clone();
        for command_size in load_dylib_command_sizes {
            allocate_load_cmd(command_size);
        }

        allocate_load_cmd(size_of::<DyldChainedFixupsCommand>());
        if resources.symbol_db.output_kind.needs_dynsym() {
            allocate_load_cmd(size_of::<object::macho::LinkeditDataCommand<Endianness>>());
        }
        allocate_load_cmd(size_of::<SymtabCommand>());
        allocate_load_cmd(size_of::<CodeSignatureCommand>());
        allocate_load_cmd(size_of::<UuidCommand>());
        if args.platform_version.is_some() {
            allocate_load_cmd(size_of::<BuildVersionCommand>());
        }
    }

    fn new_stub_library_layout_state_ext<'data>(
        _stub: &resolution::ResolvedStubLibrary<'data>,
        args: &Self::Args,
    ) -> Self::StubLibraryLayoutStateExt {
        DynamicLayoutStateExt::new(args)
    }

    fn new_dynamic_layout_state_ext<'data>(
        _file: &Self::ResolvedDynamic<'data>,
        args: &Self::Args,
    ) -> Self::DynamicLayoutStateExt<'data> {
        DynamicLayoutStateExt::new(args)
    }

    fn load_stub_library_symbol<'data>(
        state: &mut StubLibraryLayoutState<Self>,
        symbol_id: SymbolId,
    ) -> Result {
        state.format_specific.loaded = true;
        state.format_specific.imported_symbols.push(symbol_id);

        Ok(())
    }

    fn finalise_sizes_for_symbol<'data>(
        _common: &mut elyld_layout::CommonGroupState<'data, Self>,
        _symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
        _symbol_id: elyld_layout::symbol_db::SymbolId,
        _flags: elyld_platform::value_flags::ValueFlags,
    ) -> Result {
        Ok(())
    }

    fn allocate_resolution(
        flags: elyld_platform::value_flags::ValueFlags,
        mem_sizes: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _output_kind: elyld_platform::OutputKind,
        _args: &Self::Args,
    ) {
        if flags.is_dynamic() && flags.needs_plt() {
            mem_sizes.increment(part_id::PLT_GOT, PLT_ENTRY_SIZE);
        }
        if flags.is_dynamic() && flags.needs_got() {
            mem_sizes.increment(part_id::GOT, GOT_ENTRY_SIZE);
        }
    }

    fn allocate_object_symtab_space<'data>(
        state: &elyld_layout::ObjectLayoutState<'data, Self>,
        common: &mut elyld_layout::CommonGroupState<'data, Self>,
        symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Self>,
        per_symbol_flags: &elyld_platform::value_flags::AtomicPerSymbolFlags,
    ) -> Result {
        let mut num_globals = 0;
        let mut strings_size = 0;
        for ((sym_index, sym), flags) in state
            .object
            .enumerate_symbols()
            .zip(per_symbol_flags.range(state.symbol_id_range))
        {
            let symbol_id = state.symbol_id_range.input_to_id(sym_index);
            if let Some(info) = SymbolCopyInfo::new(
                state.object,
                sym_index,
                sym,
                symbol_id,
                symbol_db,
                flags.get(),
                &state.sections,
            ) {
                num_globals += 1;
                strings_size += info.name.len() + 1;
            }
        }
        let entry_size = size_of::<SymtabEntry>() as u64;
        common.allocate(part_id::SYMTAB_GLOBAL, num_globals * entry_size);
        common.allocate(part_id::STRTAB, strings_size as u64);

        Ok(())
    }

    fn allocate_internal_symbol(
        _symbol_id: elyld_layout::symbol_db::SymbolId,
        _def_info: &elyld_layout::parsing::InternalSymDefInfo<Self>,
        _sizes: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _symbol_db: &elyld_layout::symbol_db::SymbolDb<Self>,
        _format_specific: &mut Self::CommonGroupStateExt,
    ) -> Result {
        todo!()
    }

    fn allocate_prelude(
        common: &mut elyld_layout::CommonGroupState<Self>,
        symbol_db: &elyld_layout::symbol_db::SymbolDb<Self>,
    ) {
        // Allocate one extra character as n_strx == 0 is treated as unnamed.
        common.allocate(part_id::STRTAB, 1);
        common.allocate(
            part_id::CODE_SIGNATURE,
            CS_HEADERS_SIZE + code_signature_padded_identifier_size(symbol_db.args),
        );
    }

    fn finalise_prelude_layout<'data>(
        prelude: &elyld_layout::PreludeLayoutState<Self>,
        _memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _resources: &elyld_layout::FinaliseLayoutResources<'_, 'data, Self>,
    ) -> Result<Self::PreludeLayoutExt> {
        Ok(prelude.format_specific.clone())
    }

    fn create_resolution(
        flags: elyld_platform::value_flags::ValueFlags,
        raw_value: u64,
        dynamic_symbol_index: Option<std::num::NonZeroU32>,
        memory_offsets: &mut elyld_layout::output_section_part_map::OutputSectionPartMap<u64>,
        _args: &<Self as elyld_platform::Platform>::Args,
        _output_kind: elyld_platform::OutputKind,
    ) -> elyld_layout::Resolution<Self> {
        let mut resolution: Resolution<MachO> = Resolution {
            raw_value,
            dynamic_symbol_index,
            format_specific: ResolutionExt {
                got_address: None,
                plt_address: None,
            },
            flags,
        };

        if flags.needs_plt() {
            let plt_address = allocate_plt(memory_offsets);
            resolution.raw_value = plt_address.get();
            resolution.format_specific.plt_address = Some(plt_address);
            resolution.format_specific.got_address = Some(allocate_got(memory_offsets));
        } else if flags.needs_got() {
            let got_address = allocate_got(memory_offsets);
            resolution.raw_value = got_address.get();
            resolution.format_specific.got_address = Some(got_address);
        }

        resolution
    }

    fn raw_symbol_name<'data>(
        name_bytes: &'data [u8],
        _verneed_table: &Self::VerneedTable<'data>,
        _symbol_index: object::SymbolIndex,
    ) -> Self::RawSymbolName<'data> {
        RawSymbolName { name: name_bytes }
    }

    fn default_layout_rules(
        _args: &Self::Args,
    ) -> Vec<elyld_layout::layout_rules::SectionRule<'static>> {
        DEFAULT_SECTION_RULES.to_vec()
    }

    fn build_output_order_and_program_segments<'data>(
        custom: &Self::CustomSectionIds,
        output_kind: OutputKind,
        output_sections: &Self::OutputSections<'data>,
        secondary: &elyld_platform::output_section_map::OutputSectionMap<
            Vec<elyld_layout::output_section_id::OutputSectionId>,
        >,
        _location_counters: &[Self::LocationCounter<'data>],
    ) -> (
        Self::OutputOrder<'data>,
        elyld_platform::program_segments::ProgramSegments<Self::ProgramSegmentDef>,
    ) {
        // TODO: Order sections within each segment according to Mach-O conventions.
        let arbitrary_segments: Vec<SegmentName> = output_sections
            .ids_with_info()
            .filter_map(|(_, info)| match info.kind {
                SectionKind::Primary(identity) => identity.format_specific(),
                SectionKind::Secondary(_) => None,
            })
            .filter(|name| {
                !matches!(
                    *name,
                    SegmentName::PAGEZERO
                        | SegmentName::TEXT
                        | SegmentName::DATA_CONST
                        | SegmentName::DATA
                        | SegmentName::LINKEDIT
                )
            })
            .unique()
            .collect();

        let segment_defs = [
            SegmentName::TEXT,
            SegmentName::DATA_CONST,
            SegmentName::DATA,
        ]
        .into_iter()
        .chain(arbitrary_segments.iter().copied())
        .chain([SegmentName::LINKEDIT])
        .map(ProgramSegmentDef::new)
        .collect();

        let mut builder = OutputOrderBuilder::<Self>::new(
            segment_defs,
            output_kind,
            output_sections,
            secondary,
            false,
            &[],
        );

        // File header and all load commands.
        builder.add_section(elyld_layout::output_section_id::FILE_HEADER);
        builder.add_section(output_section_id::LOAD_COMMANDS);

        // Content of the sections (e.g. __text, __data).
        add_sections_in_segment(
            &mut builder,
            output_sections,
            &custom.exec,
            SegmentName::TEXT,
        );
        builder.add_section(output_section_id::INIT_OFFSETS);

        builder.add_section(output_section_id::PLT_GOT);
        add_sections_in_segment(&mut builder, output_sections, &custom.ro, SegmentName::TEXT);
        builder.add_section(output_section_id::GOT);

        for segment in [SegmentName::DATA_CONST, SegmentName::DATA] {
            add_sections_in_segment(&mut builder, output_sections, &custom.exec, segment);
            add_sections_in_segment(&mut builder, output_sections, &custom.ro, segment);
            add_sections_in_segment(&mut builder, output_sections, &custom.data, segment);
            if segment == SegmentName::DATA {
                add_sections_in_segment(&mut builder, output_sections, &custom.tdata, segment);
                add_sections_in_segment(&mut builder, output_sections, &custom.tbss, segment);
                builder.add_section(output_section_id::COMMON);
            }
            add_sections_in_segment(&mut builder, output_sections, &custom.bss, segment);
        }

        // Arbitrary segment sections are added in first-seen order.
        for segment in arbitrary_segments {
            for (section_id, info) in output_sections.ids_with_info() {
                if matches!(info.kind, SectionKind::Primary(identity) if identity.format_specific() == Some(segment))
                {
                    builder.add_section(section_id);
                }
            }
        }

        // The rest (e.g. symbol table, string table).
        builder.add_section(output_section_id::CHAINED_FIXUP_TABLE);
        for &section_id in LINKEDIT_TAIL {
            builder.add_section(section_id);
        }

        builder.build()
    }

    fn align_load_segment_start(
        _segment_def: ProgramSegmentDef,
        segment_alignment: Alignment,
        file_offset: &mut usize,
        mem_offset: &mut u64,
    ) {
        *file_offset = segment_alignment.align_up(*file_offset as u64) as usize;
        *mem_offset = segment_alignment.align_up(*mem_offset);
    }

    fn default_symtab_entry() -> Self::SymtabEntry {
        Self::SymtabEntry {
            n_strx: Default::default(),
            n_type: Default::default(),
            n_sect: Default::default(),
            n_desc: Default::default(),
            n_value: Default::default(),
        }
    }

    fn is_allowed_in_archive(kind: elyld_platform::FileKind) -> bool {
        kind == elyld_platform::FileKind::MachOObject
    }

    fn section_identity<'data>(
        name: SectionName<'data>,
        section: &Self::SectionHeader,
    ) -> SectionIdentity<'data, Self> {
        SectionIdentity::new(name, Some(SegmentName::from_bytes(section.segment_name())))
    }

    fn fmt_section_identity(
        section_name: SectionName<'_>,
        segment_name: &Self::SectionIdentityExt,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match segment_name {
            Some(segment_name) => write!(f, "{segment_name},{section_name}"),
            None => write!(f, "{section_name}"),
        }
    }

    fn finalise_output_section_alignments(
        sizes: &OutputSectionPartMap<u64>,
        output_sections: &mut elyld_layout::output_section_id::OutputSections<'_, Self>,
    ) {
        let tlv_sections = output_sections
            .ids_with_info()
            .filter_map(|(section_id, info)| info.section_attributes.is_tls().then_some(section_id))
            .collect_vec();

        let tlv_descriptors = output_sections
            .ids_with_info()
            .filter_map(|(section_id, info)| {
                (info.section_attributes.ty() == S_THREAD_LOCAL_VARIABLES).then_some(section_id)
            })
            .collect_vec();

        let max_align = tlv_sections
            .iter()
            .map(|&section_id| {
                elyld_layout::output_section_part_map::max_alignment(
                    sizes,
                    section_id.part_id_range::<MachO>(),
                    output_sections,
                )
            })
            .max();

        if let Some(max_align) = max_align {
            for section_id in tlv_sections {
                output_sections.bump_min_alignment(section_id, max_align);
            }
        }

        for section_id in tlv_descriptors {
            output_sections.bump_min_alignment(section_id, alignment::USIZE);
        }
    }
}

/// Generated, single-part sections with no addressable symbols. This suffix must end the file,
/// with the code signature last, so it can be laid out again without changing symbol addresses.
const LINKEDIT_TAIL: &[OutputSectionId] = &[EXPORTS_TRIE, SYMTAB_GLOBAL, STRTAB, CODE_SIGNATURE];

/// Place the metadata tail after resolving symbols. These generated tables follow all input
/// sections and contain no addressable symbols, so growing them does not affect symbol values.
/// Keep their file and memory layouts in sync with `__LINKEDIT`'s file-to-memory mapping.
fn layout_linkedit_tail(
    sections: &mut OutputSectionMap<OutputRecordLayout>,
    parts: &mut OutputSectionPartMap<OutputRecordLayout>,
    exports_size: usize,
    signature_header_size: usize,
) {
    let start = *sections.get(LINKEDIT_TAIL[0]);
    let mut cursor = start.file_offset;
    debug_assert_eq!(LINKEDIT_TAIL.last(), Some(&CODE_SIGNATURE));

    for &section_id in LINKEDIT_TAIL {
        let part_range = section_id.part_id_range::<MachO>();
        debug_assert_eq!(part_range.end.as_usize() - part_range.start.as_usize(), 1);
        let section = sections.get_mut(section_id);
        let file_offset = section.alignment.align_up_usize(cursor);

        let file_size = match section_id {
            EXPORTS_TRIE => exports_size,
            CODE_SIGNATURE => {
                signature_header_size + file_offset.div_ceil(CS_BLOCK_SIZE) * CS_HASH_SIZE as usize
            }
            _ => section.file_size,
        };

        let offset_in_tail = (file_offset - start.file_offset) as u64;
        section.file_offset = file_offset;
        section.mem_offset = start.mem_offset + offset_in_tail;
        section.lma_offset = start.lma_offset + offset_in_tail;
        section.file_size = file_size;
        section.mem_size = file_size as u64;
        *parts.get_mut(section_id.base_part_id::<MachO>()) = *section;
        cursor = section.file_end();
    }
}

fn prepare_exports_trie(
    layout: &elyld_layout::Layout<'_, MachO>,
) -> Result<elyld_util::trie::PreparedTrie> {
    if !layout.symbol_db.output_kind.needs_dynsym() {
        return Ok(elyld_util::trie::PreparedTrie::default());
    }

    let image_base = layout
        .segment_layouts
        .segments
        .iter()
        .find(|segment| layout.program_segments.segment_def(segment.id).name == SegmentName::TEXT)
        .context("Missing Mach-O __TEXT segment")?
        .sizes
        .mem_offset;

    let terminals = layout
        .dynamic_symbol_definitions
        .iter()
        .map(|symbol| {
            let resolution = layout
                .symbol_resolutions
                .get(symbol.symbol_id)
                .with_context(|| {
                    format!(
                        "Missing resolution for exported symbol `{}`",
                        String::from_utf8_lossy(symbol.name)
                    )
                })?;

            let (address, mut flags) = if resolution.is_absolute() {
                (
                    resolution.raw_value,
                    object::macho::EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE.into(),
                )
            } else {
                let is_thread_local = layout
                    .symbol_db
                    .output_section_id(symbol.symbol_id)
                    .map(|id| layout.output_sections.primary_output_section(id))
                    .is_some_and(|id| {
                        layout.output_sections.section_flags(id).typ() == S_THREAD_LOCAL_VARIABLES
                    });

                let kind = if is_thread_local {
                    object::macho::EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL
                } else {
                    object::macho::EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                };

                (
                    resolution
                        .raw_value
                        .checked_sub(image_base)
                        .with_context(|| {
                            format!(
                                "Exported symbol `{}` is before the Mach-O image base",
                                String::from_utf8_lossy(symbol.name)
                            )
                        })?,
                    kind.into(),
                )
            };

            if exported_symbol_is_weak(layout, symbol.symbol_id)? {
                flags |= object::macho::EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
            }

            Ok(elyld_util::trie::Terminal {
                target: elyld_util::trie::Target::Regular { address },
                flags,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let trie = elyld_util::trie::Trie::new(
        layout
            .dynamic_symbol_definitions
            .iter()
            .map(|symbol| symbol.name),
    );

    Ok(trie.prepare(terminals))
}

fn collect_imports_with_addend(
    pending_fixups: &[crate::types::PendingFixup],
    symbol_db: &elyld_layout::symbol_db::SymbolDb<'_, MachO>,
) -> Result<Vec<ImportWithAddend>> {
    let mut imports = pending_fixups
        .iter()
        .filter(|fixup| u8::try_from(fixup.addend).is_err())
        .map(|fixup| {
            // TODO: Support DYLD_CHAINED_IMPORT_ADDEND64.
            let addend = i32::try_from(fixup.addend).with_context(|| {
                format!(
                    "Bind addend {:#x} for symbol `{}` doesn't fit in 32 bits",
                    fixup.addend,
                    symbol_db.symbol_name_for_display(fixup.symbol_id)
                )
            })?;
            Ok(ImportWithAddend {
                symbol_id: fixup.symbol_id,
                addend,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    imports.sort_unstable();
    imports.dedup();
    Ok(imports)
}

fn exported_symbol_is_weak(
    layout: &elyld_layout::Layout<'_, MachO>,
    symbol_id: SymbolId,
) -> Result<bool> {
    let file_id = layout.symbol_db.file_id_for_symbol(symbol_id);
    let elyld_layout::FileLayout::Object(object) = layout.file_layout(file_id) else {
        return Ok(false);
    };
    let symbol_index = object.symbol_id_range.id_to_input(symbol_id);
    Ok(object.object.symbol(symbol_index)?.is_weak())
}
