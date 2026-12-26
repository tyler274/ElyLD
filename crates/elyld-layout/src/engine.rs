//! Equality bounds that pin `Platform` associated engine types to this crate's concrete types.

use crate::grouping::{Group, SequencedLinkerScript};
use crate::layout_rules::LayoutRulesBuilder;
use crate::parsing::{InternalSymDefInfo, InternalSymbolsBuilder};
use crate::resolution::{
    LoadedMetrics, ResolutionResources, ResolvedDynamic, ResolvedObject, ResolvedStubLibrary,
    Resolver, UnloadedSection,
};
use crate::symbol_db::SymbolDb;
use crate::{
    CommonGroupState, DynamicLayoutState, DynamicSymbolDefinition, FinaliseLayoutResources,
    FinaliseSizesResources, GraphResources, GroupState, HeaderInfo, Layout, LocalWorkQueue,
    ObjectLayoutState, OutputRecordLayout, PreludeLayoutState, Resolution, ResolutionWriter,
    StubLibraryLayoutState, SymbolResolutions,
};
use elyld_platform::Platform;

pub trait EnginePlatform:
    for<'data> Platform<
        Layout<'data> = Layout<'data, Self>,
        GroupLayout<'data> = crate::GroupLayout<'data, Self>,
        SymbolDb<'data> = SymbolDb<'data, Self>,
        Resolver<'data> = Resolver<'data, Self>,
        ObjectLayoutState<'data> = ObjectLayoutState<'data, Self>,
        CommonGroupState<'data> = CommonGroupState<'data, Self>,
        GroupState<'data> = GroupState<'data, Self>,
        DynamicLayoutState<'data> = DynamicLayoutState<'data, Self>,
        PreludeLayoutState<'data> = PreludeLayoutState<'data, Self>,
        StubLibraryLayoutState<'data> = StubLibraryLayoutState<'data, Self>,
        DynamicSymbolDefinition<'data> = DynamicSymbolDefinition<'data, Self>,
        ResolvedObject<'data> = ResolvedObject<'data, Self>,
        ResolvedDynamic<'data> = ResolvedDynamic<'data, Self>,
        ResolvedStubLibrary<'data> = ResolvedStubLibrary<'data>,
        Group<'data> = Group<'data, Self>,
        SequencedLinkerScript<'data> = SequencedLinkerScript<'data, Self>,
        LayoutRulesBuilder<'data> = LayoutRulesBuilder<'data>,
        InternalSymbolsBuilder<'data> = InternalSymbolsBuilder<'data, Self>,
        InternalSymDefInfo<'data> = InternalSymDefInfo<'data, Self>,
        LtoInput<'data> = crate::grouping::LtoInput<'data>,
        OutputSections<'data> = crate::output_section_id::OutputSections<'data, Self>,
        OutputOrder<'data> = crate::output_section_id::OutputOrder<'data>,
        LocationCounter<'data> = crate::layout_rules::LocationCounter<'data>,
        SectionOutputInfo<'data> = crate::output_section_id::SectionOutputInfo<'data, Self>,
        LocalWorkQueue = LocalWorkQueue<Self>,
        OutputRecordLayout = OutputRecordLayout,
        SymbolResolutions = SymbolResolutions<Self>,
        LayoutSection = crate::Section,
        HeaderInfo = HeaderInfo,
        Resolution = Resolution<Self>,
        UnloadedSection = UnloadedSection,
        LoadedMetrics = LoadedMetrics,
        CustomSectionIds = crate::output_section_id::CustomSectionIds,
    >
{
    fn allocate_thunk_landing_pads<'data>(
        _blocks: &[crate::thunks::ThunkBlock],
        _groups: &mut [GroupState<'data, Self>],
        _sizes: &mut crate::output_section_part_map::OutputSectionPartMap<u64>,
        _symbols: &SymbolDb<'data, Self>,
        _flags: &elyld_platform::value_flags::PerSymbolFlags,
        _sections: &crate::output_section_id::OutputSections<'data, Self>,
        _format: &Self::FinaliseSizesExt<'data>,
    ) -> elyld_error::error::Result<crate::thunks::LandingPadPlan> {
        Ok(crate::thunks::LandingPadPlan::default())
    }

    /// Fold identical sections after GC and string merging. Returns true if any sections were
    /// folded.
    fn icf_sections<'data, A: elyld_platform::Arch<Platform = Self>>(
        _groups: &mut [GroupState<'data, Self>],
        _symbol_db: &SymbolDb<'data, Self>,
        _per_symbol_flags: &elyld_platform::value_flags::PerSymbolFlags,
        _output_sections: &crate::output_section_id::OutputSections<'data, Self>,
        _merged_strings: &elyld_platform::output_section_map::OutputSectionMap<
            crate::string_merging::MergedStringsSection<'data>,
        >,
        _thunk_layout_builder: Option<&crate::thunks::ThunkLayoutBuilder>,
    ) -> elyld_error::error::Result<bool> {
        Ok(false)
    }

    /// Claim LTO IR for a linker plugin. The default reports that no plugin was supplied.
    fn process_plugin_input<'data>(
        _plugin: &mut Self::LinkerPlugin<'data>,
        input_ref: elyld_args::InputRef<'data>,
        _file: &std::fs::File,
        kind: elyld_platform::FileKind,
    ) -> elyld_error::error::Result<Option<crate::grouping::UnsequencedLtoInput<'data>>> {
        elyld_error::bail!(
            "Input file {input_ref} contains {kind}, but linker plugin was not supplied"
        )
    }

    /// Run linker-plugin codegen after all symbols have been read. Returns `None` if LTO should be
    /// skipped, or the extra inputs the plugin produced (possibly empty).
    fn plugin_lto_codegen<'data>(
        _plugin: &mut Self::LinkerPlugin<'data>,
        _symbol_db: &mut crate::symbol_db::SymbolDb<'data, Self>,
        _resolver: &mut Resolver<'data, Self>,
        _per_symbol_flags: &mut elyld_platform::value_flags::PerSymbolFlags,
    ) -> elyld_error::error::Result<Option<Vec<elyld_args::Input>>> {
        Ok(None)
    }

    /// GCC LTO (WPA) still forces an incremental fallback. LLVM ThinLTO does not: plugin
    /// objects are restaged into `{output}.incr/plugin/` with stable paths.
    fn plugin_blocks_incremental(_plugin: &Self::LinkerPlugin<'_>) -> bool {
        false
    }

    /// Integrate objects produced by linker-plugin codegen after the driver has loaded them.
    fn plugin_integrate_lto_objects<'data>(
        _plugin: &mut Self::LinkerPlugin<'data>,
        _symbol_db: &mut crate::symbol_db::SymbolDb<'data, Self>,
        _resolver: &mut Resolver<'data, Self>,
        _per_symbol_flags: &mut elyld_platform::value_flags::PerSymbolFlags,
        _output_sections: &mut crate::output_section_id::OutputSections<'data, Self>,
        _layout_rules_builder: &mut LayoutRulesBuilder<'data>,
        _loaded: crate::symbol_db::LoadedInputs<'data, Self>,
    ) -> elyld_error::error::Result {
        Ok(())
    }
}

/// Convert concrete engine values to `Platform` GATs. Sound because every format's `Platform`
/// impl aliases these associated types to the types named here; rustc cannot be told that for
/// generic `P` without a dual-lifetime HRTB (issue 100013).
#[inline(always)]
pub fn platform_graph<'a, 'data, 'scope, P: Platform>(
    resources: &'a GraphResources<'data, 'scope, P>,
) -> &'a P::GraphResources<'data, 'scope> {
    // SAFETY: Every `Platform` impl aliases `P::GraphResources` to `GraphResources<P>`.
    unsafe { &*(std::ptr::from_ref(resources).cast()) }
}

#[inline(always)]
pub fn platform_finalise_layout<'a, 'scope, 'data, P: Platform>(
    resources: &'a FinaliseLayoutResources<'scope, 'data, P>,
) -> &'a P::FinaliseLayoutResources<'scope, 'data> {
    // SAFETY: Every `Platform` impl aliases `P::FinaliseLayoutResources` to
    // `FinaliseLayoutResources<P>`.
    unsafe { &*(std::ptr::from_ref(resources).cast()) }
}

#[inline(always)]
pub fn platform_finalise_sizes<'a, 'data, 'scope, P: Platform>(
    resources: &'a FinaliseSizesResources<'data, 'scope, P>,
) -> &'a P::FinaliseSizesResources<'data, 'scope> {
    // SAFETY: Every `Platform` impl aliases `P::FinaliseSizesResources` to
    // `FinaliseSizesResources<P>`.
    unsafe { &*(std::ptr::from_ref(resources).cast()) }
}

#[inline(always)]
pub fn platform_resolution_writer<'a, 'writer, 'out, P: Platform>(
    writer: &'a mut ResolutionWriter<'writer, 'out, P>,
) -> &'a mut P::ResolutionWriter<'writer, 'out> {
    // SAFETY: Every `Platform` impl aliases `P::ResolutionWriter` to `ResolutionWriter<P>`.
    unsafe { &mut *std::ptr::from_mut(writer).cast() }
}

#[cfg_attr(not(all(feature = "plugins", unix)), allow(dead_code))]
#[inline(always)]
pub fn platform_resolution<'a, 'data, 'scope, P: Platform>(
    resources: &'a ResolutionResources<'data, 'scope, P>,
) -> &'a P::ResolutionResources<'data, 'scope> {
    // SAFETY: Every `Platform` impl aliases `P::ResolutionResources` to `ResolutionResources<P>`.
    unsafe { &*(std::ptr::from_ref(resources).cast()) }
}

/// Dual-lifetime GAT equalities. Not folded into [`EnginePlatform`] because
/// `for<'scope, 'data: 'scope>` hits rustc issue 100013.
#[allow(dead_code)]
pub trait EngineScope<'data, 'scope>: EnginePlatform
where
    'data: 'scope,
    Self: Platform<
            GraphResources<'data, 'scope> = GraphResources<'data, 'scope, Self>,
            FinaliseLayoutResources<'scope, 'data> = FinaliseLayoutResources<'scope, 'data, Self>,
            FinaliseSizesResources<'data, 'scope> = FinaliseSizesResources<'data, 'scope, Self>,
            ResolutionResources<'data, 'scope> = ResolutionResources<'data, 'scope, Self>,
        >,
{
}

/// `ResolutionWriter` uses a different lifetime pair than [`EngineScope`].
#[allow(dead_code)]
pub trait EngineWriter<'writer, 'out>: EnginePlatform
where
    'out: 'writer,
    Self: Platform<ResolutionWriter<'writer, 'out> = ResolutionWriter<'writer, 'out, Self>>,
{
}

// Explicit impls live next to each format type (`Elf<C>`, `Wasm`, `MachO`). A blanket impl
// re-proves the associated-type equalities for every generic `P` and fails to unify.
