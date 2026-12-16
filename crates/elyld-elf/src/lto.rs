use crate::linker_plugins::LinkerPlugin;
use crate::{Elf, ElfClass};
use elyld_args::elf::ElfArgs;
use elyld_error::error::Result;
use elyld_layout::grouping::{LtoInput, UnsequencedLtoInput};
use elyld_layout::layout_rules::LayoutRulesBuilder;
use elyld_layout::output_section_id::OutputSections;
use elyld_layout::resolution::{ResolutionResources, Resolver};
use elyld_layout::symbol_db::{LoadedInputs, SymbolDb, SymbolId};
use elyld_platform::FileKind;
use elyld_platform::value_flags::PerSymbolFlags;
use elyld_util::arena::Herd;
use rayon::Scope;

pub enum LtoBackend<'data> {
    Plugin(LinkerPlugin<'data>),
    #[cfg(feature = "llvm-lto")]
    Llvm {
        llvm: crate::llvm_lto::LlvmLto<'data>,
        #[cfg(all(feature = "plugins", unix))]
        fallback_plugin: Option<LinkerPlugin<'data>>,
    },
}

impl<'data> LtoBackend<'data> {
    pub(crate) fn from_args<C: ElfClass>(
        args: &'data ElfArgs,
        herd: &'data Herd,
    ) -> Result<Option<Self>> {
        if args.plugin_path.is_some() {
            return Ok(LinkerPlugin::from_args::<C>(args, herd)?.map(Self::Plugin));
        }

        #[cfg(feature = "llvm-lto")]
        {
            let llvm = crate::llvm_lto::LlvmLto::for_elf(args, herd)?;
            #[cfg(all(feature = "plugins", unix))]
            let fallback_plugin = LinkerPlugin::from_args::<C>(args, herd)?;
            Ok(Some(Self::Llvm {
                llvm,
                #[cfg(all(feature = "plugins", unix))]
                fallback_plugin,
            }))
        }

        #[cfg(not(feature = "llvm-lto"))]
        Ok(LinkerPlugin::from_args::<C>(args, herd)?.map(Self::Plugin))
    }

    pub(crate) fn is_initialised(&self) -> bool {
        match self {
            Self::Plugin(plugin) => plugin.is_initialised(),
            #[cfg(all(feature = "llvm-lto", feature = "plugins", unix))]
            Self::Llvm {
                llvm,
                fallback_plugin,
            } => {
                llvm.is_initialised()
                    || fallback_plugin
                        .as_ref()
                        .is_some_and(LinkerPlugin::is_initialised)
            }
            #[cfg(all(feature = "llvm-lto", not(all(feature = "plugins", unix))))]
            Self::Llvm { llvm } => llvm.is_initialised(),
        }
    }

    pub(crate) fn claimed_gcc_ir(&self) -> bool {
        match self {
            Self::Plugin(plugin) => plugin.claimed_gcc_ir(),
            #[cfg(all(feature = "llvm-lto", feature = "plugins", unix))]
            Self::Llvm {
                fallback_plugin, ..
            } => fallback_plugin
                .as_ref()
                .is_some_and(LinkerPlugin::claimed_gcc_ir),
            #[cfg(all(feature = "llvm-lto", not(all(feature = "plugins", unix))))]
            Self::Llvm { .. } => false,
        }
    }

    pub(crate) fn process_input(
        &mut self,
        input_ref: elyld_args::InputRef<'data>,
        file: &std::fs::File,
        kind: FileKind,
    ) -> Result<Option<UnsequencedLtoInput<'data>>> {
        match self {
            Self::Plugin(plugin) => Ok(plugin
                .process_input(input_ref, file, kind)?
                .map(|info| info.into_unsequenced())),
            #[cfg(feature = "llvm-lto")]
            Self::Llvm {
                llvm,
                #[cfg(all(feature = "plugins", unix))]
                fallback_plugin,
            } => {
                if kind == FileKind::LlvmIr {
                    return llvm.process_input(input_ref, kind).map(Some);
                }
                #[cfg(all(feature = "plugins", unix))]
                if let Some(plugin) = fallback_plugin.take() {
                    *self = Self::Plugin(plugin);
                    return self.process_input(input_ref, file, kind);
                }
                elyld_error::bail!(
                    "Input file {input_ref} contains {kind}, which requires a linker plugin"
                );
            }
        }
    }

    #[cfg_attr(not(feature = "llvm-lto"), allow(clippy::needless_pass_by_ref_mut))]
    pub(crate) fn lto_codegen<C: ElfClass>(
        &mut self,
        symbol_db: &mut SymbolDb<'data, Elf<C>>,
        resolver: &mut Resolver<'data, Elf<C>>,
        per_symbol_flags: &mut PerSymbolFlags,
    ) -> Result<Option<Vec<elyld_args::Input>>> {
        match self {
            Self::Plugin(plugin) => plugin.lto_codegen(symbol_db, resolver, per_symbol_flags),
            #[cfg(feature = "llvm-lto")]
            Self::Llvm { llvm, .. } => llvm.lto_codegen(symbol_db, resolver, per_symbol_flags),
        }
    }

    pub(crate) fn integrate_lto_objects<C: ElfClass>(
        symbol_db: &mut SymbolDb<'data, Elf<C>>,
        resolver: &mut Resolver<'data, Elf<C>>,
        per_symbol_flags: &mut PerSymbolFlags,
        output_sections: &mut OutputSections<'data, Elf<C>>,
        layout_rules_builder: &mut LayoutRulesBuilder<'data>,
        plugin_loaded: LoadedInputs<'data, Elf<C>>,
    ) -> Result {
        integrate_lto_objects(
            symbol_db,
            resolver,
            per_symbol_flags,
            output_sections,
            layout_rules_builder,
            plugin_loaded,
        )
    }
}

#[cfg(any(all(feature = "plugins", unix), feature = "llvm-lto"))]
pub(crate) fn resolve_lto_symbols<'data, 'scope, C: ElfClass>(
    obj: &LtoInput<'data>,
    resources: &'scope ResolutionResources<'data, 'scope, Elf<C>>,
    definitions_out: &mut [SymbolId],
    scope: &Scope<'scope>,
) -> Result {
    use elyld_layout::grouping::SymbolKind;
    use elyld_layout::resolution::SymbolAttributes;
    use elyld_platform::{Platform as _, Visibility};

    obj.symbols
        .iter()
        .enumerate()
        .zip(definitions_out)
        .try_for_each(
            |((local_symbol_index, local_symbol), definition)| -> Result {
                if !local_symbol.is_definition() {
                    let mut name_info = Elf::<C>::parse_raw_symbol_name(local_symbol.name.bytes());
                    if let Some(version) = local_symbol.version {
                        name_info.version_name = Some(version);
                    }

                    let symbol_attributes = SymbolAttributes {
                        name_info,
                        is_local: false,
                        default_visibility: local_symbol.visibility == Visibility::Default,
                        is_weak: local_symbol.kind == Some(SymbolKind::WeakUndef),
                    };

                    elyld_layout::resolution::resolve_symbol(
                        obj.symbol_id_range.offset_to_id(local_symbol_index),
                        &symbol_attributes,
                        definition,
                        resources,
                        false,
                        obj.file_id,
                        scope,
                        true,
                    )?;
                }

                Ok(())
            },
        )
}

#[cfg(not(any(all(feature = "plugins", unix), feature = "llvm-lto")))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn resolve_lto_symbols<'data, 'scope, C: ElfClass>(
    _obj: &LtoInput<'data>,
    _resources: &'scope ResolutionResources<'data, 'scope, Elf<C>>,
    _definitions_out: &mut [SymbolId],
    _scope: &Scope<'scope>,
) -> Result {
    Ok(())
}

#[cfg(any(all(feature = "plugins", unix), feature = "llvm-lto"))]
pub(crate) fn integrate_lto_objects<'data, C: ElfClass>(
    symbol_db: &mut SymbolDb<'data, Elf<C>>,
    resolver: &mut Resolver<'data, Elf<C>>,
    per_symbol_flags: &mut PerSymbolFlags,
    output_sections: &mut OutputSections<'data, Elf<C>>,
    layout_rules_builder: &mut LayoutRulesBuilder<'data>,
    plugin_loaded: LoadedInputs<'data, Elf<C>>,
) -> Result {
    // Temporarily restore original (pre-wrap) name mappings so that definitions of wrapped
    // names in the LTO output are registered as alternatives of the original symbols rather
    // than of `__wrap_*`.
    symbol_db.restore_wrapped_symbol_names();

    symbol_db.add_inputs(
        per_symbol_flags,
        output_sections,
        layout_rules_builder,
        plugin_loaded,
    )?;

    // Re-apply --wrap overrides so that wrapped names now map to definitions from the LTO
    // output rather than the LTO input objects.
    symbol_db.apply_wrapped_symbol_overrides();

    resolver.resolve_symbols_and_select_archive_entries(symbol_db, per_symbol_flags)?;

    symbol_db.disable_lto_inputs();

    elyld_layout::symbol_db::resolve_alternative_symbol_definitions(
        symbol_db,
        per_symbol_flags,
        &resolver.resolved_groups,
    )?;

    symbol_db.compress_definition_chains();

    Ok(())
}

#[cfg(not(any(all(feature = "plugins", unix), feature = "llvm-lto")))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn integrate_lto_objects<'data, C: ElfClass>(
    _symbol_db: &mut SymbolDb<'data, Elf<C>>,
    _resolver: &mut Resolver<'data, Elf<C>>,
    _per_symbol_flags: &mut PerSymbolFlags,
    _output_sections: &mut OutputSections<'data, Elf<C>>,
    _layout_rules_builder: &mut LayoutRulesBuilder<'data>,
    _plugin_loaded: LoadedInputs<'data, Elf<C>>,
) -> Result {
    Ok(())
}

#[cfg(feature = "llvm-lto")]
pub(crate) fn has_loaded_lto_input<C: ElfClass>(
    resolved_groups: &[elyld_layout::resolution::ResolvedGroup<'_, Elf<C>>],
) -> bool {
    resolved_groups.iter().any(|group| {
        group
            .files
            .iter()
            .any(|file| matches!(file, elyld_layout::resolution::ResolvedFile::LtoInput(_)))
    })
}

#[cfg(feature = "llvm-lto")]
pub(crate) fn resolve_roots<'data, 'names, C: ElfClass>(
    symbol_db: &mut SymbolDb<'data, Elf<C>>,
    resolver: &mut Resolver<'data, Elf<C>>,
    flags: &mut PerSymbolFlags,
    names: impl IntoIterator<Item = &'names [u8]>,
) -> Result {
    use elyld_layout::grouping::SequencedInput;
    use elyld_layout::symbol::UnversionedSymbolName;

    let mut roots = Vec::new();
    for name in names {
        if let Some(id) = symbol_db.get_unversioned(&UnversionedSymbolName::prehashed(name)) {
            let selected = symbol_db.definition(id);
            if !selected.is_undefined()
                && matches!(
                    symbol_db.file(symbol_db.file_id_for_symbol(selected)),
                    SequencedInput::LtoInput(_)
                )
            {
                roots.push(selected);
            }
        }
    }

    if !roots.is_empty() {
        roots.sort_unstable();
        roots.dedup();

        resolver.resolve_extra_roots(symbol_db, flags, &roots)?;

        elyld_layout::symbol_db::resolve_alternative_symbol_definitions(
            symbol_db,
            flags,
            &resolver.resolved_groups,
        )?;
    }

    Ok(())
}

/// Marks any symbol referenced or redundantly defined (e.g. discarded COMDAT/weak) by a loaded
/// native `ResolvedFile::Object` as `HAS_NON_IR_REF` so LTO codegen preserves an out-of-line
/// definition when an earlier IR object wins resolution.
#[cfg(any(all(feature = "plugins", unix), feature = "llvm-lto"))]
pub(crate) fn mark_native_object_refs_as_non_ir<C: ElfClass>(
    symbol_db: &SymbolDb<'_, Elf<C>>,
    per_symbol_flags: &mut PerSymbolFlags,
    resolved_groups: &[elyld_layout::resolution::ResolvedGroup<'_, Elf<C>>],
) {
    use elyld_layout::resolution::ResolvedFile;
    use elyld_platform::value_flags::ValueFlags;
    use elyld_platform::{ObjectFile as _, Symbol as _};
    use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};

    let flags = per_symbol_flags.borrow_atomic();
    resolved_groups.par_iter().for_each(|group| {
        for file in &group.files {
            let ResolvedFile::Object(obj) = file else {
                continue;
            };
            for (symbol_id, symbol) in obj
                .common
                .symbol_id_range
                .into_iter()
                .zip(obj.common.object.symbols_iter())
            {
                if !symbol.is_local() {
                    let definition = symbol_db.definition(symbol_id);
                    if !definition.is_undefined() {
                        flags
                            .get_atomic(definition)
                            .fetch_or(ValueFlags::HAS_NON_IR_REF);
                    }
                }
            }
        }
    });
}

#[cfg(feature = "llvm-lto")]
pub(crate) fn prepare_symbols_for_lto<C: ElfClass>(
    symbol_db: &mut SymbolDb<'_, Elf<C>>,
    per_symbol_flags: &mut PerSymbolFlags,
    resolved_groups: &[elyld_layout::resolution::ResolvedGroup<'_, Elf<C>>],
) {
    use elyld_layout::grouping::{Group, SequencedInput};
    use elyld_layout::resolution::ResolvedFile;
    use elyld_layout::symbol::UnversionedSymbolName;
    use elyld_platform::value_flags::{FlagsForSymbol as _, ValueFlags};
    use elyld_platform::{Args as _, Visibility};

    // Hide symbols from excluded archives.
    let mut excluded = Vec::new();
    for group in resolved_groups {
        for file in &group.files {
            let ResolvedFile::LtoInput(file) = file else {
                continue;
            };
            let SequencedInput::LtoInput(object) = symbol_db.file(file.file_id) else {
                unreachable!();
            };
            if object.input_ref.has_archive_semantics()
                && !symbol_db
                    .args
                    .should_export_dynamic(object.input_ref.lib_name())
            {
                excluded.extend(object.symbols_iter().filter_map(|(id, symbol)| {
                    (symbol.is_definition() && symbol_db.is_canonical(id)).then_some(id)
                }));
            }
        }
    }
    for id in excluded {
        let file_id = symbol_db.file_id_for_symbol(id);
        let Group::LtoInputs(objects) = &mut symbol_db.groups[file_id.group()] else {
            unreachable!();
        };
        let object = &mut objects[file_id.file()];
        let index = object.symbol_id_range.id_to_offset(id);
        object.symbols[index].visibility = Visibility::Hidden;
    }

    mark_native_object_refs_as_non_ir(symbol_db, per_symbol_flags, resolved_groups);

    // Mark --wrap symbols as non-IR referenced.
    for name in symbol_db.args.symbol_names_to_wrap() {
        for lookup_name in [
            name.clone(),
            format!("__wrap_{name}"),
            format!("__real_{name}"),
        ] {
            if let Some(symbol_id) =
                symbol_db.get_unversioned(&UnversionedSymbolName::prehashed(lookup_name.as_bytes()))
            {
                per_symbol_flags.set_flag(symbol_id, ValueFlags::HAS_NON_IR_REF);
            }
        }
    }

    // Mark -init / -fini symbols as non-IR referenced.
    for name in [&symbol_db.args.init_symbol, &symbol_db.args.fini_symbol]
        .into_iter()
        .flatten()
    {
        if let Some(symbol_id) =
            symbol_db.get_unversioned(&UnversionedSymbolName::prehashed(name.as_bytes()))
        {
            per_symbol_flags.set_flag(symbol_db.definition(symbol_id), ValueFlags::HAS_NON_IR_REF);
        }
    }

    // Mark -u / --undefined forced symbols as non-IR referenced.
    for name in symbol_db.args.force_undefined_symbol_names() {
        if let Some(symbol_id) =
            symbol_db.get_unversioned(&UnversionedSymbolName::prehashed(name.as_bytes()))
        {
            let definition = symbol_db.definition(symbol_id);
            if !definition.is_undefined() {
                per_symbol_flags.set_flag(definition, ValueFlags::HAS_NON_IR_REF);
            }
        }
    }

    // Mark symbols exported dynamically.
    for group in resolved_groups {
        for file in &group.files {
            if let ResolvedFile::LtoInput(lto_input) = file {
                let Group::LtoInputs(files) = &symbol_db.groups[lto_input.file_id.group()] else {
                    unreachable!();
                };
                let file = &files[lto_input.file_id.file()];
                let Some(mode) = elyld_layout::export_symbols_mode(symbol_db, &file.input_ref)
                else {
                    continue;
                };
                for (symbol_id, symbol) in file.symbols_iter() {
                    if symbol.is_definition()
                        && elyld_layout::can_export_global_def(
                            symbol_db,
                            symbol.visibility,
                            symbol_id,
                            per_symbol_flags.flags_for_symbol(symbol_id),
                            mode,
                        )
                    {
                        per_symbol_flags.set_flag(symbol_id, ValueFlags::EXPORT_DYNAMIC);
                    }
                }
            }
        }
    }
}
