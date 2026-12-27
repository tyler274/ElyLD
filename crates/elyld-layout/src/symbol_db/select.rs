use super::db::{AtomicSymbolDb, SymbolBucket, SymbolDb};
use super::ids::SymbolId;
use crate::grouping::Group;
use crate::resolution::{ResolvedFile, ResolvedGroup};
use crate::{EnginePlatform, timing_phase, verbose_timing_phase};
use crossbeam_queue::SegQueue;
use elyld_error::bail;
use elyld_error::error::{Error, Result};
use elyld_platform::value_flags::{
    AtomicPerSymbolFlags, FlagsForSymbol, PerSymbolFlags, ValueFlags,
};
use elyld_platform::{Args, DynamicTagValues as _, FileId, ObjectFile, Symbol};
use hashbrown::{HashMap, HashSet};
use itertools::Itertools;
use rayon::iter::{IntoParallelRefMutIterator as _, ParallelIterator};
use std::mem::take;
use std::sync::OnceLock;

/// For each symbol that has multiple definitions, some of which may be weak, some strong, some
/// "common" symbols and some in archive entries that weren't loaded, resolve which version of the
/// symbol we're using. The symbol we select will be the first strongly defined symbol in a loaded
/// object, or if there are no strong definitions, then the first definition in a loaded object. If
/// a symbol definition is a common symbol, then the largest definition will be used.
pub fn resolve_alternative_symbol_definitions<'data, P: EnginePlatform>(
    symbol_db: &mut SymbolDb<'data, P>,
    per_symbol_flags: &mut PerSymbolFlags,
    resolved: &[ResolvedGroup<'data, P>],
) -> Result {
    timing_phase!("Resolve alternative symbol definitions");

    let mut buckets = take(&mut symbol_db.buckets);
    let atomic_symbol_db = symbol_db.borrow_atomic();
    let atomic_per_symbol_flags = per_symbol_flags.borrow_atomic();
    let error_queue = SegQueue::new();
    let common_alignments = SegQueue::new();
    let shadowed_dynamic = SegQueue::new();
    let transitive = OnceLock::new();

    buckets.par_iter_mut().for_each(|bucket| {
        verbose_timing_phase!("Resolve alternative for bucket");
        // Preserve entries recorded in pass 1 across LTO pass 2 re-resolution,
        // where `alternative_definitions` no longer retains shadowed DSO candidates.

        process_alternatives(
            bucket,
            &error_queue,
            &common_alignments,
            &shadowed_dynamic,
            &atomic_symbol_db,
            &atomic_per_symbol_flags,
            resolved,
            &transitive,
            false,
        );

        process_alternatives(
            bucket,
            &error_queue,
            &common_alignments,
            &shadowed_dynamic,
            &atomic_symbol_db,
            &atomic_per_symbol_flags,
            resolved,
            &transitive,
            true,
        );
    });

    drop(atomic_symbol_db);

    let mut duplicate_errors = error_queue.into_iter().collect_vec();
    duplicate_errors.sort_by_key(|e| e.to_string());

    if !duplicate_errors.is_empty() {
        let error_details = duplicate_errors
            .iter()
            .map(|e| e.to_string())
            .collect_vec()
            .join("\n");

        bail!("Duplicate symbols detected: {error_details}");
    }

    symbol_db.buckets = buckets;
    symbol_db.common_alignments = common_alignments.into_iter().collect();
    symbol_db
        .shadowed_dynamic_definitions
        .extend(shadowed_dynamic);

    Ok(())
}

pub use elyld_platform::Visibility;

/// Follow dependencies from the DSOs retained by the link. This is only needed
/// when an otherwise unused DSO defines a symbol shadowed by a regular object.
fn transitive_dependencies<'data, P: EnginePlatform>(
    groups: &[Group<'data, P>],
    resolved: &[ResolvedGroup<'data, P>],
) -> HashSet<FileId> {
    let mut inputs = HashMap::new();
    let mut pending = Vec::new();
    for group in groups {
        let Group::Objects(objects) = group else {
            continue;
        };
        for input in *objects {
            let object = &input.parsed.object;
            let Some(tags) = object.dynamic_tag_values() else {
                continue;
            };
            let name = tags.lib_name(input.parsed.input.lib_name());
            let id = input.file_id;
            if matches!(
                resolved[id.group()].files[id.file()],
                ResolvedFile::Dynamic(_)
            ) {
                pending.extend(object.needed_libraries().flatten());
                // A loaded DSO takes precedence over another input with the same name.
                inputs.insert(name, None);
            } else {
                inputs.entry(name).or_insert(Some(input));
            }
        }
    }

    let mut needed = HashSet::new();
    while let Some(name) = pending.pop() {
        // Removing the input also breaks dependency cycles.
        if let Some(Some(input)) = inputs.remove(name) {
            needed.insert(input.file_id);
            pending.extend(input.parsed.object.needed_libraries().flatten());
        }
    }
    needed
}

#[allow(clippy::too_many_arguments)]
fn process_alternatives<'data, P: EnginePlatform>(
    bucket: &mut SymbolBucket<'data>,
    error_queue: &SegQueue<Error>,
    common_alignments: &SegQueue<(SymbolId, elyld_util::alignment::Alignment)>,
    shadowed_dynamic: &SegQueue<(SymbolId, bool)>,
    symbol_db: &AtomicSymbolDb<'data, '_, P>,
    per_symbol_flags: &AtomicPerSymbolFlags,
    resolved: &[ResolvedGroup<'data, P>],
    transitive: &OnceLock<HashSet<FileId>>,
    versioned: bool,
) {
    let alternative_definitions = if versioned {
        std::mem::take(&mut bucket.alternative_versioned_definitions)
    } else {
        std::mem::take(&mut bucket.alternative_definitions)
    };
    #[cfg(all(feature = "plugins", unix))]
    let mut retained_lto = Vec::new();
    for (first, alternatives) in alternative_definitions {
        // Compute the most restrictive visibility among loaded relocatable/LTO definitions.
        // Unextracted archive members (`ResolvedFile::NotLoaded`) must not contaminate the
        // visibility of definitions in loaded objects (e.g. `libgcc_s.so.1` linking `*_s.o`
        // objects with a trailing hidden `libgcc.a`), nor should shared libraries.
        let candidate_source = |id: SymbolId| {
            let file_id = symbol_db.file_id_for_symbol(id);
            match &resolved[file_id.group()].files[file_id.file()] {
                ResolvedFile::Object(_) => {
                    elyld_verify_kernels::symbol_select::CandidateSource::LoadedObject
                }
                #[cfg(all(feature = "plugins", unix))]
                ResolvedFile::LtoInput(_) => {
                    elyld_verify_kernels::symbol_select::CandidateSource::LoadedLto
                }
                ResolvedFile::Dynamic(_) => {
                    elyld_verify_kernels::symbol_select::CandidateSource::Dynamic
                }
                _ => elyld_verify_kernels::symbol_select::CandidateSource::NotLoaded,
            }
        };
        let to_vis_level = |v: Visibility| match v {
            Visibility::Default => elyld_verify_kernels::symbol_select::VisibilityLevel::Default,
            Visibility::Protected => {
                elyld_verify_kernels::symbol_select::VisibilityLevel::Protected
            }
            Visibility::Hidden => elyld_verify_kernels::symbol_select::VisibilityLevel::Hidden,
        };
        let visibility = match elyld_verify_kernels::symbol_select::fold_definition_visibility(
            std::iter::once(first)
                .chain(alternatives.iter().copied())
                .map(|id| {
                    (
                        candidate_source(id),
                        to_vis_level(symbol_db.input_symbol_visibility(id)),
                    )
                }),
        ) {
            elyld_verify_kernels::symbol_select::VisibilityLevel::Default => Visibility::Default,
            elyld_verify_kernels::symbol_select::VisibilityLevel::Protected => {
                Visibility::Protected
            }
            elyld_verify_kernels::symbol_select::VisibilityLevel::Hidden
            | elyld_verify_kernels::symbol_select::VisibilityLevel::Internal => Visibility::Hidden,
        };

        match select_symbol(symbol_db, per_symbol_flags, first, &alternatives, resolved) {
            Ok(selected) => {
                maybe_warn_common(symbol_db, first, &alternatives, resolved);

                // Non-IR references, undefined reference bindings, and dynamic-export requests may
                // have been recorded on a non-prevailing alternative. Copy them onto the selected
                // definition so LTO and dynsym see them.
                let mut extra = ValueFlags::empty();
                extra |= per_symbol_flags.flags_for_symbol(first);
                for &alt in &alternatives {
                    extra |= per_symbol_flags.flags_for_symbol(alt);
                }
                extra &= ValueFlags::HAS_NON_IR_REF
                    | ValueFlags::EXPORT_DYNAMIC
                    | ValueFlags::GLOBAL_UNDEFINED_REF
                    | ValueFlags::WEAK_UNDEFINED_REF
                    | ValueFlags::PROTECTED;
                if !extra.is_empty() {
                    per_symbol_flags.get_atomic(selected).or_assign(extra);
                }

                let check_dsos = symbol_db.db.output_kind.is_executable()
                    && !per_symbol_flags.flags_for_symbol(selected).is_dynamic();
                for id in std::iter::once(first).chain(alternatives.iter().copied()) {
                    symbol_db.update_definition(id, selected);
                    if !check_dsos || !per_symbol_flags.flags_for_symbol(id).is_dynamic() {
                        continue;
                    }
                    // --as-needed can omit a direct dependency that another DSO still needs.
                    let file = symbol_db.file_id_for_symbol(id);
                    if matches!(
                        resolved[file.group()].files[file.file()],
                        ResolvedFile::Dynamic(_)
                    ) || transitive
                        .get_or_init(|| transitive_dependencies(&symbol_db.db.groups, resolved))
                        .contains(&file)
                    {
                        shadowed_dynamic.push((first, versioned));
                        // A default version can also be the sole definition of foo@V,
                        // in which case there is no separate list of versioned alternatives.
                        // Push to the shared queue rather than the current bucket because
                        // `foo` and `foo@V` hash to different buckets when threads > 1.
                        if !versioned {
                            shadowed_dynamic.push((id, true));
                        }
                    }
                }

                // Like GNU ld and lld, a common symbol must satisfy the alignment of all its common
                // declarations, which needn't be the largest one we selected.
                if let Some(selected_common) = symbol_db.db.input_common_symbol(selected) {
                    let max_alignment = std::iter::once(first)
                        .chain(alternatives.iter().copied())
                        .filter(|&id| {
                            matches!(
                                symbol_db.symbol_strength(id, resolved),
                                SymbolStrength::Common(_)
                            )
                        })
                        .filter_map(|id| symbol_db.db.input_common_symbol(id))
                        .map(|common| common.alignment)
                        .max()
                        .unwrap_or(selected_common.alignment);
                    if max_alignment > selected_common.alignment {
                        common_alignments.push((selected, max_alignment));
                    }
                }

                if visibility != Visibility::Default {
                    handle_non_default_visibility(per_symbol_flags, first, visibility);

                    for alt in alternatives {
                        handle_non_default_visibility(per_symbol_flags, alt, visibility);
                    }
                }

                // Keep `selected` paired with `first` across Pass 1 -> Pass 2 when an active
                // LTO input (`selected != first`) wins, so `integrate_lto_objects` retargets
                // `symbol_definitions[selected]` (and any 2-hop native references pointing to
                // `selected`) to the emitted LTO output symbol after `disable_lto_inputs()`.
                #[cfg(all(feature = "plugins", unix))]
                if selected != first
                    && matches!(
                        resolved[symbol_db.file_id_for_symbol(selected).group()].files
                            [symbol_db.file_id_for_symbol(selected).file()],
                        ResolvedFile::LtoInput(_)
                    )
                    && symbol_db.symbol_strength(selected, resolved) != SymbolStrength::Undefined
                {
                    retained_lto.push((first, vec![selected]));
                }
            }
            Err(err) => {
                error_queue.push(err);
            }
        }
    }

    #[cfg(all(feature = "plugins", unix))]
    {
        let target = if versioned {
            &mut bucket.alternative_versioned_definitions
        } else {
            &mut bucket.alternative_definitions
        };
        for (first, alts) in retained_lto {
            target.insert(first, alts);
        }
    }
}

/// Update value flags for `symbol_id` given that we've now changed its visibility to something
/// other than default. Used during alternative resolution (parallel, atomic flags).
fn handle_non_default_visibility(
    per_symbol_flags: &AtomicPerSymbolFlags,
    symbol_id: SymbolId,
    visibility: Visibility,
) {
    let flags = per_symbol_flags.get_atomic(symbol_id);
    match visibility {
        Visibility::Hidden => {
            // Hidden merged visibility must localize the symbol so it cannot leak into dynsym.
            // However, symbols from shared libraries must not be downgraded since that would remove
            // them from the dynamic symbol table and prevent runtime resolution.
            if !flags.get().contains(ValueFlags::DYNAMIC) {
                flags.or_assign(ValueFlags::NON_INTERPOSABLE | ValueFlags::DOWNGRADE_TO_LOCAL);
            }
        }
        Visibility::Protected => {
            if !flags.get().contains(ValueFlags::DYNAMIC) {
                flags.or_assign(ValueFlags::NON_INTERPOSABLE | ValueFlags::PROTECTED);
            }
        }
        Visibility::Default => {}
    }
}

/// Applies visibility flags from a hidden/protected undefined reference to its definition.
/// Called during canonicalisation when we find the definition for an undefined symbol.
pub fn apply_visibility_to_definition(
    per_symbol_flags: &mut PerSymbolFlags,
    definition_id: SymbolId,
    visibility: Visibility,
) {
    match visibility {
        Visibility::Hidden => {
            per_symbol_flags.set_flag(
                definition_id,
                ValueFlags::NON_INTERPOSABLE | ValueFlags::DOWNGRADE_TO_LOCAL,
            );
        }
        Visibility::Protected => {
            if !per_symbol_flags
                .flags_for_symbol(definition_id)
                .contains(ValueFlags::DYNAMIC)
            {
                per_symbol_flags.set_flag(
                    definition_id,
                    ValueFlags::NON_INTERPOSABLE | ValueFlags::PROTECTED,
                );
            }
        }
        Visibility::Default => {}
    }
}

/// Selects which version of the symbol to use. For more information on symbol priority, see
/// https://maskray.me/blog/2021-06-20-linker-symbol-resolution
#[inline(always)]
fn select_symbol<'data, P: EnginePlatform>(
    symbol_db: &AtomicSymbolDb<'data, '_, P>,
    per_symbol_flags: &AtomicPerSymbolFlags,
    first_id: SymbolId,
    alternatives: &[SymbolId],
    resolved: &[ResolvedGroup<'data, P>],
) -> Result<SymbolId> {
    let mut selector = SymbolPrioritySelector::new();
    let mut first_tls_definition = None;
    let mut first_non_tls_definition = None;

    for id in std::iter::once(first_id).chain(alternatives.iter().copied()) {
        let flags = per_symbol_flags.flags_for_symbol(id);

        // Dynamic symbols, even strong ones, don't override non-dynamic weak symbols, so in this
        // first pass, we ignore dynamic symbols.
        if flags.is_dynamic() {
            continue;
        }

        let strength = symbol_db.symbol_strength(id, resolved);

        // Check for duplicate strong definitions (COMDAT handling).
        if matches!(strength, SymbolStrength::Strong)
            && let Some(existing) = selector.first_strong
        {
            // We don't implement full COMDAT logic, however if we encounter duplicate
            // strong definitions, then we don't emit errors if all the strong definitions
            // are defined in COMDAT group sections.
            if (!symbol_db.is_in_comdat_group(existing, resolved)
                || !symbol_db.is_in_comdat_group(id, resolved))
                && !symbol_db.db.args.allow_multiple_definitions()
            {
                bail!(
                    "{}, defined in {} and {}",
                    symbol_db.symbol_name_for_display(first_id),
                    symbol_db.file(symbol_db.file_id_for_symbol(existing)),
                    symbol_db.file(symbol_db.file_id_for_symbol(id)),
                );
            }
        }

        // A symbol can't be both thread-local and not, so definitions that disagree can't be
        // merged. Error rather than silently picking one.
        if strength != SymbolStrength::Undefined {
            match symbol_db.db.resolved_symbol_is_tls(id, resolved) {
                Some(true) => {
                    first_tls_definition.get_or_insert(id);
                }
                Some(false) => {
                    first_non_tls_definition.get_or_insert(id);
                }
                None => {}
            }
        }

        selector.consider(id, strength);
    }

    if let (Some(tls), Some(non_tls)) = (first_tls_definition, first_non_tls_definition) {
        bail!(
            "{}, TLS definition in {} mismatches non-TLS definition in {}",
            symbol_db.symbol_name_for_display(first_id),
            symbol_db.file(symbol_db.file_id_for_symbol(tls)),
            symbol_db.file(symbol_db.file_id_for_symbol(non_tls)),
        );
    }

    if let Some(best) = selector.best::<P>() {
        return Ok(best);
    }

    // No object defines it. A linker-script assignment (`_etext = .;`) overrides
    // the prelude's builtin of the same name, as in GNU ld; the last one wins.
    if let Some(script_def) = std::iter::once(first_id)
        .chain(alternatives.iter().copied())
        .rfind(|&id| {
            matches!(
                symbol_db.file(symbol_db.file_id_for_symbol(id)),
                crate::grouping::SequencedInput::LinkerScript(_)
            )
        })
    {
        return Ok(script_def);
    }

    // If we've made it this far, then the symbol is only defined in shared objects. Pick the first
    // definition. Note, we don't check for duplicate strong definitions here because it's OK for
    // multiple shared objects to define the same symbol strongly.
    for alt in std::iter::once(first_id).chain(alternatives.iter().copied()) {
        let strength = symbol_db.symbol_strength(alt, resolved);
        if strength != SymbolStrength::Undefined {
            return Ok(alt);
        }
    }

    Ok(first_id)
}

fn maybe_warn_common<'data, P: EnginePlatform>(
    symbol_db: &AtomicSymbolDb<'data, '_, P>,
    first_id: SymbolId,
    alternatives: &[SymbolId],
    resolved: &[ResolvedGroup<'data, P>],
) {
    if !symbol_db.db.args.warn_common() {
        return;
    }

    let mut common_ids = Vec::new();
    let mut strong_ids = Vec::new();
    for id in std::iter::once(first_id).chain(alternatives.iter().copied()) {
        match symbol_db.symbol_strength(id, resolved) {
            SymbolStrength::Common(_) => common_ids.push(id),
            SymbolStrength::Strong => strong_ids.push(id),
            _ => {}
        }
    }

    if common_ids.len() > 1 {
        symbol_db.db.warning(format!(
            "{}: multiple common of `{}`",
            symbol_db.file(symbol_db.file_id_for_symbol(common_ids[0])),
            symbol_db.symbol_name_for_display(first_id),
        ));
    }

    if let (Some(&common_id), Some(&strong_id)) = (common_ids.first(), strong_ids.first()) {
        symbol_db.db.warning(format!(
            "{}: common of `{}` overridden by definition in {}",
            symbol_db.file(symbol_db.file_id_for_symbol(common_id)),
            symbol_db.symbol_name_for_display(first_id),
            symbol_db.file(symbol_db.file_id_for_symbol(strong_id)),
        ));
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum SymbolStrength {
    /// The object containing this symbol wasn't loaded, so the definition can be ignored.
    Undefined,

    /// The object weakly defines the symbol.
    Weak,

    /// The object uses STB_GNU_UNIQUE binding.
    GnuUnique,

    /// The object strongly defines the symbol.
    Strong,

    /// The symbol is a "common" symbol with the specified size. The definition with the largest
    /// size will be selected.
    Common(u64),
}

impl SymbolStrength {
    /// Computes the binding strength of a symbol from its attributes.
    pub fn of(symbol: &impl Symbol) -> Self {
        if symbol.is_weak() {
            SymbolStrength::Weak
        } else if symbol.is_common() {
            SymbolStrength::Common(symbol.size())
        } else if symbol.is_gnu_unique() {
            SymbolStrength::GnuUnique
        } else {
            SymbolStrength::Strong
        }
    }
}

/// Accumulates symbol candidates and selects the best one based on binding priority:
/// strong > common (largest) > weak/gnu_unique.
pub struct SymbolPrioritySelector {
    pub first_strong: Option<SymbolId>,
    kernel: elyld_verify_kernels::symbol_select::SymbolPrioritySelectorKernel<SymbolId>,
}

impl SymbolPrioritySelector {
    pub fn new() -> Self {
        Self {
            first_strong: None,
            kernel: elyld_verify_kernels::symbol_select::SymbolPrioritySelectorKernel::new(),
        }
    }

    /// Consider a candidate symbol with the given strength.
    pub fn consider(&mut self, id: SymbolId, strength: SymbolStrength) {
        let kernel_strength = match strength {
            SymbolStrength::Undefined => {
                elyld_verify_kernels::symbol_select::SymbolStrengthKernel::Undefined
            }
            SymbolStrength::Weak => elyld_verify_kernels::symbol_select::SymbolStrengthKernel::Weak,
            SymbolStrength::GnuUnique => {
                elyld_verify_kernels::symbol_select::SymbolStrengthKernel::GnuUnique
            }
            SymbolStrength::Strong => {
                elyld_verify_kernels::symbol_select::SymbolStrengthKernel::Strong
            }
            SymbolStrength::Common(size) => {
                elyld_verify_kernels::symbol_select::SymbolStrengthKernel::Common(size)
            }
        };
        self.kernel.consider(id, kernel_strength);
        self.first_strong = self.kernel.first_strong;
    }

    /// Returns the best symbol based on priority: strong > common (largest) > weak (or strong >
    /// weak > common on Mach-O).
    pub fn best<P: elyld_platform::Platform>(self) -> Option<SymbolId> {
        self.kernel.best(P::WEAK_SYMBOLS_OVERRIDE_COMMON)
    }
}

impl Default for SymbolPrioritySelector {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns whether the supplied symbol name is for a [mapping
/// symbol](https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst#mapping-symbols).
pub fn is_mapping_symbol_name(name: &[u8]) -> bool {
    name.starts_with(b"$x") || name.starts_with(b"$d") || name == b"L0\x01"
}
