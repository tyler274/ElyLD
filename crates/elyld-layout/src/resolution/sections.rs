use super::types::{
    LoadedMetrics, ResolvedFile, ResolvedGroup, ResolvedObject, ResolvedSyntheticSymbols,
    SectionSlot, StartStopCandidate, UnloadedSection,
};
use crate::layout_rules::{SectionOutputInfo, SectionRuleInput, SectionRuleOutcome, SectionRules};
use crate::output_section_id::{
    CustomSectionDetails, InitFiniSectionDetail, OutputSectionId, OutputSections, SectionIdentity,
    SectionName,
};
use crate::part_id::PartId;
use crate::string_merging::{StringMergeSectionExtra, StringMergeSectionSlot};
use crate::symbol_db::SymbolDb;
use crate::{EnginePlatform, LayoutRules, part_id, timing_phase, verbose_timing_phase};
use elyld_error::bail;
use elyld_error::error::{MultiErrorBuilder, Result};
use elyld_platform::{Args as _, ObjectFile, OrphanHandling, Platform, SectionHeader as _};
use elyld_util::alignment::Alignment;
use elyld_util::hash::{PassThroughHashMap, PreHashed};
use hashbrown::HashSet;
use object::SectionIndex;
use rayon::iter::{
    IndexedParallelIterator, IntoParallelIterator, IntoParallelRefIterator,
    IntoParallelRefMutIterator, ParallelIterator,
};
use std::hash::BuildHasher as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn resolve_sections<'data, P: EnginePlatform>(
    groups: &mut [ResolvedGroup<'data, P>],
    symbol_db: &mut SymbolDb<'data, P>,
    layout_rules: &LayoutRules<'data>,
    output_sections: &mut OutputSections<'data, P>,
) -> Result {
    timing_phase!("Resolve sections");

    let only_if_writable = only_if_writable_sections(groups, &layout_rules.section_rules);
    output_sections.apply_only_if_choice(&only_if_writable);

    let total_input_sections = symbol_db.next_input_section_id.as_usize();
    let discarded_comdats = if symbol_db.args.should_output_partial_object() {
        Vec::new()
    } else {
        collect_discarded_comdats(groups, total_input_sections)
    };

    let loaded_metrics: LoadedMetrics = Default::default();
    let herd = symbol_db.herd;

    let group_section_counts: Vec<usize> = groups
        .iter()
        .map(|group| {
            group
                .files
                .iter()
                .map(|f| match f {
                    ResolvedFile::Object(obj) => obj.section_id_range.len(),
                    ResolvedFile::NotLoaded(n) => n.section_id_range.len(),
                    _ => 0,
                })
                .sum()
        })
        .collect();

    let mut section_part_ids = Vec::with_capacity(symbol_db.next_input_section_id.as_usize());

    let mut section_part_ids_writer = sharded_vec_writer::VecWriter::new(&mut section_part_ids);
    let mut per_group_section_writers =
        section_part_ids_writer.take_shards(group_section_counts.into_iter());

    let error_builder = Mutex::new(MultiErrorBuilder::new());

    groups
        .par_iter_mut()
        .zip(per_group_section_writers.par_iter_mut())
        .try_for_each_init(
            || herd.get(),
            |allocator,
             (group, shard): (
                &mut ResolvedGroup<'data, P>,
                &mut sharded_vec_writer::Shard<PartId>,
            )|
             -> Result {
                verbose_timing_phase!("Resolve group sections");

                for file in &mut group.files {
                    match file {
                        ResolvedFile::Object(obj) => {
                            obj.relocations = obj.common.object.parse_relocations()?;
                            let obj_discarded = if discarded_comdats.is_empty() {
                                None
                            } else {
                                Some(&discarded_comdats[obj.section_id_range.as_usize()])
                            };
                            let (sections, part_ids) = resolve_sections_for_object(
                                &mut *obj,
                                symbol_db.args,
                                symbol_db.incremental,
                                allocator,
                                &loaded_metrics,
                                layout_rules,
                                output_sections,
                                &only_if_writable,
                                obj_discarded,
                                &error_builder,
                            )?;
                            obj.sections = sections;
                            for part_id in part_ids {
                                shard.push(part_id);
                            }
                        }
                        ResolvedFile::NotLoaded(n) => {
                            for _ in 0..n.section_id_range.len() {
                                shard.push(crate::part_id::UNMAPPED);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            },
        )?;

    std::mem::take(&mut *error_builder.lock().unwrap()).emit_errors_if_any()?;

    for shard in per_group_section_writers {
        section_part_ids_writer.return_shard(shard);
    }

    symbol_db.section_part_ids = section_part_ids;

    loaded_metrics.log();

    Ok(())
}

struct ComdatEntry<'data> {
    section_base: usize,
    section_len: usize,
    signature: PreHashed<&'data [u8]>,
    members: &'data [object::U32<object::LittleEndian>],
}

fn collect_discarded_comdats<'data, P: EnginePlatform>(
    groups: &[ResolvedGroup<'data, P>],
    total_input_sections: usize,
) -> Vec<AtomicBool> {
    timing_phase!("Select COMDAT groups");

    // Extract and hash-bucket SHT_GROUP COMDAT entries per group in parallel while preserving
    // deterministic input order, then deduplicate across 64 buckets in parallel and mark
    // discarded input sections directly in a flat AtomicBool table.
    const NUM_BUCKETS: usize = 64;
    let per_group: Vec<Vec<Vec<ComdatEntry<'data>>>> = groups
        .par_iter()
        .map(|group| {
            let mut buckets: Vec<Vec<ComdatEntry<'data>>> = Vec::new();
            for file in &group.files {
                let ResolvedFile::Object(obj) = file else {
                    continue;
                };
                let groups_for_obj = obj.common.object.comdat_groups();
                if groups_for_obj.is_empty() {
                    continue;
                }
                if buckets.is_empty() {
                    buckets = (0..NUM_BUCKETS).map(|_| Vec::new()).collect();
                }
                let section_base = obj.section_id_range.start().as_usize();
                let section_len = obj.section_id_range.len();
                for (sig, members) in groups_for_obj {
                    let hash = elyld_util::hash::hash_bytes(sig);
                    buckets[(hash as usize) % NUM_BUCKETS].push(ComdatEntry {
                        section_base,
                        section_len,
                        signature: PreHashed::new(sig, hash),
                        members,
                    });
                }
            }
            buckets
        })
        .collect();

    if per_group.iter().all(Vec::is_empty) {
        return Vec::new();
    }

    let discarded: Vec<AtomicBool> = (0..total_input_sections)
        .map(|_| AtomicBool::new(false))
        .collect();

    (0..NUM_BUCKETS).into_par_iter().for_each(|bucket_idx| {
        let total: usize = per_group
            .iter()
            .filter(|b| !b.is_empty())
            .map(|b| b[bucket_idx].len())
            .sum();
        if total == 0 {
            return;
        }
        let mut seen: PassThroughHashMap<&'data [u8], ()> =
            PassThroughHashMap::with_capacity_and_hasher(total, Default::default());
        for group_buckets in &per_group {
            if group_buckets.is_empty() {
                continue;
            }
            for entry in &group_buckets[bucket_idx] {
                if seen.insert(entry.signature, ()).is_some() {
                    for m in entry.members {
                        let idx = m.get(object::LittleEndian) as usize;
                        if idx < entry.section_len {
                            discarded[entry.section_base + idx].store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    });

    discarded
}

fn only_if_writable_sections<'data, P: EnginePlatform>(
    groups: &[ResolvedGroup<'data, P>],
    rules: &SectionRules,
) -> HashSet<crate::output_section_id::OutputSectionId> {
    if !rules.has_only_if_rules() {
        return HashSet::new();
    }
    groups
        .par_iter()
        .fold(HashSet::new, |mut writable, group| {
            for file in &group.files {
                let ResolvedFile::Object(obj) = file else {
                    continue;
                };
                let mut file_name_cache = None;
                let mut get_file_name = || {
                    *file_name_cache.get_or_insert_with(|| {
                        Some(crate::layout_rules::section_rule_input(obj.common.input))
                    })
                };
                for (input_section_index, input_section) in obj.common.object.enumerate_sections() {
                    if !input_section.is_writable() {
                        continue;
                    }
                    let section_name = obj
                        .common
                        .object
                        .section_name(input_section_index)
                        .unwrap_or_default();
                    rules.note_writable_only_if_with(
                        section_name,
                        &mut get_file_name,
                        true,
                        input_section.elf_sh_flags(),
                        &mut writable,
                    );
                }
            }
            writable
        })
        .reduce(HashSet::new, |mut acc, set| {
            acc.extend(set);
            acc
        })
}

pub(super) fn assign_section_ids<'data, P: EnginePlatform>(
    resolved: &mut [ResolvedGroup<'data, P>],
    section_part_ids: &mut [PartId],
    output_sections: &mut OutputSections<'data, P>,
    args: &P::Args,
) {
    timing_phase!("Assign section IDs");

    // An optimised path for partial linking to avoid allocating too many OutputSectionIds. We skip
    // this if there are any linker scripts, since there are too many ways they could mess up our
    // assumptions.
    if args.should_output_partial_object()
        && !resolved.iter().any(|group| {
            group
                .files
                .iter()
                .any(|file| matches!(file, ResolvedFile::LinkerScript(_)))
        })
    {
        return assign_section_ids_partial(resolved, section_part_ids, output_sections, args);
    }

    // Most custom inputs map to a handful of output sections. Probe a small ring of recent
    // identities before the shared map (mold's MergedSection worker cache).
    let mut recent = CustomSectionCache::<P>::new();

    for group in resolved.iter_mut() {
        for file in &mut group.files {
            if let ResolvedFile::Object(s) = file {
                let obj_part_ids = &mut section_part_ids[s.section_id_range.as_usize()];
                for custom in &s.custom_sections {
                    obj_part_ids[custom.index.0] =
                        part_id_for_custom_section(output_sections, args, custom, &mut recent);
                }
                apply_init_fini_secondaries(
                    &s.init_fini_sections,
                    s.sections.as_slice(),
                    obj_part_ids,
                    output_sections,
                );
            }
        }
    }
    if args.lld_merge_order() {
        split_merge_runs(resolved, section_part_ids, output_sections);
    }
}

/// LLD replaces the first input of each merge class with its synthetic pool.
/// Keep ordinary sections between pools in place; later duplicates contribute
/// to the first pool without interrupting a run of ordinary inputs.
fn split_merge_runs<'data, P: EnginePlatform>(
    groups: &[ResolvedGroup<'data, P>],
    parts: &mut [PartId],
    outputs: &mut OutputSections<'data, P>,
) {
    use hashbrown::HashMap;
    let mut objects = groups
        .iter()
        .flat_map(|g| &g.files)
        .filter_map(|file| {
            if let ResolvedFile::Object(obj) = file {
                Some(obj)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    objects.sort_by_key(|obj| obj.common.link_order);
    let mut classes = HashMap::new();
    let mut runs = HashMap::new();
    for obj in objects {
        let mut extras = obj.string_merge_extras.iter().peekable();
        for (idx, part) in parts[obj.section_id_range.as_usize()]
            .iter_mut()
            .enumerate()
        {
            let extra = extras.next_if(|e| e.index.0 == idx);
            if *part == part_id::UNMAPPED {
                continue;
            }
            let matcher = part.output_section_id::<P>();
            if !outputs.uses_input_order(matcher) {
                continue;
            }
            let key = extra.map(|e| (matcher, e.is_strings, e.entsize, e.alignment.exponent));
            if let Some(key) = key
                && let Some(&existing) = classes.get(&key)
            {
                *part = existing;
                continue;
            }
            let first = !runs.contains_key(&matcher);
            let run = runs.entry(matcher).or_insert((matcher, false));
            if !first && (run.1 || key.is_some()) {
                let primary = outputs.primary_output_section(matcher);
                let next = outputs.add_secondary_section(
                    primary,
                    elyld_util::alignment::MIN,
                    None,
                    None,
                    true,
                );
                outputs.section_infos.get_mut(next).location_info = None;
                outputs.matcher_runs.entry(matcher).or_default().push(next);
                run.0 = next;
            }
            *part = run
                .0
                .part_id_with_alignment::<P>(elyld_util::alignment::MIN);
            if let Some(key) = key {
                classes.insert(key, *part);
            }
            run.1 = key.is_some();
        }
    }
}

/// How many recently resolved custom section identities to remember. Matches mold's per-worker
/// merged-section cache; the assignment pass is single-threaded, so one cache covers all files.
const CUSTOM_SECTION_CACHE_SIZE: usize = 32;

struct CustomSectionCache<'data, P: Platform> {
    entries: [Option<(SectionIdentity<'data, P>, OutputSectionId)>; CUSTOM_SECTION_CACHE_SIZE],
    next: usize,
}

impl<'data, P: Platform> CustomSectionCache<'data, P> {
    fn new() -> Self {
        Self {
            entries: [None; CUSTOM_SECTION_CACHE_SIZE],
            next: 0,
        }
    }

    fn get(&self, identity: SectionIdentity<'data, P>) -> Option<OutputSectionId> {
        self.entries.iter().find_map(|entry| {
            let (cached_identity, section_id) = (*entry)?;
            (cached_identity == identity).then_some(section_id)
        })
    }

    fn insert(&mut self, identity: SectionIdentity<'data, P>, section_id: OutputSectionId) {
        self.entries[self.next] = Some((identity, section_id));
        self.next += 1;
        if self.next == CUSTOM_SECTION_CACHE_SIZE {
            self.next = 0;
        }
    }
}

fn part_id_for_custom_section<'data, P: EnginePlatform>(
    output_sections: &mut OutputSections<'data, P>,
    args: &P::Args,
    custom: &CustomSectionDetails<'data, P>,
    recent: &mut CustomSectionCache<'data, P>,
) -> PartId {
    if let Some(section_id) = recent.get(custom.identity) {
        output_sections.bump_min_alignment(section_id, custom.alignment);
        return OutputSections::<P>::part_id_for_custom_section(section_id, custom.alignment);
    }

    let section_id = output_sections.get_or_create_custom_section(args, custom);
    recent.insert(custom.identity, section_id);
    OutputSections::<P>::part_id_for_custom_section(section_id, custom.alignment)
}

fn assign_section_ids_partial<'data, P: EnginePlatform>(
    resolved: &mut [ResolvedGroup<'data, P>],
    section_part_ids: &mut [PartId],
    output_sections: &mut OutputSections<'data, P>,
    args: &P::Args,
) {
    // Where two or more input sections have the same name, we assign OutputSectionIds as per normal
    // so that those input sections can be correctly merged. For input sections with unique names,
    // no merging is needed, so we handle those separately so as to avoid the overheads associated
    // with an extra OutputSectionId.

    let singletons_id: OutputSectionId = P::PARTIAL_SINGLETONS_ID
        .expect("Tried to do partial linking on platform that doesn't support it");

    let num_buckets = args.available_threads().get();
    let per_group_buckets = resolved
        .par_iter()
        .map(|group| {
            let mut buckets = vec![Vec::new(); num_buckets];
            let hasher = foldhash::fast::FixedState::default();
            for file in &group.files {
                let ResolvedFile::Object(object) = file else {
                    continue;
                };
                for custom in &object.custom_sections {
                    if !is_partial_link_singleton_candidate(object, custom.index) {
                        continue;
                    }
                    let hash = hasher.hash_one(custom.identity);
                    buckets[hash as usize % num_buckets].push((
                        PreHashed::new(custom.identity, hash),
                        object.section_id_range.input_to_id(custom.index),
                        singletons_id.part_id_with_alignment::<P>(custom.alignment),
                    ));
                }
            }
            buckets
        })
        .collect::<Vec<_>>();

    let singletons = (0..num_buckets)
        .into_par_iter()
        .map(|bucket| {
            let mut first_sections: PassThroughHashMap<SectionIdentity<'data, P>, _> =
                Default::default();
            first_sections.reserve(
                per_group_buckets
                    .iter()
                    .map(|group| group[bucket].len())
                    .sum(),
            );
            for group in &per_group_buckets {
                for &(identity, section_id, part_id) in &group[bucket] {
                    first_sections
                        .entry(identity)
                        .and_modify(|first| *first = None)
                        .or_insert(Some((section_id, part_id)));
                }
            }
            first_sections.into_values().flatten().collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

    for bucket in singletons {
        for (section_id, part_id) in bucket {
            section_part_ids[section_id.as_usize()] = part_id;
        }
    }

    // Allocate non-singleton sections.
    let mut recent = CustomSectionCache::<P>::new();
    for group in resolved {
        for file in &group.files {
            if let ResolvedFile::Object(object) = file {
                let obj_part_ids = &mut section_part_ids[object.section_id_range.as_usize()];
                for custom in &object.custom_sections {
                    let part_id = &mut obj_part_ids[custom.index.0];
                    if *part_id != singletons_id.part_id_with_alignment::<P>(custom.alignment) {
                        *part_id =
                            part_id_for_custom_section(output_sections, args, custom, &mut recent);
                    }
                }
                apply_init_fini_secondaries(
                    &object.init_fini_sections,
                    object.sections.as_slice(),
                    obj_part_ids,
                    output_sections,
                );
            }
        }
    }
}

fn is_partial_link_singleton_candidate<P: EnginePlatform>(
    object: &ResolvedObject<P>,
    section_index: SectionIndex,
) -> bool {
    // String merge sections and no-bits sections require special handling, so aren't eligible.
    !matches!(
        object.sections[section_index.0],
        SectionSlot::MergeStrings(_)
    ) && !object
        .common
        .object
        .section(section_index)
        .unwrap()
        .is_no_bits()
}

fn apply_init_fini_secondaries<'data, P: EnginePlatform>(
    details: &[InitFiniSectionDetail],
    sections: &[SectionSlot],
    section_part_ids: &mut [PartId],
    output_sections: &mut OutputSections<'data, P>,
) {
    for d in details {
        let Some(slot) = sections.get(d.index as usize) else {
            continue;
        };

        match slot {
            SectionSlot::Unloaded(_) | SectionSlot::MustLoad(_) => {}
            _ => continue,
        }

        let sid =
            output_sections.get_or_create_init_fini_secondary(d.primary, d.priority, d.alignment);
        section_part_ids[d.index as usize] = sid.part_id_with_alignment::<P>(d.alignment);
    }
}
fn resolve_sections_for_object<'data, P: EnginePlatform>(
    obj: &mut ResolvedObject<'data, P>,
    args: &P::Args,
    incremental: bool,
    allocator: &elyld_util::arena::Member<'data>,
    loaded_metrics: &LoadedMetrics,
    layout_rules: &LayoutRules<'data>,
    output_sections: &OutputSections<'data, P>,
    only_if_writable: &HashSet<crate::output_section_id::OutputSectionId>,
    discarded_comdats: Option<&[AtomicBool]>,
    error_builder: &Mutex<MultiErrorBuilder>,
) -> Result<(Vec<SectionSlot>, Vec<PartId>)> {
    // Note, we build up the collection with push rather than collect because at the time of
    // writing, object's `SectionTable::enumerate` isn't an exact-size iterator, so using collect
    // would result in resizing.
    let mut sections = Vec::with_capacity(obj.common.object.num_sections());
    let mut section_part_ids = Vec::with_capacity(obj.common.object.num_sections());
    let mut emit_relocs_name_cache: hashbrown::HashMap<(&'static [u8], &'data [u8]), &'data [u8]> =
        hashbrown::HashMap::new();
    let mut comdat_alloc_cache: Option<hashbrown::HashMap<u32, Option<SectionIndex>>> = None;
    let mut executable_bytes: u64 = 0;
    for (input_section_index, input_section) in obj.common.object.enumerate_sections() {
        if discarded_comdats
            .and_then(|flags| flags.get(input_section_index.0))
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            sections.push(SectionSlot::Discard);
            section_part_ids.push(crate::part_id::UNMAPPED);
            continue;
        }
        let section_size = obj.common.object.section_size(input_section).unwrap_or(0);
        if input_section.is_executable() {
            executable_bytes += section_size;
        }
        let (slot, part_id) = resolve_section(
            input_section_index,
            input_section,
            obj,
            args,
            incremental,
            allocator,
            loaded_metrics,
            layout_rules,
            output_sections,
            only_if_writable,
            error_builder,
            &mut emit_relocs_name_cache,
            &mut comdat_alloc_cache,
        )?;
        sections.push(slot);
        section_part_ids.push(part_id);
    }
    obj.executable_bytes = executable_bytes;
    Ok((sections, section_part_ids))
}

fn part_id_for_output<P: EnginePlatform>(
    output_info: &SectionOutputInfo,
    alignment: Alignment,
) -> PartId {
    // Harvest-order sorts concatenate in one part. Alignment buckets would
    // group by `sh_addralign` first (higher alignment is a lower part ID).
    if output_info.input_order
        || output_info.sort_by_name
        || output_info.sort_by_file_name
        || output_info.sort_by_init_priority
    {
        output_info
            .section_id
            .part_id_with_alignment::<P>(elyld_util::alignment::MIN)
    } else if output_info.section_id.is_regular::<P>() {
        output_info
            .section_id
            .part_id_with_alignment::<P>(alignment)
    } else {
        output_info.section_id.base_part_id::<P>()
    }
}

#[inline(always)]
fn resolve_section<'data, P: EnginePlatform>(
    input_section_index: SectionIndex,
    input_section: &'data P::SectionHeader,
    obj: &mut ResolvedObject<'data, P>,
    args: &P::Args,
    incremental: bool,
    allocator: &elyld_util::arena::Member<'data>,
    loaded_metrics: &LoadedMetrics,
    layout_rules: &LayoutRules<'data>,
    output_sections: &OutputSections<'data, P>,
    only_if_writable: &HashSet<crate::output_section_id::OutputSectionId>,
    error_builder: &Mutex<MultiErrorBuilder>,
    emit_relocs_name_cache: &mut hashbrown::HashMap<(&'static [u8], &'data [u8]), &'data [u8]>,
    comdat_alloc_cache: &mut Option<hashbrown::HashMap<u32, Option<SectionIndex>>>,
) -> Result<(SectionSlot, PartId)> {
    let rules = &layout_rules.section_rules;
    let section_name = obj
        .common
        .object
        .section_name(input_section_index)
        .unwrap_or_default();

    if section_name.starts_with(b".gnu.lto_")
        || section_name == b".llvmbc"
        || section_name == b".llvm.lto"
    {
        // Leftover compiler IL in `-ffat-lto-objects` files linked without a plugin.
        return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
    }

    P::verify_allowed_input_section_name(section_name)?;

    let raw_alignment = obj.common.object.section_alignment(input_section)?;
    let mut alignment = Alignment::new(raw_alignment.max(1))?;
    let should_merge_sections = !incremental
        && part_id::should_merge_sections(input_section, raw_alignment, args)
        && !obj
            .common
            .object
            .section_has_relocations(input_section_index, &obj.relocations);

    // Script placement does not change the semantics of non-allocatable DWARF:
    // strip it before following relocations, and otherwise resolve its relocations
    // at write time so references to dead code do not keep that code alive.
    let mut is_debug_info = !args.should_output_partial_object()
        && !input_section.is_alloc()
        && section_name.starts_with(b".debug_");
    if is_debug_info && args.should_strip_debug() {
        return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
    }

    let mut unloaded_section;
    let mut must_load = input_section.should_retain()
        || input_section.is_note()
        || is_profile_or_coverage_section(section_name);
    let mut part_id: PartId;

    let mut file_name_cache = None;
    let mut get_file_name = || {
        *file_name_cache
            .get_or_insert_with(|| Some(crate::layout_rules::section_rule_input(obj.common.input)))
    };

    if args.emit_relocs() && !args.should_output_partial_object() && input_section.is_crel() {
        bail!("CREL with --emit-relocs isn't yet supported: {obj}");
    }

    let mut emit_relocs_name = if args.emit_relocs()
        && !args.should_output_partial_object()
        && input_section.is_reloc_section()
    {
        emit_relocs_section_name::<P>(
            input_section,
            section_name,
            obj.common.object,
            get_file_name(),
            rules,
            output_sections,
            allocator,
            only_if_writable,
            emit_relocs_name_cache,
        )
    } else {
        None
    };

    if args.orphan_handling() != OrphanHandling::Place
        && emit_relocs_name.is_none()
        && layout_rules.is_orphan_with::<P>(
            section_name,
            &mut get_file_name,
            input_section,
            only_if_writable,
        )
        && check_orphan_placement::<P>(args, &obj.common.input, section_name)
            .map_err(|e| error_builder.lock().unwrap().add_error(e))
            .is_ok_and(|is_discarded| is_discarded)
    {
        return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
    }

    let rule_outcome = if args.should_output_partial_object() {
        let partial_outcome = P::lookup_for_partial_link(section_name, input_section, args);
        let is_singleton = matches!(
            partial_outcome,
            SectionRuleOutcome::Section(info) if Some(info.section_id) == P::PARTIAL_SINGLETONS_ID
        );
        if is_singleton || matches!(partial_outcome, SectionRuleOutcome::Discard) {
            partial_outcome
        } else if !rules.is_empty() && input_section.is_reloc_section() {
            match partial_link_reloc_section_outcome::<P>(
                input_section,
                section_name,
                obj.common.object,
                get_file_name(),
                rules,
                output_sections,
                allocator,
                only_if_writable,
                args,
            ) {
                PartialLinkRelocOutcome::Discard => SectionRuleOutcome::Discard,
                PartialLinkRelocOutcome::Keep(renamed) => {
                    emit_relocs_name = renamed;
                    partial_outcome
                }
            }
        } else if !rules.is_empty() {
            let script_outcome = rules.lookup_with::<P>(
                section_name,
                &mut get_file_name,
                input_section,
                only_if_writable,
            );
            if matches!(
                script_outcome,
                SectionRuleOutcome::Custom | SectionRuleOutcome::CustomNonAlloc
            ) {
                partial_outcome
            } else {
                script_outcome
            }
        } else {
            partial_outcome
        }
    } else {
        let outcome = rules.lookup_with::<P>(
            section_name,
            &mut get_file_name,
            input_section,
            only_if_writable,
        );
        if matches!(outcome, SectionRuleOutcome::Discard) && emit_relocs_name.is_some() {
            // Copied `--emit-relocs` contents are not script orphans. GNU still
            // emits them when `--orphan-handling=error`.
            SectionRuleOutcome::Custom
        } else {
            outcome
        }
    };

    match &rule_outcome {
        SectionRuleOutcome::Section(output_info)
        | SectionRuleOutcome::SectionNonAlloc(output_info)
        | SectionRuleOutcome::SectionDebug(output_info)
        | SectionRuleOutcome::SortedSection(output_info) => {
            alignment = output_sections.apply_subalign(output_info.section_id, alignment);
        }
        _ => {}
    }

    match rule_outcome {
        outcome @ (SectionRuleOutcome::Section(output_info)
        | SectionRuleOutcome::SectionNonAlloc(output_info)
        | SectionRuleOutcome::SectionDebug(output_info)) => {
            if matches!(outcome, SectionRuleOutcome::SectionDebug(_))
                && args.should_strip_debug()
                && input_section.is_discardable()
            {
                return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
            }

            part_id = part_id_for_output::<P>(&output_info, alignment);

            must_load |= output_info.must_keep;

            is_debug_info = match outcome {
                SectionRuleOutcome::SectionDebug(_) => true,
                SectionRuleOutcome::SectionNonAlloc(_) => !must_load && args.should_gc_sections(),
                _ => false,
            };

            unloaded_section = UnloadedSection::new();
            // GNU `--sort-section` applies to wildcards with no explicit `SORT*`.
            // `SORT_NONE` is an explicit "do not sort" and blocks the CLI.
            // Combining CLI sort with a script `SORT*` as a nested key is not implemented.
            let cli_sort =
                !output_info.sorted && !output_info.sort_none && !output_info.sort_by_file_name;
            let cli_sort_alignment = cli_sort && args.sort_sections_by_alignment();
            let cli_sort_name = cli_sort && args.sort_sections_by_name();
            unloaded_section.needs_sorting = output_info.sorted
                || output_info.sort_by_file_name
                || cli_sort_name
                || cli_sort_alignment;
            unloaded_section.sort_by_init_priority = output_info.sort_by_init_priority;
            unloaded_section.sort_by_alignment =
                output_info.sort_by_alignment || cli_sort_alignment;
            unloaded_section.sort_by_name = output_info.sort_by_name || cli_sort_name;
            if cli_sort_name {
                part_id = output_info
                    .section_id
                    .part_id_with_alignment::<P>(elyld_util::alignment::MIN);
            }
            unloaded_section.sort_name_primary = output_info.sort_name_primary;
            unloaded_section.sort_reversed = output_info.sort_reversed;
            unloaded_section.sort_by_file_name = output_info.sort_by_file_name;
            unloaded_section.sort_files_reversed = output_info.sort_files_reversed;
        }
        SectionRuleOutcome::SortedSection(output_info) => {
            part_id = part_id_for_output::<P>(&output_info, alignment);
            if let Some(priority) = P::init_section_priority(section_name) {
                obj.init_fini_sections.push(InitFiniSectionDetail {
                    index: input_section_index.0 as u32,
                    primary: output_info.section_id,
                    priority,
                    alignment,
                });
            }

            must_load |= output_info.must_keep;

            unloaded_section = UnloadedSection::new();
        }
        SectionRuleOutcome::Discard => {
            return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
        }
        SectionRuleOutcome::NoteGnuStack => {
            P::validate_stack_section(input_section, obj, args)?;
            return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
        }
        SectionRuleOutcome::EhFrame => {
            return Ok((
                SectionSlot::FrameData(input_section_index),
                crate::part_id::UNMAPPED,
            ));
        }
        SectionRuleOutcome::InitFunc => {
            return Ok((
                SectionSlot::InitFunc(input_section_index),
                crate::part_id::UNMAPPED,
            ));
        }
        SectionRuleOutcome::NoteGnuProperty => {
            return Ok((
                SectionSlot::NoteGnuProperty(input_section_index),
                crate::part_id::UNMAPPED,
            ));
        }
        SectionRuleOutcome::Debug => {
            if args.should_strip_debug() && input_section.is_discardable() {
                return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
            }

            is_debug_info = input_section.is_discardable();

            part_id = PartId::CUSTOM_PLACEHOLDER;
            unloaded_section = UnloadedSection::new();
        }
        SectionRuleOutcome::DebugIndex => {
            P::handle_debug_index_section(
                obj,
                input_section_index,
                input_section,
                allocator,
                loaded_metrics,
            )?;
            return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
        }
        outcome @ (SectionRuleOutcome::Custom
        | SectionRuleOutcome::CustomKeep
        | SectionRuleOutcome::CustomNonAlloc) => {
            must_load |= matches!(outcome, SectionRuleOutcome::CustomKeep);
            // Relocations in sections that are already kept should still keep their targets alive.
            is_debug_info = matches!(outcome, SectionRuleOutcome::CustomNonAlloc)
                && !must_load
                && args.should_gc_sections();
            part_id = PartId::CUSTOM_PLACEHOLDER;
            unloaded_section = UnloadedSection::new();
            unloaded_section.start_stop_eligible = !section_name.starts_with(b".");
        }
        SectionRuleOutcome::RiscVAttribute => {
            return Ok((
                SectionSlot::RiscvVAttributes(input_section_index),
                crate::part_id::UNMAPPED,
            ));
        }
        SectionRuleOutcome::AArch64Attribute => {
            return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
        }
    }

    if part_id == PartId::CUSTOM_PLACEHOLDER {
        let identity_name = emit_relocs_name.unwrap_or(section_name);
        let custom_section = CustomSectionDetails {
            identity: P::section_identity(SectionName(identity_name), input_section),
            alignment,
            index: input_section_index,
        };

        obj.custom_sections.push(custom_section);
    }

    let slot = if should_merge_sections {
        let section_data =
            obj.common
                .object
                .section_data(input_section, allocator, loaded_metrics)?;

        if section_data.is_empty() {
            return Ok((SectionSlot::Discard, crate::part_id::UNMAPPED));
        }

        obj.string_merge_extras.push(StringMergeSectionExtra {
            index: input_section_index,
            section_data,
            is_strings: input_section.is_strings(),
            alignment,
            entsize: input_section.merge_entsize(),
        });

        SectionSlot::MergeStrings(StringMergeSectionSlot::new())
    } else if is_debug_info {
        must_load |= cached_alloc_group_member::<P>(
            obj.common.object,
            input_section_index,
            comdat_alloc_cache,
        )
        .is_none();
        SectionSlot::UnloadedDebugInfo {
            must_load,
            unloaded: unloaded_section,
        }
    } else if must_load {
        SectionSlot::MustLoad(unloaded_section)
    } else {
        SectionSlot::Unloaded(unloaded_section)
    };

    Ok((slot, part_id))
}

/// LLVM PGO/coverage and GCC gcov sections must survive `--gc-sections` and
/// `--orphan-handling=error` so `__start_`/`__stop_` instrumentation works.
fn is_profile_or_coverage_section(name: &[u8]) -> bool {
    name.starts_with(b"__llvm_prf_")
        || name.starts_with(b"__llvm_cov")
        || name.starts_with(b"__gcov_")
}

fn check_orphan_placement<P: EnginePlatform>(
    args: &P::Args,
    input_file: &impl std::fmt::Display,
    section_name: &[u8],
) -> Result<bool> {
    let name = String::from_utf8_lossy(section_name);
    match args.orphan_handling() {
        OrphanHandling::Place => Ok(false),
        OrphanHandling::Warn => {
            args.warning(format!(
                "orphan section '{name}' from '{input_file}' being placed in section '{name}'"
            ));
            Ok(false)
        }
        OrphanHandling::Error => {
            if is_profile_or_coverage_section(section_name) {
                return Ok(false);
            }
            bail!("unplaced orphan section '{name}' from '{input_file}'")
        }
        OrphanHandling::Discard => Ok(true),
    }
}

/// Lazily indexes COMDAT `SHT_GROUP` members to avoid O(N^2) section-table scans
/// when resolving objects with many `SHF_GROUP` debug sections.
pub(crate) fn cached_alloc_group_member<'data, P: EnginePlatform>(
    object: &P::File<'data>,
    section_index: SectionIndex,
    cache: &mut Option<hashbrown::HashMap<u32, Option<SectionIndex>>>,
) -> Option<SectionIndex> {
    let header = object.section(section_index).ok()?;
    if !header.is_group() {
        return None;
    }
    if header.is_alloc() {
        return object.alloc_group_member(section_index);
    }
    if let Ok(target) = u32::try_from(section_index.0) {
        let map = cache.get_or_insert_with(|| {
            let mut map = hashbrown::HashMap::new();
            for (_, members) in object.comdat_groups() {
                let first_alloc = members.iter().find_map(|m| {
                    let idx = SectionIndex(m.get(object::LittleEndian) as usize);
                    object
                        .section(idx)
                        .is_ok_and(|s| s.is_alloc())
                        .then_some(idx)
                });
                for m in members {
                    let raw = m.get(object::LittleEndian);
                    let idx = SectionIndex(raw as usize);
                    if !object.section(idx).is_ok_and(|s| s.is_alloc()) {
                        map.entry(raw).or_insert(first_alloc);
                    }
                }
            }
            map
        });
        if let Some(&alloc) = map.get(&target) {
            return alloc;
        }
    }
    object.alloc_group_member(section_index)
}

/// GNU `--emit-relocs` names copied reloc sections after the *output* section that
/// contains the target (`.data.rel.local` in `.data` → `.rela.data`), not the
/// input reloc name (`.rela.data.rel.local`).
fn emit_relocs_section_name<'data, P: EnginePlatform>(
    input_section: &P::SectionHeader,
    input_section_name: &'data [u8],
    object: &P::File<'data>,
    file_name: Option<SectionRuleInput>,
    rules: &SectionRules,
    output_sections: &OutputSections<'data, P>,
    allocator: &elyld_util::arena::Member<'data>,
    only_if_writable: &HashSet<crate::output_section_id::OutputSectionId>,
    name_cache: &mut hashbrown::HashMap<(&'static [u8], &'data [u8]), &'data [u8]>,
) -> Option<&'data [u8]> {
    let prefix = input_section.reloc_output_name_prefix()?;
    let target_idx = input_section.reloc_target_section_index()?;
    let target_name = object.section_name(target_idx).ok()?;
    let target_header = object.section(target_idx).ok()?;
    let target_output_name =
        match rules.lookup::<P>(target_name, file_name, target_header, only_if_writable) {
            SectionRuleOutcome::Section(info)
            | SectionRuleOutcome::SectionNonAlloc(info)
            | SectionRuleOutcome::SectionDebug(info)
            | SectionRuleOutcome::SortedSection(info) => {
                let primary = output_sections.primary_output_section(info.section_id);
                output_sections.name(primary)?.0
            }
            SectionRuleOutcome::Custom
            | SectionRuleOutcome::CustomKeep
            | SectionRuleOutcome::CustomNonAlloc
            | SectionRuleOutcome::Debug => target_name,
            SectionRuleOutcome::EhFrame => {
                let id = P::EH_FRAME_SECTION_ID?;
                output_sections.name(id)?.0
            }
            _ => return None,
        };
    if input_section_name.len() == prefix.len() + target_output_name.len()
        && input_section_name.starts_with(prefix)
        && &input_section_name[prefix.len()..] == target_output_name
    {
        return Some(input_section_name);
    }
    if let Some(&cached) = name_cache.get(&(prefix, target_output_name)) {
        return Some(cached);
    }
    let mut name = Vec::with_capacity(prefix.len() + target_output_name.len());
    name.extend_from_slice(prefix);
    name.extend_from_slice(target_output_name);
    let interned = allocator.alloc_slice_copy(&name);
    name_cache.insert((prefix, target_output_name), interned);
    Some(interned)
}

enum PartialLinkRelocOutcome<'data> {
    Discard,
    Keep(Option<&'data [u8]>),
}

/// In `-r` with a linker script, relocation sections follow their target section:
/// if the target is discarded (e.g. `/DISCARD/`), discard the reloc section too;
/// if the target is mapped to a script output section (e.g. `___ksymtab+foo` ->
/// `__ksymtab`), rename `.rela___ksymtab+foo` -> `.rela__ksymtab` so all relocs
/// for merged input sections combine into one `.rela` section with matching `sh_info`.
#[allow(clippy::too_many_arguments)]
fn partial_link_reloc_section_outcome<'data, P: EnginePlatform>(
    input_section: &P::SectionHeader,
    input_section_name: &'data [u8],
    object: &P::File<'data>,
    file_name: Option<SectionRuleInput>,
    rules: &SectionRules,
    output_sections: &OutputSections<'data, P>,
    allocator: &elyld_util::arena::Member<'data>,
    only_if_writable: &HashSet<crate::output_section_id::OutputSectionId>,
    args: &P::Args,
) -> PartialLinkRelocOutcome<'data> {
    let Some(prefix) = input_section.reloc_output_name_prefix() else {
        return PartialLinkRelocOutcome::Keep(None);
    };
    let Some(target_idx) = input_section.reloc_target_section_index() else {
        return PartialLinkRelocOutcome::Keep(None);
    };
    let Ok(target_name) = object.section_name(target_idx) else {
        return PartialLinkRelocOutcome::Keep(None);
    };
    let Ok(target_header) = object.section(target_idx) else {
        return PartialLinkRelocOutcome::Keep(None);
    };

    let target_partial = P::lookup_for_partial_link(target_name, target_header, args);
    if matches!(target_partial, SectionRuleOutcome::Discard) {
        return PartialLinkRelocOutcome::Discard;
    }
    if matches!(
        target_partial,
        SectionRuleOutcome::Section(info) if Some(info.section_id) == P::PARTIAL_SINGLETONS_ID
    ) {
        return PartialLinkRelocOutcome::Keep(None);
    }

    match rules.lookup::<P>(target_name, file_name, target_header, only_if_writable) {
        SectionRuleOutcome::Discard => PartialLinkRelocOutcome::Discard,
        SectionRuleOutcome::Section(info)
        | SectionRuleOutcome::SectionNonAlloc(info)
        | SectionRuleOutcome::SectionDebug(info)
        | SectionRuleOutcome::SortedSection(info) => {
            let primary = output_sections.primary_output_section(info.section_id);
            let Some(target_output_name) = output_sections.name(primary).map(|n| n.0) else {
                return PartialLinkRelocOutcome::Keep(None);
            };
            if input_section_name.len() == prefix.len() + target_output_name.len()
                && input_section_name.starts_with(prefix)
                && &input_section_name[prefix.len()..] == target_output_name
            {
                return PartialLinkRelocOutcome::Keep(Some(input_section_name));
            }
            let mut name = Vec::with_capacity(prefix.len() + target_output_name.len());
            name.extend_from_slice(prefix);
            name.extend_from_slice(target_output_name);
            PartialLinkRelocOutcome::Keep(Some(allocator.alloc_slice_copy(&name)))
        }
        _ => PartialLinkRelocOutcome::Keep(None),
    }
}

pub(super) fn populate_start_stop_sections<'data, P: EnginePlatform>(
    resolved: &[ResolvedGroup<'data, P>],
    section_part_ids: &[PartId],
    output_sections: &OutputSections<'data, P>,
    args: &P::Args,
    syn: &mut ResolvedSyntheticSymbols<'data, P>,
) {
    if !P::NEEDS_START_STOP_SECTION_GC || !args.should_gc_sections() {
        return;
    }

    let mut referenced_sections = output_sections.new_section_map::<bool>();
    let mut has_referenced_sections = false;

    for definition in &syn.symbol_definitions {
        if let Some(section_id) = definition.section_id() {
            *referenced_sections.get_mut(section_id) = true;
            has_referenced_sections = true;
        }
    }

    if !has_referenced_sections {
        return;
    }

    let start_stop_sections = syn.start_stop_sections.as_mut().unwrap();
    for group in resolved {
        for file in &group.files {
            let ResolvedFile::Object(s) = file else {
                continue;
            };

            let obj_part_ids = &section_part_ids[s.section_id_range.as_usize()];

            for custom_section in &s.custom_sections {
                let section_index = custom_section.index;

                let SectionSlot::Unloaded(unloaded) = s.sections[section_index.0] else {
                    continue;
                };

                if !unloaded.start_stop_eligible {
                    continue;
                }

                let section_id = obj_part_ids[section_index.0].output_section_id::<P>();
                if !*referenced_sections.get(section_id) {
                    continue;
                }

                let gc_unit = P::gc_unit_for_section(section_index);

                start_stop_sections
                    .get_mut(section_id)
                    .push(StartStopCandidate {
                        file_id: s.common.file_id,
                        gc_unit,
                    });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_profile_or_coverage_section;

    #[test]
    fn profile_and_coverage_section_names() {
        assert!(is_profile_or_coverage_section(b"__llvm_prf_cnts"));
        assert!(is_profile_or_coverage_section(b"__llvm_prf_data"));
        assert!(is_profile_or_coverage_section(b"__llvm_prf_names"));
        assert!(is_profile_or_coverage_section(b"__llvm_covmap"));
        assert!(is_profile_or_coverage_section(b"__llvm_covfun"));
        assert!(is_profile_or_coverage_section(b"__gcov_ctr"));
        assert!(!is_profile_or_coverage_section(b".text"));
        assert!(!is_profile_or_coverage_section(b"__llvm_prf"));
        assert!(!is_profile_or_coverage_section(b"__gcov"));
    }
}
