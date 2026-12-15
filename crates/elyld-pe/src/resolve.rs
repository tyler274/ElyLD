//! COFF symbol resolution, COMDAT deduplication, lazy archive extraction, and section GC.

use crate::input::{
    ComdatSelection, InputSymbol, LazyArchive, LoadedInputs, ParsedObject, PeMachine, SymbolRecord,
};
use elyld_args::coff::{CoffArgs, Subsystem};
use elyld_error::error::Result;
use elyld_error::{bail, ensure};
use hashbrown::{HashMap, HashSet};
use indexmap::IndexMap;
use object::pe;
use std::collections::VecDeque;

/// Globally unique identifier for a parsed input section `(object_index, section_index)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SectionRef {
    pub obj_idx: usize,
    pub sec_idx: usize,
}

/// Resolved target of a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedSymbol {
    /// Defined at `offset` bytes inside input section `sec`.
    Section { sec: SectionRef, offset: u32 },
    /// Common (uninitialized BSS) symbol allocated in the synthesized common BSS area.
    Common { common_idx: usize },
    /// Absolute constant symbol (`IMAGE_SYM_ABSOLUTE`, e.g. `@feat.00`).
    Absolute(u64),
    /// Synthesized `__ImageBase` symbol at RVA 0 (`VA = ImageBase`).
    ImageBase,
}

/// Allocated common (tentative BSS) symbol.
#[derive(Debug, Clone)]
pub struct CommonSymbol {
    pub name: String,
    pub size: u32,
    pub align: u32,
}

#[derive(Debug, Clone)]
enum GlobalDef {
    Strong {
        sec: SectionRef,
        offset: u32,
        comdat: Option<ComdatSelection>,
        sec_size: u32,
    },
    Common {
        common_idx: usize,
    },
    Absolute(u64),
    Weak {
        obj_idx: usize,
        default_sym_idx: usize,
    },
    ImageBase,
}

/// Complete resolved object graph ready for PE section layout.
#[derive(Debug)]
pub struct ResolvedImage {
    pub machine: PeMachine,
    pub objects: Vec<ParsedObject>,
    /// Live sections in deterministic discovery order.
    pub live_sections: Vec<SectionRef>,
    /// Set of live sections for O(1) lookup.
    pub live_section_set: HashSet<SectionRef>,
    /// Synthesized common/BSS symbols (allocated if referenced).
    pub commons: Vec<CommonSymbol>,
    /// Final resolved external symbol table.
    pub globals: HashMap<String, ResolvedSymbol>,
    /// Entry point symbol name and resolved target.
    pub entry_name: String,
    pub entry_target: ResolvedSymbol,
}

impl ResolvedImage {
    /// Resolves COFF symbol `sym_idx` within `obj_idx` to its final [`ResolvedSymbol`].
    pub fn resolve_obj_symbol(&self, obj_idx: usize, sym_idx: usize) -> Result<ResolvedSymbol> {
        let obj = &self.objects[obj_idx];
        let InputSymbol::Defined(rec) = obj.symbols.get(sym_idx).ok_or_else(|| {
            elyld_error::error!("invalid symbol index {sym_idx} in `{}`", obj.name)
        })?
        else {
            bail!(
                "relocation references auxiliary symbol slot {sym_idx} in `{}`",
                obj.name
            );
        };
        resolve_record(rec, obj_idx, &self.objects, &self.globals, 0)
    }
}

fn resolve_record(
    rec: &SymbolRecord,
    obj_idx: usize,
    objects: &[ParsedObject],
    globals: &HashMap<String, ResolvedSymbol>,
    depth: usize,
) -> Result<ResolvedSymbol> {
    ensure!(
        depth < 16,
        "cyclic weak external symbol chain while resolving `{}`",
        rec.name
    );

    if rec.is_absolute() {
        return Ok(ResolvedSymbol::Absolute(u64::from(rec.value)));
    }

    // File-local / static / section symbols resolve directly inside their defining object.
    if !rec.is_external() && !rec.is_weak_external() {
        if let Some(sec_idx) = rec.section_idx() {
            return Ok(ResolvedSymbol::Section {
                sec: SectionRef { obj_idx, sec_idx },
                offset: rec.value,
            });
        }
        bail!(
            "local symbol `{}` in `{}` has invalid section number {}",
            rec.name,
            objects[obj_idx].name,
            rec.section_number
        );
    }

    // External and weak external symbols resolve via the global symbol table first so COMDAT
    // deduplication and strong overrides apply uniformly.
    if let Some(&target) = globals.get(&rec.name) {
        return Ok(target);
    }

    if rec.is_weak_external()
        && let Some(default_idx) = rec.weak_default_sym
        && let Some(InputSymbol::Defined(default_rec)) = objects[obj_idx].symbols.get(default_idx)
    {
        return resolve_record(default_rec, obj_idx, objects, globals, depth + 1);
    }

    bail!(
        "undefined symbol `{}` referenced by `{}`",
        rec.name,
        objects[obj_idx].name
    )
}

/// Resolves symbols across direct COFF inputs and lazy archives, deduplicates COMDATs, and
/// performs reachability GC from the entry point (when `args.gc_sections` is enabled).
pub fn resolve_inputs(args: &CoffArgs, loaded: LoadedInputs) -> Result<ResolvedImage> {
    let _span = tracing::info_span!("Resolve PE/COFF symbols").entered();

    let entry_name = determine_entry_name(args);
    let mut state = ResolverState::new(loaded.machine, loaded.archives);

    // Register all direct objects first.
    let direct_count = loaded.objects.len();
    for obj in loaded.objects {
        state.add_object(obj)?;
    }

    // Ensure the entry point is available (may live in an archive).
    state.ensure_symbol_loaded(&entry_name)?;

    let mut live_sections: Vec<SectionRef> = Vec::new();
    let mut live_section_set: HashSet<SectionRef> = HashSet::new();
    let mut worklist: VecDeque<SectionRef> = VecDeque::new();

    let enqueue = |sec: SectionRef,
                   objects: &[ParsedObject],
                   discarded: &HashSet<SectionRef>,
                   live_set: &mut HashSet<SectionRef>,
                   live_vec: &mut Vec<SectionRef>,
                   queue: &mut VecDeque<SectionRef>| {
        if discarded.contains(&sec) {
            return;
        }
        let Some(obj) = objects.get(sec.obj_idx) else {
            return;
        };
        let Some(input_sec) = obj.sections.get(sec.sec_idx) else {
            return;
        };
        if input_sec.discard {
            return;
        }
        if live_set.insert(sec) {
            live_vec.push(sec);
            queue.push_back(sec);
        }
    };

    // Seed roots: entry point symbol, CLI `/INCLUDE:` symbols, and (for every loaded object)
    // non-COMDAT sections (matching `lld-link` `/OPT:REF`, which preserves `#[used]` sections
    // such as `.sbat`, `.osrel`, `.cmdline`, `.uname`) + `.drectve` `/INCLUDE:` symbols.
    let mut pending_include_syms: VecDeque<String> = VecDeque::new();
    pending_include_syms.push_back(entry_name.clone());
    for sym in &args.include_symbols {
        pending_include_syms.push_back(sym.clone());
    }

    let mut seeded_objects: usize = 0;

    let seed_new_objects = |seeded: &mut usize,
                            state: &ResolverState,
                            gc_sections: bool,
                            direct_count: usize,
                            live_set: &mut HashSet<SectionRef>,
                            live_vec: &mut Vec<SectionRef>,
                            queue: &mut VecDeque<SectionRef>,
                            includes: &mut VecDeque<String>| {
        while *seeded < state.objects.len() {
            let obj_idx = *seeded;
            *seeded += 1;
            let obj = &state.objects[obj_idx];
            for inc in &obj.include_directives {
                includes.push_back(inc.clone());
            }
            for (sec_idx, sec) in obj.sections.iter().enumerate() {
                if sec.discard || sec.size == 0 {
                    continue;
                }
                let keep_as_root = !sec.is_comdat() || (!gc_sections && obj_idx < direct_count);
                if keep_as_root {
                    enqueue(
                        SectionRef { obj_idx, sec_idx },
                        &state.objects,
                        &state.discarded_comdats,
                        live_set,
                        live_vec,
                        queue,
                    );
                }
            }
        }
    };

    seed_new_objects(
        &mut seeded_objects,
        &state,
        args.gc_sections,
        direct_count,
        &mut live_section_set,
        &mut live_sections,
        &mut worklist,
        &mut pending_include_syms,
    );

    // Reachability walk with on-demand archive member extraction.
    loop {
        while let Some(inc_sym) = pending_include_syms.pop_front() {
            state.ensure_symbol_loaded(&inc_sym)?;
            if let Some(target_sec) = state.section_of_symbol(&inc_sym)? {
                enqueue(
                    target_sec,
                    &state.objects,
                    &state.discarded_comdats,
                    &mut live_section_set,
                    &mut live_sections,
                    &mut worklist,
                );
            }
            seed_new_objects(
                &mut seeded_objects,
                &state,
                args.gc_sections,
                direct_count,
                &mut live_section_set,
                &mut live_sections,
                &mut worklist,
                &mut pending_include_syms,
            );
        }

        let Some(sec_ref) = worklist.pop_front() else {
            break;
        };

        // Pull in any ASSOCIATIVE COMDAT sections attached to `sec_ref` in the same object.
        if let Some(children) = state.associative_children.get(&sec_ref).cloned() {
            for child in children {
                enqueue(
                    child,
                    &state.objects,
                    &state.discarded_comdats,
                    &mut live_section_set,
                    &mut live_sections,
                    &mut worklist,
                );
            }
        }

        // Snapshot relocation targets for this section before mutating `state` (archive extraction
        // may push new objects into `state.objects`).
        let reloc_syms: Vec<usize> = state.objects[sec_ref.obj_idx].sections[sec_ref.sec_idx]
            .relocations
            .iter()
            .map(|r| r.symbol_index)
            .collect();

        for sym_idx in reloc_syms {
            let Some(InputSymbol::Defined(rec)) =
                state.objects[sec_ref.obj_idx].symbols.get(sym_idx).cloned()
            else {
                continue;
            };

            if rec.is_absolute() {
                continue;
            }

            if !rec.is_external() && !rec.is_weak_external() {
                if let Some(target_sec_idx) = rec.section_idx() {
                    enqueue(
                        SectionRef {
                            obj_idx: sec_ref.obj_idx,
                            sec_idx: target_sec_idx,
                        },
                        &state.objects,
                        &state.discarded_comdats,
                        &mut live_section_set,
                        &mut live_sections,
                        &mut worklist,
                    );
                }
                continue;
            }

            // External or weak external: try extracting from archives if not yet strongly defined.
            state.ensure_symbol_loaded(&rec.name)?;
            seed_new_objects(
                &mut seeded_objects,
                &state,
                args.gc_sections,
                direct_count,
                &mut live_section_set,
                &mut live_sections,
                &mut worklist,
                &mut pending_include_syms,
            );

            if let Some(target_sec) = state.section_of_symbol(&rec.name)? {
                enqueue(
                    target_sec,
                    &state.objects,
                    &state.discarded_comdats,
                    &mut live_section_set,
                    &mut live_sections,
                    &mut worklist,
                );
            } else if rec.is_weak_external()
                && let Some(default_idx) = rec.weak_default_sym
                && let Some(target_sec) =
                    state.section_of_local_or_global(sec_ref.obj_idx, default_idx)?
            {
                enqueue(
                    target_sec,
                    &state.objects,
                    &state.discarded_comdats,
                    &mut live_section_set,
                    &mut live_sections,
                    &mut worklist,
                );
            }
        }
    }

    // Finalize global symbol map (resolving weak externals to their concrete targets).
    let mut final_globals: HashMap<String, ResolvedSymbol> =
        HashMap::with_capacity(state.globals.len());
    for (name, def) in &state.globals {
        match def {
            GlobalDef::Strong { sec, offset, .. } => {
                final_globals.insert(
                    name.clone(),
                    ResolvedSymbol::Section {
                        sec: *sec,
                        offset: *offset,
                    },
                );
            }
            GlobalDef::Common { common_idx } => {
                final_globals.insert(
                    name.clone(),
                    ResolvedSymbol::Common {
                        common_idx: *common_idx,
                    },
                );
            }
            GlobalDef::Absolute(val) => {
                final_globals.insert(name.clone(), ResolvedSymbol::Absolute(*val));
            }
            GlobalDef::ImageBase => {
                final_globals.insert(name.clone(), ResolvedSymbol::ImageBase);
            }
            GlobalDef::Weak { .. } => {
                // Resolved in second pass below.
            }
        }
    }

    // Resolve weak externals deterministically in sorted order (bounded fixed-point for chained
    // weak externals so HashMap iteration order cannot affect resolution).
    let mut weak_entries: Vec<(&str, usize, usize)> = state
        .globals
        .iter()
        .filter_map(|(name, def)| match def {
            GlobalDef::Weak {
                obj_idx,
                default_sym_idx,
            } => Some((name.as_str(), *obj_idx, *default_sym_idx)),
            _ => None,
        })
        .collect();
    weak_entries.sort_unstable_by_key(|&(name, _, _)| name);

    for _ in 0..16 {
        let mut progressed = false;
        for &(name, obj_idx, default_sym_idx) in &weak_entries {
            if final_globals.contains_key(name) {
                continue;
            }
            if let Some(InputSymbol::Defined(default_rec)) =
                state.objects[obj_idx].symbols.get(default_sym_idx)
                && let Ok(resolved) =
                    resolve_record(default_rec, obj_idx, &state.objects, &final_globals, 0)
            {
                final_globals.insert(name.to_owned(), resolved);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let entry_target = *final_globals.get(&entry_name).ok_or_else(|| {
        elyld_error::error!("entry point symbol `{entry_name}` is not defined in any input")
    })?;

    // Verify all relocations in live sections resolve cleanly now (gives clear diagnostics early).
    for &sec_ref in &live_sections {
        let obj = &state.objects[sec_ref.obj_idx];
        let sec = &obj.sections[sec_ref.sec_idx];
        for reloc in &sec.relocations {
            let InputSymbol::Defined(rec) =
                obj.symbols.get(reloc.symbol_index).ok_or_else(|| {
                    elyld_error::error!(
                        "relocation references out-of-bounds symbol index {} in `{}`",
                        reloc.symbol_index,
                        obj.name
                    )
                })?
            else {
                bail!(
                    "relocation references auxiliary symbol slot {} in `{}`",
                    reloc.symbol_index,
                    obj.name
                );
            };
            let target = resolve_record(rec, sec_ref.obj_idx, &state.objects, &final_globals, 0)?;
            if let ResolvedSymbol::Section {
                sec: target_sec, ..
            } = target
            {
                ensure!(
                    live_section_set.contains(&target_sec),
                    "live section `{}` in `{}` references discarded section `{}` in `{}` via `{}`",
                    sec.name,
                    obj.name,
                    state.objects[target_sec.obj_idx].sections[target_sec.sec_idx].name,
                    state.objects[target_sec.obj_idx].name,
                    rec.name
                );
            }
        }
    }

    Ok(ResolvedImage {
        machine: state.machine,
        objects: state.objects,
        live_sections,
        live_section_set,
        commons: state.commons.into_values().collect(),
        globals: final_globals,
        entry_name,
        entry_target,
    })
}

fn determine_entry_name(args: &CoffArgs) -> String {
    if let Some(entry) = &args.entry {
        return entry.clone();
    }
    match args.subsystem {
        Some(
            Subsystem::EfiApplication
            | Subsystem::EfiBootServiceDriver
            | Subsystem::EfiRuntimeDriver
            | Subsystem::EfiRom,
        ) => "efi_main".to_owned(),
        Some(Subsystem::Windows) => "WinMainCRTStartup".to_owned(),
        Some(Subsystem::Console) | None => "mainCRTStartup".to_owned(),
    }
}

struct ResolverState {
    machine: PeMachine,
    objects: Vec<ParsedObject>,
    archives: Vec<LazyArchive>,
    globals: HashMap<String, GlobalDef>,
    commons: IndexMap<String, CommonSymbol>,
    discarded_comdats: HashSet<SectionRef>,
    associative_children: HashMap<SectionRef, Vec<SectionRef>>,
}

impl ResolverState {
    fn new(machine: PeMachine, archives: Vec<LazyArchive>) -> Self {
        let mut globals = HashMap::new();
        globals.insert("__ImageBase".to_owned(), GlobalDef::ImageBase);
        Self {
            machine,
            objects: Vec::new(),
            archives,
            globals,
            commons: IndexMap::new(),
            discarded_comdats: HashSet::new(),
            associative_children: HashMap::new(),
        }
    }

    fn add_object(&mut self, obj: ParsedObject) -> Result {
        let obj_idx = self.objects.len();

        // Index ASSOCIATIVE COMDAT relationships within this object.
        for (sec_idx, sec) in obj.sections.iter().enumerate() {
            if !sec.discard
                && let Some(ComdatSelection::Associative { parent_section }) = sec.comdat
            {
                let parent = SectionRef {
                    obj_idx,
                    sec_idx: parent_section,
                };
                self.associative_children
                    .entry(parent)
                    .or_default()
                    .push(SectionRef { obj_idx, sec_idx });
            }
        }

        // Register external / weak-external / common / absolute symbols.
        for sym in &obj.symbols {
            let InputSymbol::Defined(rec) = sym else {
                continue;
            };
            if rec.name.is_empty() {
                continue;
            }

            if rec.is_weak_external() {
                if let Some(default_sym_idx) = rec.weak_default_sym {
                    self.globals
                        .entry(rec.name.clone())
                        .or_insert(GlobalDef::Weak {
                            obj_idx,
                            default_sym_idx,
                        });
                }
                continue;
            }

            if !rec.is_external() {
                continue;
            }

            if rec.is_undefined() {
                continue;
            }

            if rec.is_absolute() {
                let val = u64::from(rec.value);
                self.globals
                    .entry(rec.name.clone())
                    .or_insert(GlobalDef::Absolute(val));
                continue;
            }

            if rec.is_common() {
                let size = rec.value;
                let align = size.next_power_of_two().clamp(1, 16);
                match self.globals.get(&rec.name) {
                    Some(GlobalDef::Strong { .. } | GlobalDef::ImageBase) => {}
                    Some(GlobalDef::Common { common_idx }) => {
                        if let Some((_, common)) = self.commons.get_index_mut(*common_idx) {
                            common.size = common.size.max(size);
                            common.align = common.align.max(align);
                        }
                    }
                    _ => {
                        let common_idx = self.commons.len();
                        self.commons.insert(
                            rec.name.clone(),
                            CommonSymbol {
                                name: rec.name.clone(),
                                size,
                                align,
                            },
                        );
                        self.globals
                            .insert(rec.name.clone(), GlobalDef::Common { common_idx });
                    }
                }
                continue;
            }

            let Some(sec_idx) = rec.section_idx() else {
                continue;
            };
            let Some(sec) = obj.sections.get(sec_idx) else {
                continue;
            };
            if sec.discard {
                continue;
            }

            let sec_ref = SectionRef { obj_idx, sec_idx };
            let new_def = GlobalDef::Strong {
                sec: sec_ref,
                offset: rec.value,
                comdat: sec.comdat,
                sec_size: sec.size,
            };

            match self.globals.get(&rec.name).cloned() {
                None | Some(GlobalDef::Weak { .. } | GlobalDef::Common { .. }) => {
                    self.globals.insert(rec.name.clone(), new_def);
                }
                Some(GlobalDef::Strong {
                    sec: prev_sec,
                    comdat: prev_comdat,
                    sec_size: prev_size,
                    ..
                }) => {
                    if prev_sec == sec_ref {
                        continue;
                    }
                    match (prev_comdat, sec.comdat) {
                        (
                            Some(
                                ComdatSelection::Any
                                | ComdatSelection::SameSize
                                | ComdatSelection::ExactMatch,
                            ),
                            _,
                        )
                        | (
                            _,
                            Some(
                                ComdatSelection::Any
                                | ComdatSelection::SameSize
                                | ComdatSelection::ExactMatch,
                            ),
                        ) => {
                            self.discarded_comdats.insert(sec_ref);
                        }
                        (Some(ComdatSelection::Largest), _)
                        | (_, Some(ComdatSelection::Largest)) => {
                            if sec.size > prev_size {
                                self.discarded_comdats.insert(prev_sec);
                                self.globals.insert(rec.name.clone(), new_def);
                            } else {
                                self.discarded_comdats.insert(sec_ref);
                            }
                        }
                        // Allow duplicate definitions of `IMAGE_SCN_LNK_COMDAT` sections when
                        // linking archives / compiler_builtins that mark duplicates with
                        // `NODUPLICATES` vs same-section aliases.
                        _ if (sec.characteristics & pe::IMAGE_SCN_LNK_COMDAT.0) != 0
                            && (self.objects[prev_sec.obj_idx].sections[prev_sec.sec_idx]
                                .characteristics
                                & pe::IMAGE_SCN_LNK_COMDAT.0)
                                != 0 =>
                        {
                            self.discarded_comdats.insert(sec_ref);
                        }
                        _ => {
                            bail!(
                                "duplicate symbol `{}` defined in `{}` and `{}`",
                                rec.name,
                                self.objects[prev_sec.obj_idx].name,
                                obj.name
                            );
                        }
                    }
                }
                Some(GlobalDef::Absolute(_) | GlobalDef::ImageBase) => {
                    // Keep existing linker-synthesized or absolute definition unless overridden.
                }
            }
        }

        self.objects.push(obj);
        Ok(())
    }

    /// If `name` is not yet strongly defined in `self.globals`, searches loaded archives in CLI
    /// order and extracts the first member that defines `name`.
    fn ensure_symbol_loaded(&mut self, name: &str) -> Result {
        if matches!(
            self.globals.get(name),
            Some(
                GlobalDef::Strong { .. }
                    | GlobalDef::Common { .. }
                    | GlobalDef::Absolute(_)
                    | GlobalDef::ImageBase
            )
        ) {
            return Ok(());
        }

        for archive_idx in 0..self.archives.len() {
            let Some(locs) = self.archives[archive_idx].symbol_index.get(name).cloned() else {
                continue;
            };
            for loc in locs {
                if let Some(obj) = self.archives[archive_idx].extract_member(&loc, self.machine)? {
                    self.add_object(obj)?;
                }
                if matches!(
                    self.globals.get(name),
                    Some(
                        GlobalDef::Strong { .. }
                            | GlobalDef::Common { .. }
                            | GlobalDef::Absolute(_)
                    )
                ) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn section_of_symbol(&mut self, name: &str) -> Result<Option<SectionRef>> {
        match self.globals.get(name).cloned() {
            Some(GlobalDef::Strong { sec, .. }) => Ok(Some(sec)),
            Some(GlobalDef::Weak {
                obj_idx,
                default_sym_idx,
            }) => self.section_of_local_or_global(obj_idx, default_sym_idx),
            _ => Ok(None),
        }
    }

    fn section_of_local_or_global(
        &mut self,
        obj_idx: usize,
        sym_idx: usize,
    ) -> Result<Option<SectionRef>> {
        let Some(InputSymbol::Defined(rec)) = self.objects[obj_idx].symbols.get(sym_idx).cloned()
        else {
            return Ok(None);
        };
        if !rec.is_external() && !rec.is_weak_external() {
            return Ok(rec
                .section_idx()
                .map(|sec_idx| SectionRef { obj_idx, sec_idx }));
        }
        self.ensure_symbol_loaded(&rec.name)?;
        match self.globals.get(&rec.name).cloned() {
            Some(GlobalDef::Strong { sec, .. }) => Ok(Some(sec)),
            _ => Ok(None),
        }
    }
}
