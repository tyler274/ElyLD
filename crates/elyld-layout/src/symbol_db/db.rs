#[cfg(not(all(feature = "plugins", unix)))]
use super::load::linker_plugin_disabled_error;
use super::load::{SymbolVecWriters, num_symbol_hash_buckets, populate_symbol_db, read_symbols};
use super::select::{SymbolPrioritySelector, SymbolStrength, Visibility, is_mapping_symbol_name};
use super::{AtomicSymbolId, SymbolId, SymbolIdRange, SymbolNameDisplay};
use crate::grouping::{Group, LoadedStubLibrary, SequencedInput, UnsequencedLtoInput};
use crate::layout_rules::LayoutRulesBuilder;
use crate::output_section_id::{OutputSectionId, OutputSections};
use crate::parsing::{InternalSymDefInfo, ParsedInputObject, SyntheticSymbols};
use crate::part_id::PartId;
use crate::resolution::{ResolvedFile, ResolvedGroup, ResolvedSyntheticSymbols};
use crate::symbol::{PreHashedSymbolName, UnversionedSymbolName, VersionedSymbolName};
use crate::{EnginePlatform, grouping, parsing, timing_phase, verbose_timing_phase};
use elyld_args::InputLinkerScript;
use elyld_error::error::Result;
use elyld_platform::output_section_map::OutputSectionMap;
use elyld_platform::value_flags::{FlagsForSymbol, PerSymbolFlags, ValueFlags};
use elyld_platform::{
    Args, EntryPoint, FileId, ObjectFile, OutputKind, PRELUDE_FILE_ID, Platform, SectionHeader,
    Symbol,
};
use elyld_scripts::export_list::ExportList;
use elyld_scripts::linker_script::{Command, SectionCommand};
use elyld_scripts::version_script::{
    RustVersionScript, VersionScript, combine_version_script_bodies,
};
use elyld_util::hash::{PassThroughHashMap, PreHashed};
use elyld_util::sharding::ShardKey;
use hashbrown::{HashMap, HashSet, hash_map};
use itertools::Itertools;
use rayon::iter::{IntoParallelRefIterator, IntoParallelRefMutIterator, ParallelIterator};
use std::mem::take;
use std::sync::atomic::AtomicU32;
use symbolic_demangle::demangle;

#[derive(Default)]
pub struct LoadedInputs<'data, P: Platform> {
    /// The results of parsing all the input files and archive entries. We defer checking for
    /// success until later, since otherwise a parse error would mean that the save-dir mechanism
    /// wouldn't capture all the input files.
    pub objects: Vec<Result<Box<ParsedInputObject<'data, P>>>>,

    pub linker_scripts: Vec<InputLinkerScript<'data>>,

    pub stub_libraries: Vec<LoadedStubLibrary<'data>>,

    /// Claimed LTO inputs paired with the number of regular objects seen before each input
    /// in command-line order, so `create_groups` places `Group::LtoInputs` at their true
    /// command-line positions relative to objects and archives.
    pub lto_objects: Vec<(usize, Result<Box<UnsequencedLtoInput<'data>>>)>,

    /// Number of regular objects seen on the command line before the first LTO input. Used to
    /// place plugin codegen at that position (#1935).
    pub objects_before_first_lto: Option<usize>,
}

#[derive(Debug)]
pub struct SymbolDb<'data, P: Platform> {
    pub args: &'data P::Args,

    pub groups: Vec<Group<'data, P>>,

    pub(super) buckets: Vec<SymbolBucket<'data>>,

    /// Which file each symbol ID belongs to.
    symbol_file_ids: Vec<FileId>,

    /// Mapping from symbol IDs to the canonical definition of that symbol. For global symbols that
    /// were selected as the definition and for all locals, this will point to itself. e.g. the
    /// value at index 5 will be the symbol ID 5.
    symbol_definitions: Vec<SymbolId>,

    /// A loaded DSO (or a transitive `DT_NEEDED` dependency of one) can still satisfy other DSOs
    /// after a regular definition wins. Stored on `SymbolDb` rather than per `SymbolBucket`
    /// because `foo` and `foo@V` hash into different buckets when `available_threads() > 1`
    /// (`VersionedSymbolName` XORs the version hash). Keep the original lookup ID and namespace,
    /// since `foo` and `foo@@V` can share an ID.
    pub(super) shadowed_dynamic_definitions: HashSet<(SymbolId, bool)>,

    /// The names of symbols that mark the start / stop of sections. These are indexed by the
    /// offset into the SyntheticSymbols' symbol IDs.
    start_stop_symbol_names: Vec<UnversionedSymbolName<'data>>,

    pub version_script: VersionScript<'data>,
    pub export_list: Option<ExportList<'data>>,

    pub incremental: bool,

    /// The name of the entry symbol if overridden by a linker script.
    entry: Option<&'data [u8]>,
    /// `-T` replaced the built-in script and no script named `ENTRY`. Shared objects
    /// then keep `e_entry` at 0. Executables still default to `_start`, unless the
    /// script also has `PHDRS`.
    suppress_default_entry: bool,
    /// A `-T` script defined `PHDRS` and no `ENTRY`. Executables then keep `e_entry` 0.
    pub script_defines_phdrs: bool,
    /// A `-T` script has `SECTIONS` and no `ENTRY`. Used to keep `e_entry` at
    /// the address the script gave `.text`.
    pub script_has_sections: bool,
    /// `.text` has an explicit VMA, or the script is an `OVERLAY`. `_start` is
    /// not a GC root. A plain `SECTIONS` script still roots `_start`.
    script_omits_entry_symbol: bool,
    /// `/DISCARD/` matched `.dynamic` / `.dynsym` / `.gnu.hash`.
    pub discard_dynamic_sections: bool,
    /// Dynamic inputs whose `DT_NEEDED` is the interpreter. Those entries are
    /// written by the epilogue so `ld-linux` follows the libraries named on the
    /// link line. Groups are written in parallel, so the count is shared.
    pub deferred_dt_needed: AtomicU32,

    pub output_kind: OutputKind,
    /// For common symbols whose declarations disagree on alignment, the strictest alignment among
    /// them, if it's stricter than that of the selected declaration. Keyed by the selected
    /// declaration.
    pub common_alignments: HashMap<SymbolId, elyld_util::alignment::Alignment>,
    pub herd: &'data elyld_util::arena::Herd,

    /// The next input section ID to assign. Updated by `create_groups` so that subsequent calls
    /// (e.g. for LTO output objects) continue from where the previous call left off.
    pub next_input_section_id: elyld_util::input_section_id::InputSectionId,

    /// Output part IDs for all input sections across all files, indexed by `InputSectionId`.
    /// Populated after section resolution and `assign_section_ids`. Note that for non-loaded
    /// sections, this will indicate the part that the section would have been placed in had it
    /// been loaded.
    pub section_part_ids: Vec<PartId>,

    /// Link-order assigned to plugin codegen objects so they are placed where the first LTO
    /// input appeared on the command line (#1935). SymbolIds stay at the end of the ID space.
    pub plugin_codegen_link_order: Option<u32>,
}

/// Borrows from a SymbolDb, but allows temporary atomic access to some of the tables. These tables
/// are returned to the original SymbolDb when the AtomicSymbolDb is dropped. If the AtomicSymbolDb
/// gets leaked, then the tables in the original SymbolDb will remain empty. Provides some, but not
/// all of the APIs provided by SymbolDb.
pub(super) struct AtomicSymbolDb<'data, 'db, P: Platform> {
    pub(super) db: &'db mut SymbolDb<'data, P>,
    definitions: Vec<AtomicSymbolId>,
}

#[derive(Debug)]
pub(super) struct SymbolBucket<'data> {
    /// Mapping from global symbol names to a symbol ID with that name. If there are multiple
    /// globals with the same name, then this will point to the one we encountered first, which may
    /// not be the selected definition. In order to find the selected definition, you still need to
    /// look at `symbol_definitions`.
    pub(super) name_to_id: PassThroughHashMap<UnversionedSymbolName<'data>, SymbolId>,

    pub(super) versioned_name_to_id: PassThroughHashMap<VersionedSymbolName<'data>, SymbolId>,

    /// Global symbols that have multiple definitions keyed by the first symbol with that name.
    pub(super) alternative_definitions: HashMap<SymbolId, Vec<SymbolId>>,

    /// Alternative definitions, but only for versioned symbols. This might be more efficient with
    /// a proper multi-map that doesn't need a separate Vec for each value, however we don't
    /// expect many entries here.
    pub(super) alternative_versioned_definitions: HashMap<SymbolId, Vec<SymbolId>>,
}

/// A global symbol that hasn't been put into our database yet.
#[derive(Clone, Copy)]
pub(super) struct PendingSymbol<'data> {
    pub(super) symbol_id: SymbolId,
    pub(super) name: PreHashed<UnversionedSymbolName<'data>>,
}

#[derive(Clone, Copy)]
pub(super) struct PendingVersionedSymbol<'data> {
    pub(super) symbol_id: SymbolId,
    pub(super) name: PreHashed<VersionedSymbolName<'data>>,
}
impl<'data, P: Platform> SymbolDb<'data, P> {
    /// If the version script is optimized fur rust, we downgraded all symbols to local visibility.
    /// This promotes symbols marked for global visibility in a Rust version script back to global.
    /// Also adds the non-interposable flag to all local symbols.
    pub fn handle_rust_version_script(
        &self,
        rust_vscript: &RustVersionScript<'data>,
        per_symbol_flags: &mut PerSymbolFlags,
    ) {
        verbose_timing_phase!("Upgrade locals for export");
        let atomic_per_symbol_flags = per_symbol_flags.borrow_atomic();

        rust_vscript.global.par_iter().for_each(|symbol| {
            let prehashed = UnversionedSymbolName::prehashed(symbol);
            if let Some(symbol_id) = self.get_unversioned(&prehashed) {
                atomic_per_symbol_flags
                    .get_atomic(self.definition(symbol_id))
                    .remove(ValueFlags::DOWNGRADE_TO_LOCAL);
            }
        });

        // Don't forget to add the non-interposable flag the local symbols.
        // We couldn't do this earlier as we didn't know which symbols would remain
        // local.
        per_symbol_flags
            .flags_mut()
            .par_iter_mut()
            .for_each(|flags| {
                let flags_val = flags.get();
                if flags_val.is_downgraded_to_local() {
                    *flags = (flags_val | ValueFlags::NON_INTERPOSABLE).raw();
                }
            });
    }

    pub fn new(
        args: &'data P::Args,
        output_kind: OutputKind,
        version_script_data: Option<elyld_scripts::ScriptData<'data>>,
        export_list_data: Option<elyld_scripts::ScriptData<'data>>,
        herd: &'data elyld_util::arena::Herd,
    ) -> Result<Self> {
        let version_script = version_script_data
            .map(VersionScript::parse)
            .transpose()?
            .unwrap_or_default();

        let export_list = export_list_data.map(ExportList::parse).transpose()?;

        let num_buckets = num_symbol_hash_buckets(args);
        let mut buckets = Vec::new();
        buckets.resize_with(num_buckets, || SymbolBucket {
            name_to_id: Default::default(),
            versioned_name_to_id: Default::default(),
            alternative_definitions: HashMap::new(),
            alternative_versioned_definitions: HashMap::new(),
        });

        let mut symbol_db = SymbolDb {
            args,
            buckets,
            symbol_file_ids: Vec::new(),
            symbol_definitions: Vec::new(),
            shadowed_dynamic_definitions: HashSet::new(),
            groups: Vec::new(),
            start_stop_symbol_names: Default::default(),
            version_script,
            export_list,
            incremental: false,
            entry: None,
            suppress_default_entry: false,
            script_defines_phdrs: false,
            script_has_sections: false,
            script_omits_entry_symbol: false,
            discard_dynamic_sections: false,
            deferred_dt_needed: AtomicU32::new(0),
            output_kind,
            common_alignments: HashMap::new(),
            herd,
            section_part_ids: Vec::new(),
            next_input_section_id: elyld_util::input_section_id::InputSectionId::from_usize(0),
            plugin_codegen_link_order: None,
        };

        for symbol in args.force_export_symbol_names() {
            symbol_db
                .export_list
                .get_or_insert_default()
                .add_symbol(symbol, true)?;
        }

        Ok(symbol_db)
    }

    pub fn add_inputs(
        &mut self,
        per_symbol_flags: &mut PerSymbolFlags,
        output_sections: &mut OutputSections<'data, P>,
        layout_rules_builder: &mut LayoutRulesBuilder<'data>,
        loaded: LoadedInputs<'data, P>,
    ) -> Result
    where
        P: EnginePlatform,
    {
        timing_phase!("Load inputs into symbol DB");

        let parsed_objects = loaded.objects.into_iter().try_collect()?;

        let processed_linker_scripts = parsing::process_linker_scripts(
            &loaded.linker_scripts,
            output_sections,
            layout_rules_builder,
            self.args,
        )?;
        if output_sections.discard_dynamic_sections {
            self.discard_dynamic_sections = true;
        }

        self.add_version_script_from_linker_scripts(&loaded.linker_scripts)?;

        let pre_existing_groups = self.groups.len();

        if self.groups.is_empty() {
            self.groups
                .push(Group::Prelude(crate::parsing::Prelude::new(
                    self.args,
                    self.output_kind,
                )?));
        }

        let lto_objects = collect_lto_objects(loaded.lto_objects)?;

        grouping::create_groups(
            self,
            parsed_objects,
            lto_objects,
            loaded.stub_libraries,
            processed_linker_scripts,
            loaded.objects_before_first_lto,
        );

        let new_groups = &self.groups[pre_existing_groups..];

        let num_symbols = new_groups.iter().map(|group| group.num_symbols()).sum();

        self.symbol_definitions.reserve(num_symbols);
        per_symbol_flags.reserve(num_symbols);
        self.symbol_file_ids.reserve(num_symbols);

        let mut writers = SymbolVecWriters::new(
            &mut self.symbol_definitions,
            &mut per_symbol_flags.flags,
            &mut self.symbol_file_ids,
        );

        let mut per_group_shards = new_groups
            .iter()
            .map(|group| writers.new_shard(group))
            .collect_vec();

        let per_group_outputs = read_symbols(
            &self.version_script,
            &mut per_group_shards,
            self.args,
            self.export_list.as_ref(),
            self.output_kind,
        )?;

        populate_symbol_db(&mut self.buckets, &per_group_outputs);

        {
            verbose_timing_phase!("Return shards");

            for shard in per_group_shards {
                writers.return_shard(shard);
            }
        }

        rayon::join(
            || {
                // This can take a while, so do it in parallel with other work.
                verbose_timing_phase!("Drop per-group outputs");
                drop(per_group_outputs);
            },
            || {
                verbose_timing_phase!("Apply linker scripts");

                for script in &loaded.linker_scripts {
                    self.apply_linker_script(script);
                }
            },
        );

        self.add_implicit_executable_versions();

        Ok(())
    }

    /// GNU ld synthesizes `VERDEF` nodes in executables without a `--version-script` when an input
    /// object defines a versioned symbol (e.g. `matherr@GLIBC_2.2.5` or
    /// `__malloc_initialize_hook@GLIBC_2.2.5` from `libmcheck.a`) whose version matches a version
    /// defined by a loaded shared object.
    fn add_implicit_executable_versions(&mut self) {
        if !self.output_kind.is_executable() || self.version_script.version_count() > 0 {
            return;
        }

        let mut dynamic_versions = hashbrown::HashSet::new();
        let mut object_versions = hashbrown::HashSet::new();

        for bucket in &self.buckets {
            for (vname, &primary_id) in &bucket.versioned_name_to_id {
                let ver = vname.version();
                if ver.is_empty() {
                    continue;
                }
                let mut check_id = |sym_id: SymbolId| {
                    let file_id = self.file_id_for_symbol(sym_id);
                    if let SequencedInput::Object(obj) = self.file(file_id) {
                        if obj.is_dynamic() {
                            dynamic_versions.insert(ver);
                        } else {
                            object_versions.insert(ver);
                        }
                    }
                };
                check_id(primary_id);
                if let Some(alts) = bucket.alternative_versioned_definitions.get(&primary_id) {
                    for &alt_id in alts {
                        check_id(alt_id);
                    }
                }
            }
        }

        if object_versions.is_empty() || dynamic_versions.is_empty() {
            return;
        }

        let mut matched: Vec<&'data [u8]> = object_versions
            .into_iter()
            .filter(|v| dynamic_versions.contains(v))
            .collect();
        matched.sort_unstable();
        for ver in matched {
            self.version_script.add_implicit_version(ver);
        }
    }

    /// Adds a new synthetic symbol. `syn` must have been the most recently added group.
    pub fn add_synthetic_symbol(
        &mut self,
        per_symbol_flags: &mut PerSymbolFlags,
        symbol_name: PreHashed<UnversionedSymbolName<'data>>,
        syn: &ResolvedSyntheticSymbols<'data, P>,
    ) -> SymbolId {
        debug_assert_eq!(syn.file_id.group() + 1, self.groups.len());

        let symbol_id = SymbolId::from_usize(self.symbol_definitions.len());

        debug_assert_eq!(
            symbol_id.0,
            syn.start_symbol_id.0 + syn.symbol_definitions.len() as u32
        );

        let num_buckets = self.buckets.len();
        self.buckets[symbol_name.hash() as usize % num_buckets].add_symbol(&PendingSymbol {
            symbol_id,
            name: symbol_name,
        });

        self.symbol_definitions.push(symbol_id);
        self.start_stop_symbol_names.push(*symbol_name);
        let Group::SyntheticSymbols(s) = &mut self.groups[syn.file_id.group()] else {
            panic!("Tried to add synthetic symbol to non-synthetic-symbol group");
        };
        s.symbol_id_range.num_symbols += 1;
        self.symbol_file_ids.push(syn.file_id);

        per_symbol_flags.push(ValueFlags::NON_INTERPOSABLE);

        symbol_id
    }

    /// Applies overrides for symbols wrapped via the --wrap= argument. Note that like GNU ld, our
    /// wrapping mechanism only affects resolution of undefined symbols. Defined symbols will be
    /// unaffected. This means that references to a symbol from within the compilation unit that
    /// defines it will not go via the wrapper. This is in contrast to LLD where wrapping also
    /// affects references to symbols in compilation units where those symbols are defined. Our main
    /// reason for this choice of behaviour is that it's much simpler to implement.
    pub fn apply_wrapped_symbol_overrides(&mut self) {
        let wrap = self.args.symbol_names_to_wrap();
        if wrap.is_empty() {
            return;
        }

        verbose_timing_phase!("Apply wrapped symbol overrides");

        let allocator = self.herd.get();

        for name in wrap {
            let name_bytes = allocator.alloc_slice_copy(name.as_bytes());
            let real_name = allocator.alloc_slice_copy(format!("__real_{name}").as_bytes());

            // When this function is called a second time (after LTO), the name table already has
            // "foo" mapped to __wrap_foo's symbol ID from the first call. To get the ORIGINAL foo
            // symbol ID, we first check if __real_foo already has a mapping (set by the first
            // call), and fall back to looking up "foo" only on the first call.
            let orig_id = self
                .get_unversioned(&UnversionedSymbolName::prehashed(real_name))
                .or_else(|| self.get_unversioned(&UnversionedSymbolName::prehashed(name_bytes)));

            let wrap_name = allocator.alloc_slice_copy(format!("__wrap_{name}").as_bytes());
            let wrap_id = self.get_unversioned(&UnversionedSymbolName::prehashed(wrap_name));

            // After LTO, `__wrap_foo` in the name table still points at the IR input. Relocs
            // against `foo` must use the codegen object; the IR input is disabled and has no
            // resolution. Prefer that live definition, or a non-DSO definition of `foo` if the
            // plugin emitted the wrapper under the original name.
            if let Some(wrap_id) = self.select_wrap_definition(wrap_id, orig_id) {
                self.override_name(UnversionedSymbolName::prehashed(name_bytes), wrap_id);
            }

            if let Some(orig_id) = orig_id {
                self.override_name(UnversionedSymbolName::prehashed(real_name), orig_id);
            }
        }
    }

    /// Picks a `--wrap` definition that will still exist after LTO inputs are disabled.
    fn select_wrap_definition(
        &self,
        wrap_id: Option<SymbolId>,
        orig_id: Option<SymbolId>,
    ) -> Option<SymbolId> {
        wrap_id?;
        if let Some(id) = wrap_id.and_then(|id| self.prefer_regular_object(id)) {
            return Some(id);
        }
        // If the plugin emitted the wrapper under the original name, that definition shows up as a
        // non-DSO alternative of `__real_foo`. Do not use `__real_foo` itself when it is already a
        // regular object — that is the symbol being wrapped.
        orig_id
            .and_then(|id| {
                if self.is_regular_object_symbol(id) {
                    None
                } else {
                    self.first_regular_object_alternative(id)
                }
            })
            .or(wrap_id)
    }

    fn prefer_regular_object(&self, symbol_id: SymbolId) -> Option<SymbolId> {
        if self.is_regular_object_symbol(symbol_id) {
            return Some(symbol_id);
        }
        self.first_regular_object_alternative(symbol_id)
    }

    fn first_regular_object_alternative(&self, first_id: SymbolId) -> Option<SymbolId> {
        for bucket in &self.buckets {
            let Some(alternatives) = bucket.alternative_definitions.get(&first_id) else {
                continue;
            };
            return alternatives
                .iter()
                .copied()
                .find(|&id| self.is_regular_object_symbol(id));
        }
        None
    }

    fn is_regular_object_symbol(&self, symbol_id: SymbolId) -> bool {
        matches!(
            self.file(self.file_id_for_symbol(symbol_id)),
            SequencedInput::Object(obj) if !obj.is_dynamic()
        )
    }

    /// Restores name-table entries for wrapped symbols to their original (pre-wrap) definitions.
    #[cfg(all(feature = "plugins", unix))]
    pub fn restore_wrapped_symbol_names(&mut self) {
        let wrap = self.args.symbol_names_to_wrap();
        if wrap.is_empty() {
            return;
        }

        let allocator = self.herd.get();

        for name in wrap {
            let name_bytes = allocator.alloc_slice_copy(name.as_bytes());
            let real_name = allocator.alloc_slice_copy(format!("__real_{name}").as_bytes());

            if let Some(orig_id) =
                self.get_unversioned(&UnversionedSymbolName::prehashed(real_name))
            {
                self.override_name(UnversionedSymbolName::prehashed(name_bytes), orig_id);
            }
        }
    }

    /// Overrides `name` to point to `symbol_id`. Returns the old symbol ID for `name`.
    fn override_name(
        &mut self,
        name: PreHashed<UnversionedSymbolName<'data>>,
        symbol_id: SymbolId,
    ) -> Option<SymbolId> {
        let num_buckets = self.buckets.len();
        self.buckets[name.hash() as usize % num_buckets]
            .name_to_id
            .insert(name, symbol_id)
    }

    /// Reads the symbol visibility from the original object.
    pub fn input_symbol_visibility(&self, symbol_id: SymbolId) -> Visibility {
        let file_id = self.file_id_for_symbol(symbol_id);
        debug_assert!(self.file(file_id).symbol_id_range().contains(symbol_id));
        match &self.groups[file_id.group()] {
            Group::Prelude(_) => Visibility::Default,
            Group::Objects(parsed_input_objects) => {
                let obj = &parsed_input_objects[file_id.file()];
                let local_index = symbol_id.to_input(obj.symbol_id_range);

                let Ok(obj_symbol) = obj.parsed.object.symbol(local_index) else {
                    return Visibility::Default;
                };

                obj_symbol.visibility()
            }
            Group::StubLibraries(_) => Visibility::Default,
            Group::LinkerScripts(_) => Visibility::Default,
            Group::SyntheticSymbols(_) => Visibility::Default,
            #[cfg(all(feature = "plugins", unix))]
            Group::LtoInputs(lto_objects) => {
                lto_objects[file_id.file()].symbol_visibility(symbol_id)
            }
        }
    }

    /// Returns a struct that can be used to print debug information about the specified symbol.
    pub fn symbol_debug<'a>(
        &'a self,
        per_symbol_flags: &'a dyn FlagsForSymbol,
        symbol_id: SymbolId,
    ) -> SymbolDebug<'a, 'data, P> {
        SymbolDebug {
            db: self,
            symbol_id,
            per_symbol_flags,
        }
    }

    pub fn symbol_name_for_display(&self, symbol_id: SymbolId) -> SymbolNameDisplay<'data> {
        SymbolNameDisplay {
            name: self.symbol_name(symbol_id).ok(),
            demangle: self.args.demangle(),
        }
    }

    pub fn symbol_name(&self, symbol_id: SymbolId) -> Result<UnversionedSymbolName<'data>> {
        let file_id = self.file_id_for_symbol(symbol_id);
        match &self.groups[file_id.group()] {
            Group::Prelude(prelude) => Ok(prelude.symbol_name(symbol_id)),
            Group::Objects(parsed_input_objects) => {
                parsed_input_objects[file_id.file()].symbol_name(symbol_id)
            }
            Group::StubLibraries(stubs) => Ok(stubs[file_id.file()].symbol_name(symbol_id)),
            Group::LinkerScripts(scripts) => Ok(scripts[file_id.file()].symbol_name(symbol_id)),
            Group::SyntheticSymbols(syn) => {
                Ok(self.start_stop_symbol_names[syn.symbol_id_range.id_to_offset(symbol_id)])
            }
            #[cfg(all(feature = "plugins", unix))]
            Group::LtoInputs(lto_objects) => Ok(lto_objects[file_id.file()].symbol_name(symbol_id)),
        }
    }

    /// Returns the prelude definition for `symbol_id` when it belongs to the prelude.
    pub fn prelude_symbol_def(&self, symbol_id: SymbolId) -> Option<&InternalSymDefInfo<'data, P>> {
        let file_id = self.file_id_for_symbol(symbol_id);
        if file_id != PRELUDE_FILE_ID {
            return None;
        }
        match &self.groups[file_id.group()] {
            Group::Prelude(prelude) => Some(prelude.symbol_def(symbol_id)),
            _ => None,
        }
    }

    /// Get the version of a symbol. Only intended for diagnostic purposes.
    pub fn symbol_version_debug(&self, symbol_id: SymbolId) -> Option<String> {
        let file_id = self.file_id_for_symbol(symbol_id);
        match &self.groups[file_id.group()] {
            Group::Objects(parsed_input_objects) => {
                parsed_input_objects[file_id.file()].symbol_version_debug(symbol_id)
            }
            _ => None,
        }
    }

    pub fn flags_for_symbol(
        &self,
        per_symbol_flags: &PerSymbolFlags,
        symbol_id: SymbolId,
    ) -> ValueFlags {
        let mut flags = per_symbol_flags.flags_for_symbol(self.definition(symbol_id));
        flags.merge(per_symbol_flags.flags_for_symbol(symbol_id));
        flags
    }

    pub fn num_symbols(&self) -> usize {
        self.symbol_definitions.len()
    }

    /// Returns the common-symbol details of the input symbol `symbol_id`, if it's a common symbol.
    pub fn input_common_symbol(&self, symbol_id: SymbolId) -> Option<elyld_platform::CommonSymbol> {
        let file_id = self.file_id_for_symbol(symbol_id);
        let Group::Objects(parsed_input_objects) = &self.groups[file_id.group()] else {
            return None;
        };
        let obj = &parsed_input_objects[file_id.file()];
        let local_index = symbol_id.to_input(obj.symbol_id_range);
        obj.parsed.object.symbol(local_index).ok()?.as_common()
    }

    /// Returns `common`, the selected declaration of `symbol_id`, with the strictest alignment
    /// among all of the symbol's common declarations, if that's stricter than its own.
    pub fn merged_common_symbol(
        &self,
        symbol_id: SymbolId,
        common: elyld_platform::CommonSymbol,
    ) -> elyld_platform::CommonSymbol {
        let Some(&alignment) = self.common_alignments.get(&symbol_id) else {
            return common;
        };
        elyld_platform::CommonSymbol {
            size: alignment.align_up(common.size),
            alignment,
            is_tls: common.is_tls,
        }
    }

    /// Returns whether the def of `symbol_id` is a thread-local one. Only symbols from
    /// regular objects are considered.
    #[inline(always)]
    pub(super) fn resolved_symbol_is_tls(
        &self,
        symbol_id: SymbolId,
        resolved: &[ResolvedGroup<'data, P>],
    ) -> Option<bool> {
        let file_id = self.file_id_for_symbol(symbol_id);
        let crate::resolution::ResolvedFile::Object(obj) =
            &resolved[file_id.group()].files[file_id.file()]
        else {
            return None;
        };
        let index = obj.common.symbol_id_range.id_to_input(symbol_id);
        let symbol = obj.common.object.symbol(index).ok()?;
        Some(symbol.is_tls())
    }

    /// Inserts a definition only if none of its lookup names are already retained.
    pub fn insert_new_symbol(
        &mut self,
        name: &P::RawSymbolName<'data>,
        symbol_id: SymbolId,
    ) -> Result
    where
        P: EnginePlatform,
    {
        use elyld_platform::RawSymbolName as _;
        use elyld_util::symbol_name::{UnversionedSymbolName, VersionedSymbolName};

        let unversioned = UnversionedSymbolName::prehashed(name.name());

        let versioned = name
            .version_name()
            .map(|version| VersionedSymbolName::prehashed(unversioned, version));

        let bucket_index = unversioned.hash() as usize % self.buckets.len();
        let bucket = &mut self.buckets[bucket_index];

        if (name.is_default() && bucket.name_to_id.contains_key(&unversioned))
            || versioned.is_some_and(|key| bucket.versioned_name_to_id.contains_key(&key))
        {
            elyld_error::bail!("New global `{name}` conflicts with a retained symbol");
        }

        if name.is_default() {
            bucket.name_to_id.insert(unversioned, symbol_id);
        }

        if let Some(versioned) = versioned {
            bucket.versioned_name_to_id.insert(versioned, symbol_id);
        }

        Ok(())
    }

    /// Removes a definition's lookup names without selecting alternatives.
    pub fn remove_symbol_names(&mut self, name: &P::RawSymbolName<'data>, symbol_id: SymbolId)
    where
        P: EnginePlatform,
    {
        use elyld_platform::RawSymbolName as _;
        use elyld_util::symbol_name::{
            PreHashedSymbolName, UnversionedSymbolName, VersionedSymbolName,
        };

        let unversioned = UnversionedSymbolName::prehashed(name.name());

        let versioned = name
            .version_name()
            .map(|version| VersionedSymbolName::prehashed(unversioned, version));

        let remove_unversioned = name.is_default()
            && self
                .get_unversioned(&unversioned)
                .is_some_and(|id| self.definition(id) == symbol_id);

        let remove_versioned = versioned.is_some_and(|key| {
            self.get(&PreHashedSymbolName::Versioned(key), true)
                .is_some_and(|id| self.definition(id) == symbol_id)
        });

        let bucket_index = unversioned.hash() as usize % self.buckets.len();
        let bucket = &mut self.buckets[bucket_index];

        if remove_unversioned {
            bucket.name_to_id.remove(&unversioned);
        }

        if remove_versioned {
            bucket.versioned_name_to_id.remove(&versioned.unwrap());
        }
    }

    /// Registers an object version without inserting competing definitions into the name table.
    pub fn add_replacement_object(
        &mut self,
        parsed: crate::parsing::ParsedInputObject<'data, P>,
        per_symbol_flags: &mut PerSymbolFlags,
    ) -> &'data crate::grouping::SequencedInputObject<'data, P>
    where
        P: EnginePlatform,
    {
        let symbol_id_range =
            elyld_platform::SymbolIdRange::input(self.next_symbol_id(), parsed.num_symbols());
        let file_id = FileId::new(self.next_group_index(), 0);

        let section_id_range = elyld_util::input_section_id::SectionIdRange::input(
            self.next_input_section_id,
            parsed.object.num_sections(),
        );

        self.next_input_section_id = self.next_input_section_id.add_usize(section_id_range.len());

        for (index, symbol) in parsed.object.enumerate_symbols() {
            let id = symbol_id_range.input_to_id(index);
            self.symbol_definitions.push(id);
            self.symbol_file_ids.push(file_id);

            per_symbol_flags.push(self.replacement_symbol_flags(
                &parsed.object,
                parsed.input.lib_name(),
                symbol,
            ));
        }

        let allocator = self.herd.get();
        let link_order = self.groups.len() as u32;

        let objects = allocator.alloc_slice_fill_iter([crate::grouping::SequencedInputObject {
            parsed: Box::new(parsed),
            symbol_id_range,
            section_id_range,
            file_id,
            link_order,
        }]);

        self.groups.push(Group::Objects(objects));
        &objects[0]
    }

    pub fn replacement_symbol_flags(
        &self,
        object: &P::File<'data>,
        lib_name: &'data [u8],
        symbol: &P::SymtabEntry,
    ) -> ValueFlags
    where
        P: EnginePlatform,
    {
        super::load::regular_object_symbol_flags::<P>(
            object,
            symbol,
            self.args,
            self.output_kind,
            self.export_list.as_ref(),
            lib_name,
            false,
        )
    }

    pub fn num_regular_objects(&self) -> usize {
        self.groups
            .iter()
            .map(|group| match group {
                Group::Objects(objects) => objects.len(),
                _ => 0,
            })
            .sum()
    }

    pub fn num_lto_objects(&self) -> usize {
        self.groups
            .iter()
            .map(|group| match group {
                #[cfg(all(feature = "plugins", unix))]
                Group::LtoInputs(objects) => objects.len(),
                _ => 0,
            })
            .sum()
    }

    /// If we have a symbol that when demangled produces `target_name`, then return the mangled
    /// name. Note, this scans every symbol, so should only be used for debugging / diagnostic
    /// purposes.
    pub fn find_mangled_name(&self, target_name: &str) -> Option<String> {
        for i in 1..self.num_symbols() {
            let symbol_id = SymbolId(i as u32);
            let Ok(name) = self.symbol_name(symbol_id) else {
                continue;
            };

            let Ok(name) = std::str::from_utf8(name.bytes()) else {
                continue;
            };

            if demangle(name) == target_name {
                return Some(name.to_owned());
            }
        }

        None
    }

    /// Returns our mapping from symbol IDs to the IDs that define them. Definitions should be
    /// restored later by calling `restore_definitions`. While the definitions are taken, any method
    /// that requires definitions will fail.
    pub fn take_definitions(&mut self) -> Vec<SymbolId> {
        take(&mut self.symbol_definitions)
    }

    pub fn restore_definitions(&mut self, definitions: Vec<SymbolId>) {
        self.symbol_definitions = definitions;
    }

    pub(super) fn borrow_atomic<'db>(&'db mut self) -> AtomicSymbolDb<'data, 'db, P> {
        let definitions = self
            .take_definitions()
            .into_iter()
            .map(|id| id.as_atomic())
            .collect();

        AtomicSymbolDb {
            db: self,
            definitions,
        }
    }

    pub fn file_id_for_symbol(&self, symbol_id: SymbolId) -> FileId {
        self.symbol_file_ids[symbol_id.as_usize()]
    }

    pub fn has_shadowed_dynamic_definition(&self, name: &PreHashedSymbolName) -> bool {
        let versioned = matches!(name, PreHashedSymbolName::Versioned(_));
        self.get(name, true)
            .is_some_and(|id| self.shadowed_dynamic_definitions.contains(&(id, versioned)))
    }

    /// Returns whether the supplied symbol ID is the canonical ID. A symbol won't be canonical, if
    /// it resolves to a different symbol. The symbol may still be undefined.
    pub fn is_canonical(&self, symbol_id: SymbolId) -> bool {
        let resolution = self.symbol_definitions[symbol_id.as_usize()];
        resolution == symbol_id
    }

    pub fn definition(&self, symbol_id: SymbolId) -> SymbolId {
        // We need to do two steps when finding the definition for a symbol, since the definition
        // may have changed since we did the original name lookup. It would be possible to avoid
        // this, by resolving all definitions before we resolve references, except then, due to
        // archive semantics, we'd need to do two passes to resolve symbols, one to determine which
        // archive members to load, then a second to determine which symbols to use.
        let step1 = self.symbol_definitions[symbol_id.as_usize()];
        self.symbol_definitions[step1.as_usize()]
    }

    pub fn replace_definition(&mut self, symbol_id: SymbolId, new_definition: SymbolId) {
        self.symbol_definitions[symbol_id.as_usize()] = new_definition;
    }

    /// Path-compresses `symbol_definitions` after LTO integration so `definition()`'s 2-step
    /// lookup always reaches the final canonical definition even across multi-pass `--wrap` or
    /// non-dynamic overrides.
    pub fn compress_definition_chains(&mut self) {
        for i in 0..self.symbol_definitions.len() {
            let mut cur = self.symbol_definitions[i];
            if cur.is_undefined() {
                continue;
            }
            for _ in 0..8 {
                let next = self.symbol_definitions[cur.as_usize()];
                if next.is_undefined() || next == cur {
                    break;
                }
                cur = next;
            }
            self.symbol_definitions[i] = cur;
        }
    }

    pub fn file<'db>(&'db self, file_id: FileId) -> SequencedInput<'db, 'data, P> {
        match &self.groups[file_id.group()] {
            Group::Prelude(prelude) => SequencedInput::Prelude(prelude),
            Group::Objects(parsed_input_objects) => {
                SequencedInput::Object(&parsed_input_objects[file_id.file()])
            }
            Group::StubLibraries(stubs) => SequencedInput::StubLibrary(&stubs[file_id.file()]),
            Group::LinkerScripts(scripts) => SequencedInput::LinkerScript(&scripts[file_id.file()]),
            Group::SyntheticSymbols(syn) => SequencedInput::SyntheticSymbols(syn),
            #[cfg(all(feature = "plugins", unix))]
            Group::LtoInputs(lto_objects) => SequencedInput::LtoInput(&lto_objects[file_id.file()]),
        }
    }

    pub fn output_section_id(&self, symbol_id: SymbolId) -> Option<OutputSectionId> {
        let file_id = self.file_id_for_symbol(symbol_id);
        match self.file(file_id) {
            SequencedInput::Object(obj) => {
                let local_index = symbol_id.to_input(obj.symbol_id_range);
                let sym = obj.parsed.object.symbol(local_index).ok()?;
                let sec_idx = obj.parsed.object.symbol_section(sym, local_index).ok()??;
                let part_id = self
                    .section_part_ids
                    .get(obj.section_id_range.start().as_usize() + sec_idx.0)?;
                Some(part_id.output_section_id::<P>())
            }
            SequencedInput::LinkerScript(script) => {
                let local_index = symbol_id.to_input(script.symbol_id_range);
                let def_info = script.parsed.symbol_defs.get(local_index.0)?;
                if let crate::parsing::SymbolPlacement::Redirect(redirect) = &def_info.placement {
                    redirect
                        .loc
                        .relative_section_id()
                        .filter(|_| !redirect.expression.is_absolute_address())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn is_mapping_symbol(&self, symbol_id: SymbolId) -> bool {
        let Ok(name) = self.symbol_name(symbol_id) else {
            // We don't want to bother the caller with an error here. If there's a problem getting
            // the name, it will be reported elsewhere.
            return false;
        };
        is_mapping_symbol_name(name.bytes())
    }

    pub fn get_unversioned(
        &self,
        prehashed: &PreHashed<UnversionedSymbolName>,
    ) -> Option<SymbolId> {
        let num_buckets = self.buckets.len();
        self.buckets[prehashed.hash() as usize % num_buckets]
            .name_to_id
            .get(prehashed)
            .copied()
    }

    #[inline(always)]
    pub fn get(&self, key: &PreHashedSymbolName, allow_dynamic: bool) -> Option<SymbolId> {
        let num_buckets = self.buckets.len();

        match key {
            PreHashedSymbolName::Unversioned(key) => {
                let bucket = &self.buckets[key.hash() as usize % num_buckets];
                let symbol_id = bucket.name_to_id.get(key).copied()?;

                if !allow_dynamic && self.file(self.file_id_for_symbol(symbol_id)).is_dynamic() {
                    return bucket.get_non_dynamic(symbol_id, self);
                }

                Some(symbol_id)
            }
            PreHashedSymbolName::Versioned(key) => {
                let bucket = &self.buckets[key.hash() as usize % num_buckets];
                let symbol_id = bucket.versioned_name_to_id.get(key).copied()?;

                if !allow_dynamic && self.file(self.file_id_for_symbol(symbol_id)).is_dynamic() {
                    return bucket.get_non_dynamic(symbol_id, self);
                }

                Some(symbol_id)
            }
        }
    }

    /// If no non-optional regular object strongly defines `key`, returns the first optional
    /// (archive) object that strongly defines it so tentative `SHN_COMMON` symbols trigger
    /// archive extraction like GNU `ld.bfd`.
    pub fn strong_archive_override_for_common(
        &self,
        key: &PreHashed<UnversionedSymbolName>,
    ) -> Option<FileId> {
        let num_buckets = self.buckets.len();
        let bucket = &self.buckets[key.hash() as usize % num_buckets];
        let first_id = *bucket.name_to_id.get(key)?;
        let alternatives = bucket
            .alternative_definitions
            .get(&first_id)
            .map_or(&[][..], Vec::as_slice);

        let mut first_archive_override = None;
        for cand_id in std::iter::once(first_id).chain(alternatives.iter().copied()) {
            let file_id = self.file_id_for_symbol(cand_id);
            let (is_optional, is_strong) = match self.file(file_id) {
                SequencedInput::Object(obj) if !obj.is_dynamic() => (
                    obj.is_optional(),
                    matches!(obj.symbol_strength(cand_id), SymbolStrength::Strong),
                ),
                #[cfg(all(feature = "plugins", unix))]
                SequencedInput::LtoInput(lto) => (
                    lto.is_optional(),
                    matches!(lto.symbol_strength(cand_id), SymbolStrength::Strong),
                ),
                _ => continue,
            };
            if is_strong {
                if !is_optional {
                    return None;
                }
                first_archive_override.get_or_insert(file_id);
            }
        }
        first_archive_override
    }

    pub fn all_unversioned_symbols(
        &self,
    ) -> impl Iterator<Item = (&PreHashed<UnversionedSymbolName<'data>>, &SymbolId)> {
        self.buckets.iter().flat_map(|b| b.name_to_id.iter())
    }

    #[inline(always)]
    pub fn symbol_strength(
        &self,
        symbol_id: SymbolId,
        resolved: &[ResolvedGroup<'data, P>],
    ) -> SymbolStrength {
        let file_id = self.file_id_for_symbol(symbol_id);
        match &resolved[file_id.group()].files[file_id.file()] {
            ResolvedFile::Object(obj) => obj.common.symbol_strength(symbol_id),
            ResolvedFile::Dynamic(obj) => obj.common.symbol_strength(symbol_id),
            ResolvedFile::StubLibrary(stub) => stub.symbol_strength(symbol_id),
            #[cfg(all(feature = "plugins", unix))]
            ResolvedFile::LtoInput(obj) => {
                let SequencedInput::LtoInput(obj) = self.file(obj.file_id) else {
                    unreachable!();
                };
                obj.symbol_strength(symbol_id)
            }
            _ => SymbolStrength::Undefined,
        }
    }

    /// Returns whether the specified symbol is defined in a section with the SHF_GROUP flag set.
    pub(super) fn is_in_comdat_group(
        &self,
        symbol_id: SymbolId,
        resolved: &[ResolvedGroup<'data, P>],
    ) -> bool {
        let file_id = self.file_id_for_symbol(symbol_id);
        let ResolvedFile::Object(obj) = &resolved[file_id.group()].files[file_id.file()] else {
            return false;
        };

        let local_index = symbol_id.to_input(obj.common.symbol_id_range);
        let Ok(obj_symbol) = obj.common.object.symbol(local_index) else {
            return false;
        };
        let Ok(Some(section_index)) = obj.common.object.symbol_section(obj_symbol, local_index)
        else {
            return false;
        };
        let Ok(header) = obj.common.object.section(section_index) else {
            return false;
        };

        header.is_group()
    }

    pub fn entry_point(&self) -> EntryPoint<'_> {
        // The built-in script provides `ENTRY(_start)`, including for shared objects
        // that were not given `-T`. A `-T` script replaces that script. If it omits
        // `ENTRY`, a shared object keeps `e_entry` at 0. An executable still uses
        // `_start`; GNU ld's executable fallback depends on the script's segments.
        if self.suppress_default_entry
            && self.entry.is_none()
            && !self.args.has_user_entry()
            && (self.output_kind.is_shared_object()
                || self.script_defines_phdrs
                || self.script_omits_entry_symbol)
        {
            return EntryPoint::None;
        }
        self.args.entry_point(self.entry)
    }

    pub fn entry_symbol_name(&self) -> Option<&[u8]> {
        match self.entry_point() {
            EntryPoint::Symbol(name) => Some(name),
            EntryPoint::None | EntryPoint::Address(_) => None,
        }
    }

    fn apply_linker_script(&mut self, script: &InputLinkerScript<'data>) {
        for cmd in &script.script.commands {
            if let Command::Entry(symbol_name) = cmd {
                self.entry = Some(*symbol_name);
                self.suppress_default_entry = false;
            }
        }
        // `-T` drops the built-in `ENTRY(_start)`. An augment script does not.
        if script.input_file.modifiers.command_script {
            if script
                .script
                .commands
                .iter()
                .any(|cmd| matches!(cmd, Command::Phdrs(_)))
            {
                self.script_defines_phdrs = true;
            }
            // `INSERT` splices into the default script, which still has `ENTRY(_start)`.
            let has_insert = script
                .script
                .commands
                .iter()
                .any(|cmd| matches!(cmd, Command::Insert { .. }));
            if !has_insert
                && script
                    .script
                    .commands
                    .iter()
                    .any(|cmd| matches!(cmd, Command::Sections(_)))
            {
                self.script_has_sections = true;
            }
            let omits_entry_symbol = script.script.commands.iter().any(|cmd| {
                let Command::Sections(sections) = cmd else {
                    return false;
                };
                sections.commands.iter().any(|section| match section {
                    SectionCommand::Overlay(_) => true,
                    SectionCommand::Section(section) => {
                        section.output_section_name == b".text"
                            && section.start_address_expression.is_some()
                    }
                    _ => false,
                })
            });
            if !has_insert && omits_entry_symbol {
                self.script_omits_entry_symbol = true;
            }
            if self.entry.is_none() {
                self.suppress_default_entry = true;
            }
        }
    }

    pub fn next_symbol_id(&self) -> SymbolId {
        self.groups.last().map_or(SymbolId::undefined(), |group| {
            let range = group.symbol_id_range();
            range.start().add_usize(range.len())
        })
    }

    pub fn new_synthetic_symbols_group(
        &mut self,
        start_stop_sections: Option<
            OutputSectionMap<Vec<crate::resolution::StartStopCandidate<P>>>,
        >,
    ) -> ResolvedSyntheticSymbols<'data, P> {
        let file_id = FileId::new(self.groups.len() as u32, 0);
        let start_symbol_id = self.next_symbol_id();

        self.groups.push(Group::SyntheticSymbols(SyntheticSymbols {
            file_id,
            symbol_id_range: SymbolIdRange::input(start_symbol_id, 0),
        }));

        ResolvedSyntheticSymbols {
            file_id,
            start_symbol_id,
            symbol_definitions: Vec::new(),
            start_stop_sections,
        }
    }

    fn add_version_script_from_linker_scripts(
        &mut self,
        linker_scripts: &[InputLinkerScript<'data>],
    ) -> Result {
        let chunks: Vec<&[u8]> = linker_scripts
            .iter()
            .flat_map(|script| script.script.version_script_contents())
            .collect();
        if chunks.is_empty() {
            return Ok(());
        }

        let extra = combine_version_script_bodies(&chunks, |bytes| {
            self.herd.get().alloc_slice_copy(bytes)
        })?;
        self.version_script.merge(extra)
    }

    pub fn groups_reserve(&mut self, additional: usize) {
        self.groups.reserve(additional);
    }

    pub fn next_group_index(&self) -> u32 {
        self.groups.len() as u32
    }

    pub fn add_group(&mut self, group: Group<'data, P>) {
        self.groups.push(group);
    }

    #[allow(dead_code)]
    fn remap_symbol_file_ids_from(&mut self, from_group: usize, delta: u32) {
        for file_id in &mut self.symbol_file_ids {
            if file_id.group() >= from_group {
                *file_id = FileId::new(file_id.group() as u32 + delta, file_id.file() as u32);
            }
        }
    }

    #[cfg(all(feature = "plugins", unix))]
    pub fn disable_lto_inputs(&mut self) {
        for group in &mut self.groups {
            if let Group::LtoInputs(objects) = group {
                for obj in objects {
                    obj.enabled = false;
                }
            }
        }
    }

    pub fn is_disabled_lto_input(&self, symbol_id: SymbolId) -> bool {
        #[cfg(all(feature = "plugins", unix))]
        {
            let file_id = self.file_id_for_symbol(symbol_id);
            matches!(
                &self.groups[file_id.group()],
                Group::LtoInputs(objects) if !objects[file_id.file()].enabled
            )
        }
        #[cfg(not(all(feature = "plugins", unix)))]
        {
            let _ = symbol_id;
            false
        }
    }

    pub fn is_undefined(&self, symbol_id: SymbolId) -> bool {
        let file_id = self.file_id_for_symbol(symbol_id);
        match &self.groups[file_id.group()] {
            Group::Objects(objects) => {
                let file = &objects[file_id.file()];

                let local_index = file.symbol_id_range.id_to_input(symbol_id);
                file.parsed
                    .object
                    .symbol(local_index)
                    .is_ok_and(|sym| sym.is_undefined())
            }
            // For symbols originating from linker scripts, prelude etc, we currently assume they're
            // all definitions.
            _ => false,
        }
    }

    pub fn warning(&self, message: impl Into<String>) {
        self.args.warning(message);
    }

    /// Mach-O export lists name required roots. Each exact entry must resolve to a definition.
    pub fn validate_export_list(&self) -> Result {
        let Some(export_list) = &self.export_list else {
            return Ok(());
        };

        for name in export_list.required_symbols() {
            let hashed = UnversionedSymbolName::prehashed(name);
            let defined = self
                .get_unversioned(&hashed)
                .is_some_and(|id| !self.is_undefined(id));
            if !defined {
                elyld_error::bail!(
                    "export list symbol `{}` is undefined",
                    String::from_utf8_lossy(name)
                );
            }
        }
        Ok(())
    }

    /// GNU `--no-undefined-version`: exact version-script names must name a defined symbol.
    pub fn check_undefined_version_script_symbols(&self) -> Result {
        if self.args.allow_undefined_version() {
            return Ok(());
        }

        let mut missing = Vec::new();
        match &self.version_script {
            VersionScript::Regular(script) => {
                for (version, name) in script.exact_symbol_assignments() {
                    let defined = self
                        .get_unversioned(name)
                        .is_some_and(|id| !self.is_undefined(id));
                    if !defined {
                        missing.push((version, name.bytes()));
                    }
                }
            }
            VersionScript::Rust(script) => {
                for name in &script.global {
                    let hashed = UnversionedSymbolName::prehashed(name);
                    let defined = self
                        .get_unversioned(&hashed)
                        .is_some_and(|id| !self.is_undefined(id));
                    if !defined {
                        missing.push((b"", *name));
                    }
                }
            }
        }

        missing.sort_by_key(|&(ver, name)| (ver, name));
        missing.dedup();

        if let Some(&(version, name)) = missing.first() {
            let version = if version.is_empty() {
                String::from("(global)")
            } else {
                String::from_utf8_lossy(version).into_owned()
            };
            elyld_error::bail!(
                "version script assignment of {version} to symbol {} failed: symbol not defined",
                String::from_utf8_lossy(name)
            );
        }
        Ok(())
    }

    pub fn part_id_for_symbol(&self, symbol_id: SymbolId) -> PartId {
        let file_id = self.file_id_for_symbol(symbol_id);
        let file = self.file(file_id);
        if file.is_dynamic() {
            return crate::part_id::UNMAPPED;
        }
        let Some(input_section_id) = file.input_section_id_for_symbol(symbol_id) else {
            return crate::part_id::UNMAPPED;
        };
        self.section_part_ids[input_section_id.as_usize()]
    }
}
impl<'data> SymbolBucket<'data> {
    pub(super) fn add_symbol(&mut self, pending: &PendingSymbol<'data>) {
        match self.name_to_id.entry(pending.name) {
            hash_map::Entry::Occupied(entry) => {
                let first_symbol_id = *entry.get();
                self.add_extra_symbol_definition(first_symbol_id, pending.symbol_id);
            }
            hash_map::Entry::Vacant(entry) => {
                entry.insert(pending.symbol_id);
            }
        }
    }

    pub(super) fn add_versioned_symbol(&mut self, pending: &PendingVersionedSymbol<'data>) {
        match self.versioned_name_to_id.entry(pending.name) {
            hash_map::Entry::Occupied(entry) => {
                let first_symbol_id = *entry.get();
                self.alternative_versioned_definitions
                    .entry(first_symbol_id)
                    .or_default()
                    .push(pending.symbol_id);
            }
            hash_map::Entry::Vacant(entry) => {
                entry.insert(pending.symbol_id);
            }
        }
    }

    fn add_extra_symbol_definition(&mut self, first_symbol_id: SymbolId, new_symbol_id: SymbolId) {
        self.alternative_definitions
            .entry(first_symbol_id)
            .or_default()
            .push(new_symbol_id);
    }

    /// Returns the selected non-dynamic alternative to the supplied symbol, if any.
    /// Among non-dynamic alternatives, selects the best one based on symbol binding:
    /// strong > common (largest) > weak/gnu_unique.
    pub(super) fn get_non_dynamic<P: Platform>(
        &self,
        symbol_id: SymbolId,
        symbol_db: &SymbolDb<'data, P>,
    ) -> Option<SymbolId> {
        let alternatives = self.alternative_definitions.get(&symbol_id)?;
        let mut selector = SymbolPrioritySelector::new();
        for &alt in alternatives {
            let file_id = symbol_db.file_id_for_symbol(alt);
            let file = symbol_db.file(file_id);
            if file.is_dynamic() {
                continue;
            }
            selector.consider(alt, file.symbol_strength(alt));
        }
        selector.best::<P>()
    }
}
#[derive(Clone, Copy)]
pub struct SymbolDebug<'a, 'data, P: Platform> {
    db: &'a SymbolDb<'data, P>,
    symbol_id: SymbolId,
    per_symbol_flags: &'a dyn FlagsForSymbol,
}

impl<'a, 'data, P: Platform> std::fmt::Display for SymbolDebug<'a, 'data, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let symbol_id = self.symbol_id;
        let definition = self.db.definition(symbol_id);
        let file_id = self.db.file_id_for_symbol(symbol_id);
        let file = self.db.file(file_id);
        let symbol_id_range = file.symbol_id_range();

        if !symbol_id_range.contains(symbol_id) {
            write!(
                f,
                "SymbolId {symbol_id} is owned by {file_id}, but that file has range {}..{}",
                symbol_id_range.start(),
                symbol_id_range.start().add_usize(symbol_id_range.len())
            )?;
            // If ID ranges or file mappings are wrong, then the code later in this method, e.g.
            // `id_to_offset` or `symbol_name` will panic.
            return Ok(());
        }

        let local_index = symbol_id.to_offset(symbol_id_range);
        let symbol_name = self
            .db
            .symbol_name(symbol_id)
            .unwrap_or_else(|_| UnversionedSymbolName::new(b"??"));

        if definition.is_undefined() {
            write!(f, "undefined ")?;
        }

        if symbol_name.bytes().is_empty() {
            match file {
                SequencedInput::Prelude(_) => write!(f, "<unnamed internal symbol>")?,
                SequencedInput::Object(o) => {
                    let symbol_index = symbol_id.to_input(symbol_id_range);
                    if let Some(section_name) = o
                        .parsed
                        .object
                        .symbol(symbol_index)
                        .ok()
                        .and_then(|symbol| {
                            o.parsed
                                .object
                                .symbol_section(symbol, symbol_index)
                                .ok()
                                .flatten()
                        })
                        .map(|section_index| o.parsed.object.section_display_name(section_index))
                    {
                        write!(f, "section `{section_name}`")?;
                    } else {
                        write!(f, "<unnamed symbol>")?;
                    }
                }
                SequencedInput::StubLibrary(s) => {
                    write!(f, "<unnamed Mach-O stub library symbol from `{}`>", s.input)?;
                }
                SequencedInput::LinkerScript(s) => {
                    write!(f, "Symbol from linker script `{}`", s.parsed.input)?;
                }
                SequencedInput::SyntheticSymbols(_) => {
                    write!(f, "<unnamed custom-section symbol>")?;
                }
                #[cfg(all(feature = "plugins", unix))]
                SequencedInput::LtoInput(_) => write!(f, "<unnamed symbol from LTO object>")?,
            }
        } else {
            write!(f, "symbol `{}`", self.db.symbol_name_for_display(symbol_id))?;
        }

        write!(
            f,
            " ({symbol_id} local={local_index}) in file #{file_id} ({file})"
        )?;

        if symbol_id != definition && !definition.is_undefined() {
            let definition_file_id = self.db.file_id_for_symbol(definition);
            let definition_file = self.db.file(definition_file_id);
            write!(
                f,
                " defined as {definition} in file #{definition_file_id} ({definition_file})"
            )?;
        }

        let flags = self.per_symbol_flags.flags_for_symbol(symbol_id);
        write!(f, " ({flags})")?;

        Ok(())
    }
}

impl<'data> PendingSymbol<'data> {
    pub(super) fn new(symbol_id: SymbolId, name: &'data [u8]) -> PendingSymbol<'data> {
        Self::from_prehashed(symbol_id, UnversionedSymbolName::prehashed(name))
    }

    pub(super) fn from_prehashed(
        symbol_id: SymbolId,
        name: PreHashed<UnversionedSymbolName<'data>>,
    ) -> PendingSymbol<'data> {
        PendingSymbol { symbol_id, name }
    }
}

impl<'data> PendingVersionedSymbol<'data> {
    pub(super) fn from_prehashed(
        symbol_id: SymbolId,
        name: PreHashed<UnversionedSymbolName<'data>>,
        version: &'data [u8],
    ) -> PendingVersionedSymbol<'data> {
        PendingVersionedSymbol {
            symbol_id,
            name: VersionedSymbolName::prehashed(name, version),
        }
    }
}
impl<'data, 'db, P: Platform> AtomicSymbolDb<'data, 'db, P> {
    pub(super) fn input_symbol_visibility(&self, symbol_id: SymbolId) -> Visibility {
        self.db.input_symbol_visibility(symbol_id)
    }

    pub(super) fn update_definition(&self, to_update: SymbolId, new_definition: SymbolId) {
        self.definitions[to_update.as_usize()].store(new_definition);
    }

    pub(super) fn symbol_strength(
        &self,
        symbol_id: SymbolId,
        resolved: &[ResolvedGroup<'data, P>],
    ) -> SymbolStrength {
        self.db.symbol_strength(symbol_id, resolved)
    }

    pub(super) fn is_in_comdat_group(
        &self,
        symbol_id: SymbolId,
        resolved: &[ResolvedGroup<'data, P>],
    ) -> bool {
        self.db.is_in_comdat_group(symbol_id, resolved)
    }

    pub(super) fn symbol_name_for_display(&self, symbol_id: SymbolId) -> SymbolNameDisplay<'data> {
        self.db.symbol_name_for_display(symbol_id)
    }

    pub(super) fn file(&'db self, file_id: FileId) -> SequencedInput<'db, 'data, P> {
        self.db.file(file_id)
    }

    pub(super) fn file_id_for_symbol(&self, symbol_id: SymbolId) -> FileId {
        self.db.file_id_for_symbol(symbol_id)
    }
}

impl<'data, P: Platform> Drop for AtomicSymbolDb<'data, '_, P> {
    fn drop(&mut self) {
        // Convert our atomic tables back to non-atomic tables and return them to the symbol-db that
        // we took them from. This operation should be basically free, at least in optimised builds.
        self.db.restore_definitions(
            take(&mut self.definitions)
                .into_iter()
                .map(|id| id.into_non_atomic())
                .collect(),
        );
    }
}

#[cfg(all(feature = "plugins", unix))]
fn collect_lto_objects<'data>(
    lto_objects: Vec<(usize, Result<Box<UnsequencedLtoInput<'data>>>)>,
) -> Result<Vec<(usize, Box<UnsequencedLtoInput<'data>>)>> {
    lto_objects
        .into_iter()
        .map(|(objects_before, input)| Ok((objects_before, input?)))
        .collect()
}

#[cfg(not(all(feature = "plugins", unix)))]
fn collect_lto_objects<'data>(
    lto_objects: Vec<(usize, Result<Box<UnsequencedLtoInput<'data>>>)>,
) -> Result<Vec<(usize, Box<UnsequencedLtoInput<'data>>)>> {
    if lto_objects.into_iter().next().is_some() {
        return Err(linker_plugin_disabled_error());
    }
    Ok(Vec::new())
}
