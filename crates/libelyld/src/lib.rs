#![doc = include_str!("../README.md")]

pub use elyld_args as args;
pub use elyld_args::Args;
pub(crate) mod debug_trace;
pub(crate) mod diff;
pub(crate) mod elf;
pub use elyld_error::error;
pub(crate) mod file_kind;
pub(crate) mod host;
pub mod incremental;
pub(crate) mod incremental_elf;
pub(crate) mod input_data;
pub(crate) mod macho;
pub use elyld_error::{bail, debug_assert_bail, ensure, malfunction, malfunction_point_ret};
#[cfg(test)]
mod layout_stack_elf_tests;
pub(crate) mod output_kind;
pub(crate) mod pe;
pub(crate) mod save_dir;
pub(crate) mod subprocess;
#[cfg(test)]
mod tidy_tests;
pub(crate) mod timing;
pub use timing::finalise_perfetto_trace;
pub(crate) use timing::{timing_guard, timing_phase, verbose_timing_phase};
pub(crate) mod wasm;

use crate::args::HasCommonArgs as _;
use crate::error::{Context, Result};
use colosseum::sync::Arena;
use crossbeam_utils::atomic::AtomicCell;
pub use elyld_fs::fs::{
    FileReplacementMode, FileSystem, FileType, FileWriteMode, InputFileData, OsFileSystem,
    OutputFileData, OutputOptions, make_executable,
};
use elyld_layout::layout_rules::LayoutRulesBuilder;
use elyld_layout::output_section_id::OutputSections;
use elyld_layout::{EnginePlatform, file_writer};
use elyld_platform::value_flags::PerSymbolFlags;
use elyld_platform::{Arch, Args as _, Platform};
use elyld_scripts::version_script::VersionScript;
use error::AlreadyInitialised;
use hashbrown::HashSet;
use input_data::{FileLoader, FileLoaderExt as _, InputFile as LoadedInputFile};
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use std::io::{BufWriter, IsTerminal, Write};
use std::path::Path;
pub use subprocess::run_in_subprocess;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

/// Links using the host filesystem and waits for cleanup before returning.
///
/// The thread pool respects `--threads` and the jobserver. Unlike [`Linker::run`], this function
/// takes ownership of the parsed arguments. Errors include failures to read inputs, resolve
/// symbols, write the output or finalize a trace.
///
/// ```no_run
/// # fn main() -> libelyld::error::Result {
/// let argv = || ["elyld", "-flavor", "gnu", "-r", "input.o", "-o", "combined.o"].into_iter();
/// let mut args = libelyld::Args::new(argv)?;
/// args.parse(argv)?;
/// libelyld::run(args)
/// # }
/// ```
pub fn run(args: Args) -> error::Result {
    run_with_file_system(args, OsFileSystem::new())
}

/// Like [`run`], using the supplied filesystem for linker inputs and outputs.
pub fn run_with_file_system<F: FileSystem>(mut args: Args, file_system: F) -> error::Result {
    let _thread_guard = timing::enter_linker_thread();
    args.with_thread_pool(move |args| {
        let linker = Linker::with_file_system(file_system);
        linker.run(args)?;
        drop(linker);
        timing::finalise_perfetto_trace()?;
        Ok(())
    })
}

/// Sets up whatever tracing, if any, is indicated by the supplied arguments. This can only be
/// called once and only if nothing else has already set the global tracing dispatcher. Calling this
/// is optional. If it isn't called, no tracing-based features will function. e.g. --time.
pub fn setup_tracing(args: &Args) -> Result<(), AlreadyInitialised> {
    if let Some(opts) = args.common().time_phase_options.as_ref() {
        timing::init_tracing(opts)
    } else if args.common().print_allocations.is_some() {
        debug_trace::init()
    } else {
        tracing_subscriber::registry()
            .with(fmt::layer().with_ansi(std::io::stdout().is_terminal()))
            .with(EnvFilter::from_env("ELYLD_LOG"))
            .try_init()
            .map_err(|_| AlreadyInitialised)
    }
}

/// This is effectively a data store for use while linking. It takes ownership of all the input data
/// that we read, which allows the linking stages to borrow that data. Dropping this struct might be
/// expensive, so the caller of the linker might want to think about when best to drop it - probably
/// together with the `LinkerOutput`. Note, calling `exit` without dropping this struct is an
/// option, but likely won't save any time, since the bulk of the work done during drop (unmapping
/// pages) will still happen anyway.
pub struct Linker<F: FileSystem = OsFileSystem> {
    /// We store our input files here once we've read them.
    inputs_arena: Arena<input_data::InputFile<F::Input>>,

    /// Paths used to match inputs against linker-script `EXCLUDE_FILE` patterns.
    script_paths: Arena<std::path::PathBuf>,

    /// Anything that doesn't need a custom Drop implementation can go in here. In practice, it's
    /// mostly just the decompressed copy of compressed string-merge sections.
    herd: elyld_util::arena::Herd,

    /// We'll fill this in when we're done linking and start shutting down. Once this is dropped,
    /// that signals the end of shutdown for the purposes of timing measurement.
    #[allow(dyn_drop)]
    shutdown_scope: AtomicCell<Vec<Box<dyn Drop>>>,

    /// A timing scope that exists for the whole time we're linking.
    #[allow(dyn_drop)]
    _link_scope: Vec<Box<dyn Drop>>,

    // File system used for reading of the inputs and writing of the output file(s).
    file_system: std::sync::Arc<F>,
}

/// Cleanup guard returned by [`Linker::run`], not an in-memory copy of the output.
///
/// Drop this before dropping the linker or parsed arguments it borrows. Keeping it alive delays
/// reclamation of link state but is not necessary to read the output file.
pub struct LinkerOutput<'layout_inputs> {
    #[allow(dyn_drop)]
    /// This is just here so that we defer its destruction. This allows us to (a) measure how long
    /// it takes to drop and (b) if we forked, signal our parent that we're done, then drop it in
    /// the background.
    _state: Option<Box<dyn Drop + Send + 'layout_inputs>>,
}

struct LinkedOutput<'data, P: EnginePlatform> {
    layout: Option<elyld_layout::Layout<'data, P>>,
    input_file_data: Vec<&'data dyn InputFileData>,
}

impl Linker<OsFileSystem> {
    #[must_use]
    pub fn new() -> Self {
        Self::with_file_system(OsFileSystem::new())
    }
}

impl<F: FileSystem> Linker<F> {
    pub fn with_file_system(file_system: F) -> Self {
        let thread_guard = timing::enter_linker_thread();
        let (guard_a, guard_b) = timing_guard!("Link");

        Self {
            file_system: std::sync::Arc::new(file_system),
            inputs_arena: Arena::new(),
            script_paths: Arena::new(),
            herd: Default::default(),
            shutdown_scope: Default::default(),
            _link_scope: vec![Box::new(guard_a), Box::new(guard_b), Box::new(thread_guard)],
        }
    }

    /// Runs the linker. The returned value isn't useful for anything, but is somewhat expensive to
    /// drop, so we leave it up to the caller to decide when to drop it. At the point at which we
    /// return, the output file should be usable.
    ///
    /// This method runs in whatever Rayon thread pool is currently installed. If no thread pool is
    /// installed, then Rayon's default global thread pool will be created and used. In either case,
    /// the value of `--threads` in `args` has no effect. If you want a thread pool configured from
    /// the supplied arguments, use the top-level [`run`] function instead, which creates such a
    /// pool, runs the linker in it, then tears it down together with other associated resources.
    /// Alternatively, you can use [`Args::with_thread_pool`] then call this function.
    pub fn run<'layout_inputs>(
        &'layout_inputs self,
        args: &'layout_inputs Args,
    ) -> error::Result<LinkerOutput<'layout_inputs>> {
        let version = args.common().version_message();
        match args.common().version_mode {
            args::VersionMode::ExitAfterPrint => {
                let mut stdout = std::io::stdout().lock();
                writeln!(stdout, "{version}")?;
                return Ok(LinkerOutput::empty());
            }
            args::VersionMode::Verbose => {
                let mut stdout = std::io::stdout().lock();
                writeln!(stdout, "{version}")?;
                // Continue linking if object files are specified
                if args.common().inputs.is_empty() {
                    return Ok(LinkerOutput::empty());
                }
            }
            args::VersionMode::VerboseWithEmulations => {
                let mut stdout = std::io::stdout().lock();
                writeln!(stdout, "{version}")?;
                args.print_emulation_info(&mut stdout)?;
                // Continue linking if object files are specified
                if args.common().inputs.is_empty() {
                    return Ok(LinkerOutput::empty());
                }
            }
            args::VersionMode::None => {
                // Don't print version
            }
        }

        if let Some(format) = args.output_format_to_print() {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{format}")?;
            stdout.flush()?;
            if args.common().inputs.is_empty() {
                return Ok(LinkerOutput::empty());
            }
        }

        if !args.common().incremental_batches.is_empty() {
            self.run_incremental_batches(args)?;
            return Ok(LinkerOutput::empty());
        }

        let result = match args {
            Args::Coff(coff_args) => crate::pe::link_for_arch(self, coff_args),
            Args::Elf(elf_args) => crate::elf::link_for_arch(self, elf_args),
            Args::MachO(macho_args) => crate::macho::link_for_arch(self, macho_args),
            Args::Wasm(wasm_args) => crate::wasm::link_for_arch(self, wasm_args),
        };

        if result.is_ok()
            && args.common().fatal_warnings
            && args
                .common()
                .warning_count
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        {
            crate::bail!("warnings being treated as errors");
        }

        result
    }

    fn link_for_arch<'data, P, A>(
        &'data self,
        args: &'data P::Args,
    ) -> error::Result<LinkerOutput<'data>>
    where
        P: EnginePlatform
            + Platform<FileLoader<'data, F> = elyld_layout::input_data::FileLoader<'data, F>>
            + Platform<FileWriterOutput<F> = file_writer::Output<F>>,
        A: Arch<Platform = P>,
        P::Args: crate::args::HasCommonArgs,
    {
        let output = self.link_for_arch_with_layout::<P, A>(args, None, |_| Ok(()))?;
        // We've finished linking. We consider everything from this point onwards as shutdown.
        let (g1, g2) = timing_guard!("Shutdown");
        self.shutdown_scope.store(vec![Box::new(g1), Box::new(g2)]);

        Ok(LinkerOutput {
            _state: Some(Box::new(output)),
        })
    }

    fn link_for_arch_with_layout<'data, P, A>(
        &'data self,
        args: &'data P::Args,
        incremental_reserve: Option<&mut elyld_layout::ReserveCapacity<P>>,
        prepare_layout: impl FnOnce(&mut elyld_layout::Layout<'data, P>) -> Result,
    ) -> error::Result<LinkedOutput<'data, P>>
    where
        P: EnginePlatform
            + Platform<FileLoader<'data, F> = elyld_layout::input_data::FileLoader<'data, F>>
            + Platform<FileWriterOutput<F> = file_writer::Output<F>>,
        A: Arch<Platform = P>,
        P::Args: crate::args::HasCommonArgs,
    {
        let mut file_loader = input_data::FileLoader::new(
            &self.inputs_arena,
            &self.script_paths,
            std::sync::Arc::clone(&self.file_system),
        );

        // Note, we propagate errors from `link_with_input_data` after we've checked if any files
        // changed. We want inputs-changed errors to take precedence over all other errors.
        let result = self.load_inputs_and_link::<P, A>(
            &mut file_loader,
            args,
            incremental_reserve,
            prepare_layout,
        );

        file_loader.verify_inputs_unchanged()?;

        let result = result?;

        if let Some(dep_file_path) = &args.dependency_file() {
            write_dependency_file(
                self.file_system.as_ref(),
                dep_file_path,
                args.output(),
                &file_loader.loaded_files,
            )
            .with_context(|| {
                format!(
                    "Failed to write dependency file `{}`",
                    dep_file_path.display()
                )
            })?;
        }

        if args.should_write_trace_file() {
            let mut buf = BufWriter::new(std::io::stdout());
            for input in &file_loader.loaded_files {
                writeln!(buf, "{}", input.filename.display())?;
            }
        }

        if args.print_stats() {
            eprintln!(
                "elyld: stats: {} input files, output `{}`",
                file_loader.loaded_files.len(),
                args.output().display()
            );
        }

        diff::maybe_diff()?;

        Ok(result)
    }

    pub fn file_system(&self) -> &F {
        self.file_system.as_ref()
    }

    fn load_inputs_and_link<'data, P, A>(
        &'data self,
        file_loader: &mut FileLoader<'data, F>,
        args: &'data P::Args,
        incremental_reserve: Option<&mut elyld_layout::ReserveCapacity<P>>,
        prepare_layout: impl FnOnce(&mut elyld_layout::Layout<'data, P>) -> Result,
    ) -> error::Result<LinkedOutput<'data, P>>
    where
        P: EnginePlatform
            + Platform<FileLoader<'data, F> = elyld_layout::input_data::FileLoader<'data, F>>
            + Platform<FileWriterOutput<F> = file_writer::Output<F>>,
        A: Arch<Platform = P>,
        P::Args: crate::args::HasCommonArgs,
    {
        let mut plugin = P::maybe_init_linker_plugin(args, &self.herd)?;

        let loaded =
            file_loader.load_inputs::<P>(&args.common().inputs, args, &mut plugin, &self.herd);

        crate::save_dir::SaveDir::from_common(args.common())?.finish(file_loader, args)?;

        let loaded = loaded?;

        for script in loaded.linker_scripts.iter().rev() {
            if let Some(name) = script.script.output_filename() {
                args.common().apply_script_output(name);
                break;
            }
        }

        if incremental_reserve.is_some() {
            for script in &loaded.linker_scripts {
                ensure!(
                    script.script.is_input_only(),
                    "Incremental linking only supports input-only linker scripts: `{}`",
                    script.input_file.filename.display()
                );
            }
        }

        if loaded
            .linker_scripts
            .iter()
            .any(|script| script.script.force_common_allocation())
        {
            args.apply_force_common_allocation();
        }
        if loaded
            .linker_scripts
            .iter()
            .any(|script| script.script.inhibit_common_allocation())
        {
            args.apply_inhibit_common_allocation();
        }
        if loaded
            .linker_scripts
            .iter()
            .any(|script| script.script.force_group_allocation())
        {
            args.apply_force_group_allocation();
        }

        let output_kind = crate::output_kind::new(args, file_loader);

        let input_that_is_output = file_loader.find_inputs_that_are_output(args.output());
        let mut output = file_writer::Output::new::<P>(
            args,
            output_kind,
            self.file_system.clone(),
            input_that_is_output,
        )?;

        let mut output_sections = OutputSections::with_base_address(
            args.image_base()
                .unwrap_or_else(|| A::start_memory_address(output_kind)),
            output_kind,
        );
        if let Some(base) = args.image_base() {
            let page_size = args.loadable_segment_alignment().value();
            if base % page_size != 0 {
                bail!("--image-base: address isn't multiple of page size: {base:#x}");
            }
        }
        output_sections.set_rosegment(args.rosegment());
        output_sections.set_loadable_segment_alignment(args.loadable_segment_alignment());

        let mut layout_rules_builder = LayoutRulesBuilder::default();

        let auxiliary =
            input_data::load_auxiliary_files(args, &self.inputs_arena, self.file_system.as_ref())?;

        let mut symbol_db = elyld_layout::symbol_db::SymbolDb::new(
            args,
            output_kind,
            auxiliary.version_script_data,
            auxiliary.export_list_data,
            &self.herd,
        )?;
        symbol_db.incremental = incremental_reserve.is_some();
        let mut per_symbol_flags = PerSymbolFlags::new();

        symbol_db.add_inputs(
            &mut per_symbol_flags,
            &mut output_sections,
            &mut layout_rules_builder,
            loaded,
        )?;

        symbol_db.apply_wrapped_symbol_overrides();

        let mut resolver = elyld_layout::resolution::Resolver::default();

        resolver
            .resolve_symbols_and_select_archive_entries(&mut symbol_db, &mut per_symbol_flags)?;

        // Now that we know which archive entries are being loaded, we can resolve alternative
        // symbol definitions.
        elyld_layout::symbol_db::resolve_alternative_symbol_definitions(
            &mut symbol_db,
            &mut per_symbol_flags,
            &resolver.resolved_groups,
        )?;

        if let Some(plugin) = plugin.as_mut()
            && P::plugin_is_initialised(plugin)
            && let Some(generated) =
                P::plugin_lto_codegen(plugin, &mut symbol_db, &mut resolver, &mut per_symbol_flags)?
        {
            let plugin_loaded = file_loader.load_inputs(&generated, args, &mut None, &self.herd)?;
            P::plugin_integrate_lto_objects(
                plugin,
                &mut symbol_db,
                &mut resolver,
                &mut per_symbol_flags,
                &mut output_sections,
                &mut layout_rules_builder,
                plugin_loaded,
            )?;
        }

        symbol_db.validate_export_list()?;

        // If it's a rust version script, apply the global symbol visibility now.
        // We previously downgraded all symbols to local visibility.
        if let VersionScript::Rust(rust_vscript) = &symbol_db.version_script {
            symbol_db.handle_rust_version_script(rust_vscript, &mut per_symbol_flags);
        }

        symbol_db.check_undefined_version_script_symbols()?;

        let layout_rules = layout_rules_builder.build::<P>(args);

        let resolved = resolver.resolve_sections_and_canonicalise_undefined(
            &mut symbol_db,
            &mut per_symbol_flags,
            &mut output_sections,
            &layout_rules,
        )?;

        let mut layout = elyld_layout::compute::<P, A>(
            symbol_db,
            per_symbol_flags,
            resolved,
            output_sections,
            incremental_reserve,
        )?;

        prepare_layout(&mut layout)?;

        if args.common().fatal_warnings
            && args
                .common()
                .warning_count
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        {
            crate::bail!("warnings being treated as errors");
        }

        output.set_size(elyld_layout::compute_total_file_size(
            &layout.section_layouts,
        ));
        elyld_layout::gc_stats::maybe_write_gc_stats(&layout.group_layouts, &layout.symbol_db)?;
        elyld_layout::map::maybe_write_map(&layout)?;

        let plugin_blocks_incremental = plugin.as_ref().is_some_and(P::plugin_blocks_incremental);
        let mut incremental_session = if args.incremental() {
            elyld_layout::incremental::IncrementalSession::from_args(args)
        } else {
            None
        };
        if let Some(session) = incremental_session.as_mut() {
            if let Some(reason) = elyld_layout::incremental::fallback_for_plugin_or_gc::<P>(
                args,
                plugin_blocks_incremental,
            ) {
                session.record_fallback(reason);
            }
            let (sections, has_strict_order_sections) = incremental_section_snapshot(&layout);
            if has_strict_order_sections {
                session.record_fallback("strict-order .init/.fini");
            }
            let records = layout.incremental_file_records();
            let input_paths: Vec<&Path> = file_loader
                .loaded_files
                .iter()
                .map(|f| f.filename.as_path())
                .collect();
            layout.incremental_atoms = session.bind_files(&records);
            layout.incremental_skip_payloads =
                session.plan_in_place_update(&sections, &records, &input_paths);
            if !layout.incremental_skip_payloads.is_empty()
                && let (Some(old_resolutions), Some(reverse_relocs)) = (
                    session.previous_resolutions.take(),
                    session.previous_reverse_relocs.take(),
                )
            {
                layout.incremental_patch = Some(elyld_layout::incremental::IncrementalPatchJob {
                    old_resolutions,
                    reverse_relocs,
                });
            }
        }

        P::write_output_file::<A, F>(&output, &layout)?;

        if let Some(session) = incremental_session {
            let (sections, has_strict_order_sections) = incremental_section_snapshot(&layout);
            let records = layout.incremental_file_records();
            let resolutions = layout.incremental_resolutions();
            let reverse_relocs = layout.take_reverse_relocs();
            session.finish(
                &file_loader
                    .loaded_files
                    .iter()
                    .map(|f| f.filename.as_path())
                    .collect::<Vec<_>>(),
                plugin_blocks_incremental,
                has_strict_order_sections,
                &sections,
                &resolutions,
                &reverse_relocs,
                &records,
            )?;
        }

        // We've finished linking. We consider everything from this point onwards as shutdown.
        let (g1, g2) = timing_guard!("Shutdown");
        self.shutdown_scope.store(vec![Box::new(g1), Box::new(g2)]);

        // Hold the input mappings so `LinkerOutput`'s drop can release them in parallel with the
        // layout.
        let input_file_data = file_loader
            .loaded_files
            .iter()
            .filter_map(|file| file.data.as_ref().map(|data| data as &dyn InputFileData))
            .collect();

        Ok(LinkedOutput {
            layout: Some(layout),
            input_file_data,
        })
    }
}

impl Default for Linker<OsFileSystem> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: FileSystem> Drop for Linker<F> {
    fn drop(&mut self) {
        timing_phase!("Drop inputs");
        self.inputs_arena = Arena::new();
        self.script_paths = Arena::new();
        self.herd = Default::default();
    }
}

impl<P: EnginePlatform> Drop for LinkedOutput<'_, P> {
    fn drop(&mut self) {
        timing_phase!("Drop layout");

        let input_file_data = std::mem::take(&mut self.input_file_data);

        rayon::join(
            || {
                input_file_data
                    .par_iter()
                    .for_each(|file| file.release_memory());
            },
            || {
                self.layout.take();
            },
        );
    }
}

impl<'data, P: EnginePlatform> LinkedOutput<'data, P> {
    fn layout_mut(&mut self) -> &mut elyld_layout::Layout<'data, P> {
        self.layout.as_mut().unwrap()
    }

    fn layout(&self) -> &elyld_layout::Layout<'data, P> {
        self.layout.as_ref().unwrap()
    }
}

impl LinkerOutput<'_> {
    fn empty() -> Self {
        LinkerOutput { _state: None }
    }
}

fn incremental_section_snapshot<P: EnginePlatform>(
    layout: &elyld_layout::Layout<P>,
) -> (Vec<elyld_layout::incremental::PersistedSection>, bool) {
    let mut sections = Vec::new();
    let mut has_strict_order_sections = false;
    layout.section_layouts.for_each(|id, rec| {
        let name = layout
            .output_sections
            .name(id)
            .map(|n| String::from_utf8_lossy(n.bytes()).into_owned())
            .unwrap_or_default();
        if rec.mem_size > 0 && (name == ".init" || name == ".fini") {
            has_strict_order_sections = true;
        }
        sections.push(elyld_layout::incremental::PersistedSection {
            name,
            file_offset: rec.file_offset,
            file_size: rec.file_size,
            mem_size: rec.mem_size,
        });
    });
    (sections, has_strict_order_sections)
}

/// Writes a dependency file in Makefile format.
fn write_dependency_file<I: InputFileData>(
    file_system: &impl FileSystem,
    dep_file_path: &Path,
    output_path: &Path,
    loaded_files: &[&LoadedInputFile<I>],
) -> Result<()> {
    timing_phase!("Write dependency file");

    let mut writer = Vec::new();

    // Collect unique dependency paths
    let mut seen = HashSet::new();
    let mut deps = Vec::new();
    for input_file in loaded_files {
        // Skip temporary files. e.g. those generated by linker plugins.
        if input_file.modifiers.temporary {
            continue;
        }

        let path_str = input_file.filename.display().to_string();
        if seen.insert(path_str.clone()) {
            deps.push(path_str);
        }
    }

    write!(writer, "{}:", output_path.display())?;

    for dep in &deps {
        write!(writer, " {dep}")?;
    }

    writeln!(writer)?;

    for dep in &deps {
        writeln!(writer, "\n{dep}:")?;
    }

    file_system.write_auxiliary(dep_file_path, &writer)?;
    Ok(())
}

/// Possibly initialise timing if a timing-related environment variable is active and it was enabled
/// in the build, otherwise, do nothing. See `BENCHMARKING.md` for details.
pub fn init_timing() -> Result {
    timing::setup()
}

pub fn should_fork(args: &Args) -> bool {
    args.common().should_fork()
}
