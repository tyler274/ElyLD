use super::{RelrEncoder, RelrEntryEncoding};
use crate::part_id;
#[allow(unused_imports)]
use crate::types::Elf;
use crate::types::ElfClass;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure};
use elyld_layout as layout;
use elyld_layout::part_id::PartId;
use elyld_layout::symbol_db::SymbolId;
use elyld_layout::{CommonGroupState, ObjectLayoutState};
use elyld_platform::value_flags::ValueFlags;
use elyld_platform::{
    Arch, Args as _, ObjectFile, OutputKind, Platform, Relaxation as _, Relocation,
    SectionFlags as _, SectionHeader as _,
};
use linker_utils::elf::{RelocationKind, RelocationSize};
use linker_utils::relaxation::RelocationModifier;
use object::LittleEndian;
use object::read::elf::SectionHeader as _;
use rayon::Scope;
use std::sync::atomic;

#[inline(always)]
pub(crate) fn process_relocation<
    'data,
    'scope,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    R: Relocation<Platform = Elf<C>>,
>(
    object: &ObjectLayoutState<'data, Elf<C>>,
    common: &mut CommonGroupState<'data, Elf<C>>,
    rel: &R,
    section: &<A::Platform as Platform>::SectionHeader,
    section_part_id: PartId,
    resources: &'scope layout::GraphResources<'data, '_, Elf<C>>,
    queue: &mut layout::LocalWorkQueue<Elf<C>>,
    is_debug_section: bool,
    scope: &Scope<'scope>,
    relr_writer: &mut RelrEncoder<C>,
) -> Result<RelocationModifier> {
    let Some(local_sym_index) = rel.symbol() else {
        return Ok(RelocationModifier::Normal);
    };

    let local_symbol_id = object.symbol_id_range.input_to_id(local_sym_index);
    let symbol_id = resources.symbol_db.definition(local_symbol_id);
    let def_flags = resources.local_flags_for_symbol(symbol_id);
    let mut flags = def_flags;
    if symbol_id != local_symbol_id {
        flags.merge(resources.local_flags_for_symbol(local_symbol_id));
    }

    let mut classified = classify_symbol_relocation::<C, A, R>(
        object.object,
        rel,
        section,
        resources.symbol_db.args,
        resources.symbol_db.output_kind,
        flags,
    )?;

    materialize_relocation_requirements::<C, A, R>(
        common,
        rel,
        section,
        section_part_id,
        resources,
        is_debug_section,
        relr_writer,
        &mut classified,
        symbol_id,
    )?;

    let previous_flags = note_relocation_symbol_reference::<C, A>(
        symbol_id,
        def_flags,
        &classified,
        resources,
        queue,
        scope,
    );

    if !is_debug_section {
        elyld_layout::thunks::handle_thunk_extensions_for_relocation::<A>(
            section_part_id,
            resources,
            local_symbol_id,
            symbol_id,
            classified.r_type,
        );
    }

    layout::check_for_undefined::<A>(
        object,
        section,
        classified.rel_offset,
        local_sym_index,
        classified.flags,
        symbol_id,
        resources,
    )?;

    if classified.flags_to_add.needs_copy_relocation() && !previous_flags.needs_copy_relocation() {
        queue.send_copy_relocation_request::<A>(symbol_id, resources, scope);
    }

    Ok(classified.next_modifier)
}

/// Symbol and relocation-kind info needed for both GC edges and output accounting.
pub struct ClassifiedSymbolRelocation {
    /// Definition (and local) value flags before this relocation's contributions.
    pub flags: ValueFlags,
    pub flags_to_add: ValueFlags,
    pub rel_offset: u64,
    pub r_type: object::elf::RelocationType,
    pub rel_kind: linker_utils::elf::RelocationKind,
    pub rel_size: RelocationSize,
    pub next_modifier: RelocationModifier,
    pub section_is_writable: bool,
}

/// Effects on output state beyond the bytes of the relocated section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationRequirement {
    DynamicRelocation,
    RelativeRelocation,
    StaticTls,
    Tlsld,
    Textrel,
}

/// Resolve the relocated symbol and determine the effective relocation kind / initial flags.
#[inline(always)]
pub fn classify_symbol_relocation<
    'data,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    R: Relocation<Platform = Elf<C>>,
>(
    object: &crate::File<'data, C>,
    rel: &R,
    section: &<A::Platform as Platform>::SectionHeader,
    args: &elyld_args::elf::ElfArgs,
    output_kind: OutputKind,
    flags: ValueFlags,
) -> Result<ClassifiedSymbolRelocation> {
    let rel_offset = rel.offset();
    let r_type = rel.raw_type();
    let section_flags = section.sh_flags(LittleEndian);

    let mut next_modifier = RelocationModifier::Normal;
    let mut flags_to_add = ValueFlags::empty();
    let rel_info = if let Some(relaxation) = A::new_relaxation(
        r_type,
        object.raw_section_data(section)?,
        rel_offset,
        flags,
        output_kind,
        section_flags,
        None,
        1,
        0,
        rel.addend(),
        None,
    )
    .filter(|relaxation| args.should_relax() || relaxation.is_mandatory())
    {
        next_modifier = relaxation.next_modifier();
        if relaxation.needs_got_fallback() {
            flags_to_add |= ValueFlags::GOT;
        }
        relaxation.rel_info()
    } else {
        A::relocation_from_raw(r_type)?
    };

    Ok(ClassifiedSymbolRelocation {
        flags,
        flags_to_add: flags_to_add | layout::resolution_flags(rel_info.kind),
        rel_offset,
        r_type,
        rel_kind: rel_info.kind,
        rel_size: rel_info.size,
        next_modifier,
        section_is_writable: section.is_writable(),
    })
}

#[inline(always)]
pub fn relocation_requirements<
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    N: std::fmt::Display,
    D: std::fmt::Display,
>(
    args: &elyld_args::elf::ElfArgs,
    output_kind: OutputKind,
    section: &<A::Platform as Platform>::SectionHeader,
    is_debug_section: bool,
    classified: &mut ClassifiedSymbolRelocation,
    symbol_name: impl Fn() -> N,
    symbol_debug: impl Fn() -> D,
    mut require: impl FnMut(RelocationRequirement) -> Result,
) -> Result {
    let section_flags = section.sh_flags(LittleEndian);
    let flags = classified.flags;
    let r_type = classified.r_type;
    let section_is_writable = classified.section_is_writable;
    let flags_to_add = &mut classified.flags_to_add;
    let rel_kind = classified.rel_kind;

    let require_address_sized_relocation = || -> Result {
        (classified.rel_size == RelocationSize::ByteSize(C::ADDRESS_SIZE as u8))
            .then_some(())
            .with_context(|| {
                format!(
                    "Relocation {} against symbol `{}` cannot use a runtime address relocation: \
                     a full {}-byte address field is required; please recompile with -fPIC",
                    A::rel_type_to_string(r_type),
                    symbol_name(),
                    C::ADDRESS_SIZE,
                )
            })
    };

    if !section_flags.is_alloc() {
        // Non-alloc sections never get dynamic relocations.
    } else if rel_kind.is_tls() {
        if rel_kind == RelocationKind::TpOff && output_kind.is_shared_object() {
            bail!(
                "relocation {} against symbol `{}` cannot be used when making a shared object; \
                recompile with -fPIC",
                A::rel_type_to_string(r_type),
                symbol_name(),
            );
        }
        if does_relocation_require_static_tls(rel_kind) {
            require(RelocationRequirement::StaticTls)?;
        }
        if layout::needs_tlsld(rel_kind) {
            require(RelocationRequirement::Tlsld)?;
        }
    } else if rel_kind == RelocationKind::SymbolSize
        && flags.is_interposable()
        && (flags.is_dynamic() || output_kind.is_shared_object())
    {
        if !section_is_writable {
            bail!(
                "Cannot apply dynamic relocation {} to read-only section for symbol `{}`",
                A::rel_type_to_string(r_type),
                symbol_name(),
            );
        }
        require(RelocationRequirement::DynamicRelocation)?;
    } else if flags_to_add.needs_direct() && flags.is_interposable() {
        if output_kind.is_shared_object() && A::is_disallowed_for_interposable_symbols(r_type) {
            bail!(
                "relocation {} cannot be used when making a shared object; \
                recompile with -fPIC",
                A::rel_type_to_string(r_type),
            );
        }
        let is_narrow_absolute = rel_kind == RelocationKind::Absolute
            && classified.rel_size != RelocationSize::ByteSize(C::ADDRESS_SIZE as u8);
        if rel_kind == RelocationKind::Absolute && output_kind.is_position_independent() {
            require_address_sized_relocation()?;
        }
        let is_shared_ro_absolute = !section_is_writable
            && output_kind.is_shared_object()
            && rel_kind == RelocationKind::Absolute
            && !flags.is_absolute();
        if section_is_writable && !is_narrow_absolute {
            require(RelocationRequirement::DynamicRelocation)?;
        } else if is_shared_ro_absolute {
            if args.text_relocation_mode == elyld_args::elf::TextRelocationMode::Error {
                bail!(
                    "Cannot apply relocation {} to read-only section (-z text). \
                    Please recompile with -fPIC",
                    A::rel_type_to_string(r_type),
                );
            }
            require(RelocationRequirement::Textrel)?;
            require(RelocationRequirement::DynamicRelocation)?;
        } else if flags.is_function() {
            flags_to_add.remove(ValueFlags::DIRECT);
            *flags_to_add |= ValueFlags::PLT | ValueFlags::GOT | ValueFlags::CANONICAL_PLT;
        } else if !flags.is_absolute() {
            match args.copy_relocations_enabled() {
                elyld_args::CopyRelocations::Allowed => {
                    *flags_to_add |= ValueFlags::COPY_RELOCATION;
                }
                elyld_args::CopyRelocations::Disallowed(reason) => {
                    bail!(
                        "Direct relocation ({}) to dynamic symbol requires a copy relocation, \
                        but copy relocations are disabled because {reason}. {}",
                        A::rel_type_to_string(r_type),
                        symbol_debug(),
                    );
                }
            }
        }
        if rel_kind == RelocationKind::Absolute
            && output_kind.is_position_independent()
            && !section_is_writable
            && !flags.is_absolute()
            && !is_shared_ro_absolute
        {
            require(RelocationRequirement::Textrel)?;
            require(RelocationRequirement::RelativeRelocation)?;
        }
    } else if flags.is_ifunc()
        && rel_kind == RelocationKind::Absolute
        && A::absolute_ifunc_needs_irelative(output_kind, section_is_writable)
    {
        require_address_sized_relocation()?;
        if !section_is_writable {
            require(RelocationRequirement::Textrel)?;
        }
        require(RelocationRequirement::DynamicRelocation)?;
    } else if output_kind.is_position_independent()
        && rel_kind == RelocationKind::Absolute
        && (flags.has_link_time_address()
            || (flags.is_ifunc() && A::ifunc_address_uses_plt(output_kind)))
    {
        if section_is_writable {
            require_address_sized_relocation()?;
            require(RelocationRequirement::RelativeRelocation)?;
        } else if !is_debug_section {
            require_address_sized_relocation()?;
            if args.text_relocation_mode == elyld_args::elf::TextRelocationMode::Error {
                bail!(
                    "Cannot apply relocation {} to read-only section (-z text). \
                    Please recompile with -fPIC or link with -no-pie",
                    A::rel_type_to_string(r_type),
                );
            }
            require(RelocationRequirement::Textrel)?;
            require(RelocationRequirement::RelativeRelocation)?;
        }
    }

    let relocation_needs_got = flags_to_add.needs_got();
    let relocation_needs_got_for_address = relocation_needs_got && !flags_to_add.needs_plt();

    if flags.is_function() && relocation_needs_got_for_address {
        *flags_to_add |= ValueFlags::GOT_FOR_PLT_ENTRY;
    }
    if flags.is_ifunc() && !output_kind.is_static_executable() {
        *flags_to_add |= ValueFlags::GOT | ValueFlags::PLT;
    }
    if flags.is_ifunc() && relocation_needs_got && A::ifunc_address_uses_plt(output_kind) {
        *flags_to_add |= ValueFlags::IFUNC_GOT_FOR_ADDRESS;
    }

    Ok(())
}

/// Account for GOT/PLT/dynamic-reloc/TLS sizes implied by this relocation.
#[inline(always)]
pub(crate) fn materialize_relocation_requirements<
    'data,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    R: Relocation<Platform = Elf<C>>,
>(
    common: &mut CommonGroupState<'data, Elf<C>>,
    rel: &R,
    section: &<A::Platform as Platform>::SectionHeader,
    section_part_id: PartId,
    resources: &layout::GraphResources<'data, '_, Elf<C>>,
    is_debug_section: bool,
    relr_writer: &mut RelrEncoder<C>,
    classified: &mut ClassifiedSymbolRelocation,
    symbol_id: SymbolId,
) -> Result {
    let args = resources.symbol_db.args;
    let symbol_db = resources.symbol_db;
    let section_flags = section.sh_flags(LittleEndian);
    let flags = classified.flags;
    let r_type = classified.r_type;
    // Built-in `.eh_frame` is always emitted into the read-only PT_LOAD, even if an input
    // assembly section marked `.eh_frame` with `SHF_WRITE`.
    let is_builtin_eh_frame = section_part_id == part_id::EH_FRAME;
    let section_is_writable = elyld_verify_kernels::textrel::effective_dynamic_reloc_writable(
        classified.section_is_writable,
        is_builtin_eh_frame,
    );
    let textrel_mode = match args.text_relocation_mode {
        elyld_args::elf::TextRelocationMode::Ignore => {
            elyld_verify_kernels::textrel::TextRelMode::Allow
        }
        elyld_args::elf::TextRelocationMode::Warn => {
            elyld_verify_kernels::textrel::TextRelMode::Warn
        }
        elyld_args::elf::TextRelocationMode::Error => {
            elyld_verify_kernels::textrel::TextRelMode::Error
        }
    };
    let textrel_decision = elyld_verify_kernels::textrel::classify_dynamic_reloc_textrel(
        classified.section_is_writable,
        is_builtin_eh_frame,
        textrel_mode,
    );
    let flags_to_add = &mut classified.flags_to_add;
    let rel_kind = classified.rel_kind;

    let allocate_relative = |common: &mut CommonGroupState<'data, Elf<C>>,
                             relr_writer: &mut RelrEncoder<C>| {
        // The .eh_frame writer always emits RELA because it can move individual entries.
        if args.is_relr_enabled()
            && section_part_id != part_id::EH_FRAME
            && crate::can_pack_relative_relocation(
                section_flags,
                section.sh_addralign(LittleEndian).into(),
                rel.offset(),
            )
        {
            relr_writer.encode(rel.offset(), |_, encoding| {
                if matches!(encoding, RelrEntryEncoding::New) {
                    common.allocate(part_id::RELR_DYN, C::RELR_ENTRY_SIZE);
                }
                Ok(())
            })
        } else {
            common.allocate(part_id::RELA_DYN_RELATIVE, C::DYN_REL_ENTRY_SIZE);
            Ok(())
        }
    };

    let require_address_sized_relocation = || -> Result {
        ensure!(
            classified.rel_size == RelocationSize::ByteSize(C::ADDRESS_SIZE as u8),
            "Relocation {} against symbol `{}` cannot use a runtime address relocation: \
             a full {}-byte address field is required; please recompile with -fPIC",
            A::rel_type_to_string(r_type),
            symbol_db.symbol_name_for_display(symbol_id),
            C::ADDRESS_SIZE,
        );
        Ok(())
    };

    if !section_flags.is_alloc() {
        // Non-alloc sections never get dynamic relocations, so there's nothing to do here.
    } else if rel_kind.is_tls() {
        if does_relocation_require_static_tls(rel_kind) {
            resources
                .has_static_tls
                .store(true, atomic::Ordering::Relaxed);
        }

        if layout::needs_tlsld(rel_kind)
            && !resources
                .layout_resources_ext
                .uses_tlsld
                .load(atomic::Ordering::Relaxed)
        {
            resources
                .layout_resources_ext
                .uses_tlsld
                .store(true, atomic::Ordering::Relaxed);
        }
    } else if rel_kind == RelocationKind::SymbolSize
        && flags.is_interposable()
        && (flags.is_dynamic() || symbol_db.output_kind.is_shared_object())
    {
        if !section_is_writable {
            bail!(
                "Cannot apply dynamic relocation {} to read-only section for symbol `{}`",
                A::rel_type_to_string(r_type),
                resources.symbol_db.symbol_name_for_display(symbol_id),
            );
        }
        common.allocate(part_id::RELA_DYN_GENERAL, C::DYN_REL_ENTRY_SIZE);
    } else if flags_to_add.needs_direct() && flags.is_interposable() {
        if symbol_db.output_kind.is_shared_object()
            && A::is_disallowed_for_interposable_symbols(r_type)
        {
            bail!(
                "relocation {} cannot be used when making a shared object; \
                recompile with -fPIC",
                A::rel_type_to_string(r_type),
            );
        }
        if rel_kind == RelocationKind::Absolute && symbol_db.output_kind.is_position_independent() {
            require_address_sized_relocation()?;
        }
        let needs_plt_for_call = classified.rel_size.is_ppc64_branch();
        let is_shared_ro_absolute = !needs_plt_for_call
            && !section_is_writable
            && symbol_db.output_kind.is_shared_object()
            && rel_kind == RelocationKind::Absolute
            && !flags.is_absolute();

        if !needs_plt_for_call && section_is_writable {
            common.allocate(part_id::RELA_DYN_GENERAL, C::DYN_REL_ENTRY_SIZE);
        } else if is_shared_ro_absolute {
            match textrel_decision {
                elyld_verify_kernels::textrel::TextRelDecision::ErrorTextRel => {
                    bail!(
                        "Cannot apply relocation {} to read-only section (-z text). \
                        Please recompile with -fPIC",
                        A::rel_type_to_string(r_type),
                    );
                }
                elyld_verify_kernels::textrel::TextRelDecision::EmitTextRel
                | elyld_verify_kernels::textrel::TextRelDecision::AllowedWritable => {
                    resources.has_textrel.store(true, atomic::Ordering::Relaxed);
                    common.allocate(part_id::RELA_DYN_GENERAL, C::DYN_REL_ENTRY_SIZE);
                }
            }
        } else if needs_plt_for_call {
            flags_to_add.remove(ValueFlags::DIRECT);
            // Omit CANONICAL_PLT. Its non-zero st_value would be a definition to glibc, so ld.so
            // would call the ppc64 stub with its own r2.
            *flags_to_add |= ValueFlags::PLT | ValueFlags::GOT;
        } else if flags.is_function() {
            // Create a PLT entry for the function and refer to that instead.
            flags_to_add.remove(ValueFlags::DIRECT);
            *flags_to_add |= ValueFlags::PLT | ValueFlags::GOT | ValueFlags::CANONICAL_PLT;
        } else if !flags.is_absolute() {
            match args.copy_relocations_enabled() {
                elyld_args::CopyRelocations::Allowed => {
                    *flags_to_add |= ValueFlags::COPY_RELOCATION;
                }
                elyld_args::CopyRelocations::Disallowed(reason) => {
                    // Text relocations against interposable symbols are not supported, so if we
                    // can't apply a copy relocation, we error instead.
                    bail!(
                        "Direct relocation ({}) to dynamic symbol from non-writable section, \
                        but copy relocations are disabled because {reason}. {}",
                        A::rel_type_to_string(r_type),
                        resources.symbol_debug(symbol_id),
                    );
                }
            }
        }

        if rel_kind == RelocationKind::Absolute
            && symbol_db.output_kind.is_position_independent()
            && !section_is_writable
            && !flags.is_absolute()
            && !is_shared_ro_absolute
        {
            resources.has_textrel.store(true, atomic::Ordering::Relaxed);
            allocate_relative(common, relr_writer)?;
        }
    } else if flags.is_ifunc()
        && rel_kind == RelocationKind::Absolute
        && A::absolute_ifunc_needs_irelative(symbol_db.output_kind, section_is_writable)
    {
        require_address_sized_relocation()?;
        if !section_is_writable {
            resources.has_textrel.store(true, atomic::Ordering::Relaxed);
        }
        common.allocate(part_id::RELA_DYN_GENERAL, C::DYN_REL_ENTRY_SIZE);
    } else if symbol_db.output_kind.is_position_independent()
        && rel_kind == RelocationKind::Absolute
        && (flags.has_link_time_address()
            || (flags.is_ifunc() && A::ifunc_address_uses_plt(symbol_db.output_kind)))
    {
        if section_is_writable {
            require_address_sized_relocation()?;

            allocate_relative(common, relr_writer)?;
        } else if !is_debug_section || (is_builtin_eh_frame && classified.section_is_writable) {
            // FDEs are processed like debug sections, but an absolute pointer in a writable input
            // `.eh_frame`, such as an LSDA pointer, gets a relative relocation like one in a CIE.
            require_address_sized_relocation()?;
            match textrel_decision {
                elyld_verify_kernels::textrel::TextRelDecision::ErrorTextRel => {
                    bail!(
                        "Cannot apply relocation {} to read-only section (-z text). \
                        Please recompile with -fPIC or link with -no-pie",
                        A::rel_type_to_string(r_type),
                    );
                }
                elyld_verify_kernels::textrel::TextRelDecision::EmitTextRel
                | elyld_verify_kernels::textrel::TextRelDecision::AllowedWritable => {
                    resources.has_textrel.store(true, atomic::Ordering::Relaxed);
                    allocate_relative(common, relr_writer)?;
                }
            }
        }
    }

    // For ifunc symbols with GOT-relative references (like R_X86_64_GOTPCRELX), we need a
    // separate GOT entry for address equality. The main GOT entry will be used by the PLT stub
    // with an IRELATIVE relocation, while this extra entry will contain the PLT stub address so
    // that all references to the ifunc return the same address.

    let relocation_needs_got = flags_to_add.needs_got();
    let relocation_needs_got_for_address = relocation_needs_got && !flags_to_add.needs_plt();

    if flags.is_function() && relocation_needs_got_for_address {
        *flags_to_add |= ValueFlags::GOT_FOR_PLT_ENTRY;
    }

    if flags.is_ifunc() && !symbol_db.output_kind.is_static_executable() {
        *flags_to_add |= ValueFlags::GOT | ValueFlags::PLT;
    }

    if flags.is_ifunc() && relocation_needs_got && A::ifunc_address_uses_plt(symbol_db.output_kind)
    {
        *flags_to_add |= ValueFlags::IFUNC_GOT_FOR_ADDRESS;
    }

    Ok(())
}

/// Record that a live section references `classified.symbol_id` and enqueue graph work if needed.
#[inline(always)]
pub(crate) fn note_relocation_symbol_reference<
    'data,
    'scope,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
>(
    symbol_id: SymbolId,
    def_flags: ValueFlags,
    classified: &ClassifiedSymbolRelocation,
    resources: &'scope layout::GraphResources<'data, '_, Elf<C>>,
    queue: &mut layout::LocalWorkQueue<Elf<C>>,
    scope: &Scope<'scope>,
) -> ValueFlags {
    let flags = classified.flags;
    let flags_to_add = classified.flags_to_add;

    // Flags are strictly monotonic (OR-only) during graph traversal. Skip the
    // exclusive cache-line RMW when all requested bits and section-load state
    // are already observed on the definition symbol.
    if def_flags.contains(flags_to_add) && def_flags.has_section_load() {
        return def_flags;
    }

    let atomic_flags = &resources.per_symbol_flags.get_atomic(symbol_id);
    let previous_flags = atomic_flags.fetch_or(flags_to_add);

    // `EXPORT_DYNAMIC` can be copied from an LTO IR symbol before GC. It is a
    // resolution flag, but it does not load the defining section. A later GOT or
    // direct reference still has to.
    if !previous_flags.has_section_load() {
        if flags.is_ifunc() && resources.symbol_db.output_kind.is_static_executable() {
            atomic_flags.fetch_or(ValueFlags::GOT | ValueFlags::PLT);
        }

        queue.send_symbol_request::<A>(symbol_id, resources, scope);
    }

    previous_flags
}

/// Returns whether the supplied relocation type requires static TLS. If true and we're writing a
/// shared object, then the STATIC_TLS will be set in the shared object which is a signal to the
/// runtime loader that the shared object cannot be loaded at runtime (e.g. with dlopen).
pub(crate) fn does_relocation_require_static_tls(rel_kind: RelocationKind) -> bool {
    layout::resolution_flags(rel_kind) == ValueFlags::GOT_TLS_OFFSET
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_i386::ElfI386;
    use crate::types::Class32;
    use crate::writable_elf::WritableSectionHeader as _;
    use elyld_args::elf::{ElfArgs, TextRelocationMode};
    use linker_utils::elf::shf;
    use object::elf::SectionHeader32;

    fn make_i386_text_header() -> SectionHeader32<LittleEndian> {
        let zeros = [0u8; size_of::<SectionHeader32<LittleEndian>>()];
        let mut hdr = *object::pod::from_bytes::<SectionHeader32<LittleEndian>>(&zeros)
            .unwrap()
            .0;
        hdr.set_type(object::elf::SHT_PROGBITS);
        hdr.set_flags(shf::ALLOC | shf::EXECINSTR).unwrap();
        hdr.set_size(16).unwrap();
        hdr.set_alignment(16).unwrap();
        hdr
    }

    fn make_i386_abs32_classified(flags: ValueFlags) -> ClassifiedSymbolRelocation {
        ClassifiedSymbolRelocation {
            flags,
            flags_to_add: ValueFlags::DIRECT,
            rel_offset: 1,
            r_type: object::elf::R_386_32,
            rel_kind: RelocationKind::Absolute,
            rel_size: RelocationSize::ByteSize(4),
            next_modifier: RelocationModifier::Normal,
            section_is_writable: false,
        }
    }

    #[test]
    fn i386_pie_textrel_requires_relative_and_textrel() {
        let header = make_i386_text_header();
        let args = ElfArgs::default();
        let mut classified = make_i386_abs32_classified(ValueFlags::NON_INTERPOSABLE);
        let mut reqs = Vec::new();
        relocation_requirements::<Class32, ElfI386, _, _>(
            &args,
            OutputKind::DynamicExecutable(elyld_platform::RelocationModel::PositionIndependent),
            &header,
            false,
            &mut classified,
            || "g",
            || "g",
            |req| {
                reqs.push(req);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            reqs,
            vec![
                RelocationRequirement::Textrel,
                RelocationRequirement::RelativeRelocation,
            ]
        );
    }

    #[test]
    fn i386_pie_z_text_rejects_textrel() {
        let header = make_i386_text_header();
        let mut args = ElfArgs::default();
        args.text_relocation_mode = TextRelocationMode::Error;
        let mut classified = make_i386_abs32_classified(ValueFlags::NON_INTERPOSABLE);
        let err = relocation_requirements::<Class32, ElfI386, _, _>(
            &args,
            OutputKind::DynamicExecutable(elyld_platform::RelocationModel::PositionIndependent),
            &header,
            false,
            &mut classified,
            || "g",
            || "g",
            |_| Ok(()),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("R_386_32"), "unexpected error: {msg}");
        assert!(msg.contains("-z text"), "unexpected error: {msg}");
    }

    #[test]
    fn i386_shared_interposable_textrel_requires_dynamic_and_textrel() {
        let header = make_i386_text_header();
        let args = ElfArgs::default();
        let mut classified = make_i386_abs32_classified(ValueFlags::empty());
        let mut reqs = Vec::new();
        relocation_requirements::<Class32, ElfI386, _, _>(
            &args,
            OutputKind::SharedObject,
            &header,
            false,
            &mut classified,
            || "g",
            || "g",
            |req| {
                reqs.push(req);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            reqs,
            vec![
                RelocationRequirement::Textrel,
                RelocationRequirement::DynamicRelocation,
            ]
        );
    }

    #[test]
    fn i386_shared_z_text_rejects_interposable_textrel() {
        let header = make_i386_text_header();
        let mut args = ElfArgs::default();
        args.text_relocation_mode = TextRelocationMode::Error;
        let mut classified = make_i386_abs32_classified(ValueFlags::empty());
        let err = relocation_requirements::<Class32, ElfI386, _, _>(
            &args,
            OutputKind::SharedObject,
            &header,
            false,
            &mut classified,
            || "g",
            || "g",
            |_| Ok(()),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("R_386_32"), "unexpected error: {msg}");
        assert!(msg.contains("-z text"), "unexpected error: {msg}");
    }

    #[test]
    fn exec_and_odd_offsets_excluded_from_relr() {
        assert!(!crate::can_pack_relative_relocation(
            shf::ALLOC | shf::EXECINSTR,
            16,
            0,
        ));
        assert!(!crate::can_pack_relative_relocation(
            shf::ALLOC | shf::WRITE,
            16,
            1,
        ));
        assert!(crate::can_pack_relative_relocation(
            shf::ALLOC | shf::WRITE,
            8,
            8,
        ));
        assert!(crate::can_pack_relative_relocation(shf::ALLOC, 8, 8));
    }
}
