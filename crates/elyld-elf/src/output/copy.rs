#[allow(unused_imports)]
use crate::types::Elf;
use crate::types::ElfClass;
use crate::{CopyRelocationInfo, output_section_id, part_id};
use elyld_error::error::{Context as _, Result};
use elyld_layout as layout;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::symbol_db::{SymbolDb, SymbolId};
use elyld_layout::{CommonGroupState, EnginePlatform, timing_phase, verbose_timing_phase};
use elyld_platform::value_flags::{AtomicPerSymbolFlags, ValueFlags};
use elyld_platform::{ObjectFile, Symbol as _};
use elyld_util::alignment::Alignment;
use hashbrown::HashMap;
use itertools::Itertools as _;
use rayon::prelude::*;

/// Where we've decided that we need copy relocations, look for symbols with the same address as the
/// symbols with copy relocations. If the other symbol is non-weak, then we do the copy relocation
/// for that symbol instead. We also request dynamic symbol definitions for each copy relocation.
/// For that reason, this needs to be done before we merge dynamic symbol definitions.
pub(crate) fn finalise_copy_relocations<'data, C: ElfClass>(
    group_states: &mut [layout::GroupState<'data, Elf<C>>],
    symbol_db: &SymbolDb<'data, Elf<C>>,
    symbol_flags: &AtomicPerSymbolFlags,
) -> Result {
    timing_phase!("Finalise copy relocations");

    group_states.par_iter_mut().try_for_each(|group| {
        verbose_timing_phase!("Finalise copy relocations for group");
        for file in &mut group.files {
            if let layout::FileLayoutState::Dynamic(dynamic) = file {
                // Skip iterating over our symbol table if we don't have any copy relocations.
                if dynamic.format_specific.copy_relocations.is_empty() {
                    continue;
                }

                select_copy_relocation_alternatives(
                    dynamic,
                    symbol_flags,
                    &mut group.common,
                    symbol_db,
                )?;
            }
        }

        Ok(())
    })
}

/// Looks for any non-weak symbols at the same addresses as any of our copy relocations. If
/// found, we'll generate the copy relocation for the strong symbol instead of weak symbol at
/// the same address.
pub(crate) fn select_copy_relocation_alternatives<'data, C: ElfClass>(
    state: &mut layout::DynamicLayoutState<'data, Elf<C>>,
    per_symbol_flags: &AtomicPerSymbolFlags,
    common: &mut CommonGroupState<'data, Elf<C>>,
    symbol_db: &SymbolDb<'data, Elf<C>>,
) -> Result {
    for (i, symbol) in state.object.enumerate_symbols() {
        let address = symbol.value();
        let Some(info) = state.format_specific.copy_relocations.get_mut(&address) else {
            continue;
        };

        let symbol_id = state.symbol_id_range.input_to_id(i);

        if !symbol_db.is_canonical(symbol_id) {
            continue;
        }

        layout::export_dynamic(common, symbol_id, symbol_db)?;

        per_symbol_flags
            .get_atomic(symbol_id)
            .fetch_or(ValueFlags::COPY_RELOCATION);

        if symbol.is_weak() || !info.is_weak || info.symbol_id == symbol_id {
            continue;
        }

        info.symbol_id = symbol_id;
        info.is_weak = false;
    }

    Ok(())
}

pub(crate) struct CopyRelocationSlot {
    pub(crate) section_id: elyld_platform::output_section_id::OutputSectionId,
    pub(crate) alignment: Alignment,
    pub(crate) aligned_size: u64,
}

pub(crate) fn copy_relocation_slot<'data, C: ElfClass>(
    object: &crate::File<'data, C>,
    symbol_id_range: elyld_platform::SymbolIdRange,
    symbol_id: SymbolId,
) -> Result<CopyRelocationSlot> {
    let symbol_index = symbol_id_range.id_to_input(symbol_id);
    let symbol = object.symbol(symbol_index)?;

    let section_index = object
        .symbol_section(symbol, symbol_index)?
        .context("Copy relocation for undefined symbol")?;
    let section = object.section(section_index)?;

    let alignment = copy_relocation_alignment(symbol.value(), object.section_alignment(section)?)?;
    // RELRO definitions (vtables / read-only pointer tables in `.data.rel.ro`) must be copied
    // into the RELRO output. Other copy relocations stay in BSS.
    let section_id = copy_relocation_output_section(object.section_name(section_index)?);
    let aligned_size = alignment.align_up(symbol.size());

    Ok(CopyRelocationSlot {
        section_id,
        alignment,
        aligned_size,
    })
}

pub(crate) fn allocate_for_copy_relocations<'data, C: ElfClass>(
    state: &layout::DynamicLayoutState<'data, Elf<C>>,
    common: &mut CommonGroupState<'data, Elf<C>>,
) -> Result {
    for value in state.format_specific.copy_relocations.values() {
        let slot = copy_relocation_slot(state.object, state.symbol_id_range, value.symbol_id)?;
        common.allocate(
            slot.section_id
                .part_id_with_alignment::<Elf<C>>(slot.alignment),
            slot.aligned_size,
        );

        // Allocate space required for the copy relocation itself.
        common.allocate(part_id::RELA_DYN_GENERAL, C::DYN_REL_ENTRY_SIZE);
    }

    Ok(())
}

pub(crate) fn assign_copy_relocation_addresses<'data, C: ElfClass>(
    state: &layout::DynamicLayoutState<'data, Elf<C>>,
    copy_relocation_symbols: &[SymbolId],
    memory_offsets: &mut OutputSectionPartMap<u64>,
) -> Result<HashMap<u64, u64>> {
    copy_relocation_symbols
        .iter()
        .map(|&symbol_id| {
            let symbol_index = state.symbol_id_range.id_to_input(symbol_id);
            let symbol = state.object.symbol(symbol_index)?;
            let slot = copy_relocation_slot(state.object, state.symbol_id_range, symbol_id)?;
            let output_address = assign_copy_relocation_address::<C>(
                slot.section_id,
                slot.alignment,
                slot.aligned_size,
                memory_offsets,
            );

            Ok((symbol.value(), output_address))
        })
        .try_collect()
}

/// GNU ld aligns a copy relocation to the symbol's address, not to the
/// alignment of the whole input section. A vtable in a 32-byte-aligned
/// `.data.rel.ro` is often only 8-byte aligned itself.
fn copy_relocation_alignment(symbol_value: u64, section_alignment: u64) -> Result<Alignment> {
    let from_symbol = if symbol_value == 0 {
        section_alignment
    } else {
        1u64 << symbol_value.trailing_zeros().min(63)
    };
    let value = from_symbol.min(section_alignment.max(1)).max(1);
    Alignment::new(value).context("Invalid copy relocation alignment")
}

pub(crate) fn copy_relocation_output_section(
    name: &[u8],
) -> elyld_platform::output_section_id::OutputSectionId {
    if name == b".data.rel.ro" || name.starts_with(b".data.rel.ro.") {
        output_section_id::DATA_REL_RO
    } else {
        output_section_id::BSS
    }
}

/// Assigns the address for the copy relocation of a symbol.
pub(crate) fn assign_copy_relocation_address<C: ElfClass>(
    section_id: elyld_platform::output_section_id::OutputSectionId,
    alignment: Alignment,
    size: u64,
    memory_offsets: &mut OutputSectionPartMap<u64>,
) -> u64 {
    let out = memory_offsets.get_mut(section_id.part_id_with_alignment::<Elf<C>>(alignment));
    let a = *out;
    *out += alignment.align_up(size);
    a
}

impl CopyRelocationInfo {
    pub(crate) fn add_symbol<'data, P: EnginePlatform>(
        &mut self,
        symbol_id: SymbolId,
        is_weak: bool,
        resources: &layout::GraphResources<'data, '_, P>,
    ) {
        if self.symbol_id == symbol_id || is_weak {
            return;
        }

        if !self.is_weak {
            resources.symbol_db.warning(format!(
                "Multiple non-weak symbols at the same address have copy relocations: {}, {}",
                resources.symbol_debug(self.symbol_id),
                resources.symbol_debug(symbol_id)
            ));
        }

        self.symbol_id = symbol_id;
        self.is_weak = false;
    }
}
