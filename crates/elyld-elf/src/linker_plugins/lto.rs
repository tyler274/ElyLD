use crate::{Elf, ElfClass};
use elyld_layout::EnginePlatform;
use elyld_layout::resolution::{ResolvedFile, ResolvedGroup};
use elyld_layout::symbol::UnversionedSymbolName;
use elyld_layout::symbol_db::SymbolDb;
use elyld_platform::Args as _;
use elyld_platform::value_flags::{FlagsForSymbol, PerSymbolFlags, ValueFlags};

pub(crate) fn mark_lto_symbols_for_dynamic_export<C: ElfClass>(
    symbol_db: &SymbolDb<Elf<C>>,
    per_symbol_flags: &mut PerSymbolFlags,
    resolved_groups: &[ResolvedGroup<Elf<C>>],
) {
    use elyld_layout::grouping::Group;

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

pub(crate) fn has_loaded_lto_input<P: EnginePlatform>(
    resolved_groups: &[ResolvedGroup<P>],
) -> bool {
    resolved_groups.iter().any(|group| {
        group
            .files
            .iter()
            .any(|file| matches!(file, ResolvedFile::LtoInput(_)))
    })
}

/// Marks symbols related to --wrap as having non-IR references. This ensures that the linker
/// plugin preserves these symbols in its output rather than internalising them.
pub(crate) fn mark_wrap_symbols_as_non_ir_ref<'data, P: EnginePlatform>(
    symbol_db: &SymbolDb<'data, P>,
    per_symbol_flags: &mut PerSymbolFlags,
) {
    for name in symbol_db.args.symbol_names_to_wrap() {
        for lookup_name in [
            name.clone(),
            format!("__wrap_{name}"),
            format!("__real_{name}"),
        ] {
            mark_non_ir_ref(symbol_db, per_symbol_flags, lookup_name.as_bytes());
        }
    }

    mark_non_ir_ref(symbol_db, per_symbol_flags, b"main");
}

fn mark_non_ir_ref<'data, P: EnginePlatform>(
    symbol_db: &SymbolDb<'data, P>,
    per_symbol_flags: &mut PerSymbolFlags,
    name: &[u8],
) {
    if let Some(symbol_id) = symbol_db.get_unversioned(&UnversionedSymbolName::prehashed(name)) {
        per_symbol_flags.set_flag(symbol_id, ValueFlags::HAS_NON_IR_REF);
    }
}
