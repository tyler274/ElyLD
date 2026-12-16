//! Code to double-check that we did certain things correctly. Generally only used in debug builds.
//!
//! Output validation stays with the ELF write path (`elf_writer` calls this when
//! `--validate-output` / `ELYLD_VALIDATE_OUTPUT=1` is set). Integration tests always enable that.

use crate as elf;
use crate::ElfClass;
use elyld_error::error;
use elyld_error::error::{Context as _, Result};
use elyld_layout::Layout;
use elyld_platform::{ObjectFile as _, Platform};
use elyld_util::elf_invariants::{
    PtLoadSegmentMeta, PtLoadValidationPolicy, validate_pt_load_segments_with_policy,
};
use linker_utils::elf::secnames::GOT_SECTION_NAME_STR;
use object::LittleEndian;
use object::read::elf::{FileHeader as _, ProgramHeader as _, SectionHeader as _};

type ElfLayout<'data, C> = Layout<'data, elf::Elf<C>>;

pub(crate) fn validate_bytes<C: ElfClass>(layout: &ElfLayout<C>, file_bytes: &[u8]) -> Result {
    let object =
        elf::File::<C>::parse_bytes(file_bytes, true).context("Failed to parse our output file")?;
    validate_program_headers::<C>(layout, file_bytes)?;
    validate_object(&object, layout).context("Output validation failed")
}

fn validate_program_headers<C: ElfClass>(layout: &ElfLayout<C>, file_bytes: &[u8]) -> Result {
    if layout.args().only_keep_debug() {
        return Ok(());
    }
    let header = C::FileHeader::parse(file_bytes)?;
    let endian = header.endian()?;
    let phdrs = header.program_headers(endian, file_bytes)?;
    let metas: Vec<PtLoadSegmentMeta> = phdrs
        .iter()
        .map(|ph| PtLoadSegmentMeta {
            p_type: ph.p_type(endian).0,
            p_flags: ph.p_flags(endian).0,
            p_offset: ph.p_offset(endian).into(),
            p_vaddr: ph.p_vaddr(endian).into(),
            p_paddr: ph.p_paddr(endian).into(),
            p_filesz: ph.p_filesz(endian).into(),
            p_memsz: ph.p_memsz(endian).into(),
            p_align: ph.p_align(endian).into(),
        })
        .collect();
    let policy = PtLoadValidationPolicy {
        enforce_wx: layout.args().rwx_segment_report == elyld_args::elf::RwxSegmentReport::Error,
        check_filesz_le_memsz: false,
        check_page_congruence: false,
        check_vma_overlap: false,
        check_paddr_overlap: false,
    };
    validate_pt_load_segments_with_policy(&metas, policy).map_err(|err| error!("{err}"))
}

/// Checks that what we actually wrote to our output file matches what we intended to write in
/// `layout`.
fn validate_object<C: ElfClass>(object: &elf::File<'_, C>, layout: &ElfLayout<C>) -> Result {
    if !layout.symbol_db.output_kind.has_fixed_load_address() || layout.args().only_keep_debug() {
        // For now, we only validate fixed-address outputs. The only thing we're currently
        // validating is GOT entries, which have dynamic relocations in position-independent
        // outputs or won't be written in --only-keep-debug.
        return Ok(());
    }
    let Some((_, got)) = object.section_by_name(GOT_SECTION_NAME_STR) else {
        return Ok(());
    };

    let got_data = got.data(LittleEndian, object.data)?;

    for (symbol_name, symbol_id) in layout.symbol_db.all_unversioned_symbols() {
        match layout.local_symbol_resolution(*symbol_id) {
            None => {}
            Some(resolution) => {
                <elf::Elf<C> as Platform>::validate_resolution(
                    symbol_name.bytes(),
                    resolution,
                    got,
                    got_data,
                )?;
            }
        }
    }
    for group in &layout.group_layouts {
        for file in &group.files {
            match file {
                elyld_layout::FileLayout::Object(obj) => {
                    for (sec_index, _sec) in obj.object.sections.enumerate() {
                        if let Some(resolution) =
                            obj.section_resolutions[sec_index.0].full_resolution()
                        {
                            <elf::Elf<C> as Platform>::validate_resolution(
                                obj.object.section_name(sec_index)?,
                                &resolution,
                                got,
                                got_data,
                            )?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}
