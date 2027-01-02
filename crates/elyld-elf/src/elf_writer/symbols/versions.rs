use super::super::dynamic::EpilogueOffsets;
use super::super::types::TableWriter;
use crate as elf;
use crate::{ElfClass, Verdaux, Verdef, Vernaux, Verneed, VersionDef, Versym, part_id};
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, error};
use elyld_layout::file_writer::{excessive_allocation, insufficient_allocation};
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use object::LittleEndian;

#[derive(Default)]
pub(crate) struct VersionWriter<'out> {
    pub(crate) version_d: &'out mut [u8],
    pub(crate) version_r: &'out mut [u8],

    /// None if versioning is disabled, which we do if no symbols have versions.
    pub(crate) versym: Option<&'out mut [Versym]>,
}

impl<'out> VersionWriter<'out> {
    pub(crate) fn new(
        version_d: &'out mut [u8],
        version_r: &'out mut [u8],
        versym: Option<&'out mut [Versym]>,
    ) -> Self {
        Self {
            version_d,
            version_r,
            versym,
        }
    }

    pub(crate) fn set_next_symbol_version(&mut self, index: object::elf::VersionIndex) -> Result {
        if let Some(versym_table) = self.versym.as_mut() {
            let versym = versym_table
                .split_off_first_mut()
                .ok_or_else(|| insufficient_allocation(".gnu.version"))?;
            versym.0.set(LittleEndian, index.into());
        }
        Ok(())
    }

    pub(crate) fn take_bytes(&mut self, size: usize) -> Result<&'out mut [u8]> {
        self.version_r
            .split_off_mut(..size)
            .ok_or_else(|| insufficient_allocation(".gnu.version_r"))
    }

    pub(crate) fn take_verneed(&mut self) -> Result<&'out mut Verneed> {
        let bytes = self.take_bytes(size_of::<Verneed>())?;
        Ok(object::from_bytes_mut(bytes)
            .map_err(|_| error!("Incorrect .gnu.version_r alignment"))?
            .0)
    }

    pub(crate) fn take_auxes(&mut self, version_count: u16) -> Result<&'out mut [Vernaux]> {
        let bytes = self.take_bytes(size_of::<Vernaux>() * usize::from(version_count))?;
        object::slice_from_all_bytes_mut::<Vernaux>(bytes)
            .map_err(|_| error!("Invalid .gnu.version_r allocation"))
    }

    pub(crate) fn take_bytes_d(&mut self, size: usize) -> Result<&'out mut [u8]> {
        self.version_d
            .split_off_mut(..size)
            .ok_or_else(|| insufficient_allocation(".gnu.version_d"))
    }

    pub(crate) fn take_verdef(&mut self) -> Result<&'out mut Verdef> {
        let bytes = self.take_bytes_d(size_of::<Verdef>())?;
        Ok(object::from_bytes_mut::<Verdef>(bytes)
            .map_err(|_| error!("Incorrect .gnu.version_d alignment"))?
            .0)
    }

    pub(crate) fn take_verdaux(&mut self) -> Result<&'out mut Verdaux> {
        let bytes = self.take_bytes_d(size_of::<Verdaux>())?;
        Ok(object::from_bytes_mut::<Verdaux>(bytes)
            .map_err(|_| error!("Incorrect .gnu.version_d aux alignment"))?
            .0)
    }

    pub(crate) fn check_exhausted(&self, mem_sizes: &OutputSectionPartMap<u64>) -> Result {
        if let Some(versym) = self.versym.as_ref()
            && !versym.is_empty()
        {
            return Err(excessive_allocation(
                ".gnu.version",
                versym.len() as u64 * elf::GNU_VERSION_ENTRY_SIZE,
                mem_sizes.get(part_id::GNU_VERSION),
            ));
        }
        if !self.version_r.is_empty() {
            bail!(
                "Allocated too much space in .gnu.version_r. {} of {} bytes remain",
                self.version_r.len(),
                mem_sizes.get(part_id::GNU_VERSION_R)
            );
        }
        if !self.version_d.is_empty() {
            bail!(
                "Allocated too much space in .gnu.version_d. {} of {} bytes remain",
                self.version_d.len(),
                mem_sizes.get(part_id::GNU_VERSION_D)
            );
        }
        Ok(())
    }

    pub(crate) fn take_prefix(&mut self, num_symbols: usize) -> Option<&'out mut [Versym]> {
        self.versym.as_mut()?.split_off_mut(..num_symbols)
    }
}

pub(crate) const fn checked_verdef_parent_slot(
    parent_index: u16,
    emitted_non_base_count: usize,
) -> Option<usize> {
    if parent_index == 0 {
        return None;
    }
    let slot = (parent_index - 1) as usize;
    if slot < emitted_non_base_count {
        Some(slot)
    } else {
        None
    }
}

pub(crate) const fn checked_verdef_next_offset(
    verdef_bytes: usize,
    verdaux_bytes: usize,
    aux_count: u16,
) -> Option<u32> {
    let Some(aux_total) = verdaux_bytes.checked_mul(aux_count as usize) else {
        return None;
    };
    let Some(total) = verdef_bytes.checked_add(aux_total) else {
        return None;
    };
    if total > u32::MAX as usize {
        None
    } else {
        Some(total as u32)
    }
}

pub(crate) const fn checked_version_mapping_offset(
    raw_version_index: u16,
    mapping_len: usize,
) -> Option<usize> {
    let Some(offset_u16) = raw_version_index.checked_sub(object::elf::VER_NDX_GLOBAL.0) else {
        return None;
    };
    let offset = offset_u16 as usize;
    if offset < mapping_len {
        Some(offset)
    } else {
        None
    }
}

pub(crate) fn write_verdef<C: ElfClass>(
    verdefs: &[VersionDef],
    table_writer: &mut TableWriter<'_, '_, C>,
    soname: Option<&[u8]>,
    epilogue_offsets: &EpilogueOffsets,
) -> Result {
    if verdefs.is_empty() {
        return Ok(());
    }

    let e = LittleEndian;

    // Offsets of version strings, except the base version
    let mut version_string_offsets = Vec::with_capacity(verdefs.len() - 1);

    for (i, verdef) in verdefs.iter().enumerate() {
        let verdef_out = table_writer.version_writer.take_verdef()?;

        // Base version may use (already allocated) soname
        let (name, name_offset) = if i == 0 {
            if let Some(soname) = soname {
                (
                    soname,
                    epilogue_offsets
                        .soname
                        .expect("Soname offset must be present at this point"),
                )
            } else {
                let offset = table_writer
                    .dynsym_writer
                    .strtab_writer
                    .write_str(&verdef.name);
                (verdef.name.as_slice(), offset)
            }
        } else {
            let offset = table_writer
                .dynsym_writer
                .strtab_writer
                .write_str(&verdef.name);
            version_string_offsets.push(offset);
            (verdef.name.as_slice(), offset)
        };

        verdef_out.vd_version.set(e, object::elf::VER_DEF_CURRENT);
        // Mark first entry as base version
        verdef_out.vd_flags.set(
            e,
            if i == 0 {
                object::elf::VER_FLG_BASE
            } else {
                object::elf::VersionFlags(0)
            },
        );
        let ndx_offset = u16::try_from(i).context("Too many .gnu.version_d entries")?;
        let vd_ndx = object::elf::VER_NDX_GLOBAL
            .checked_offset(ndx_offset)
            .context("Version definition index overflow")?;
        verdef_out.vd_ndx.set(e, vd_ndx);
        let aux_count = if verdef.parent_index.is_some() { 2 } else { 1 };
        verdef_out.vd_cnt.set(e, aux_count);
        verdef_out.vd_hash.set(e, object::elf::hash(name));
        verdef_out.vd_aux.set(e, size_of::<crate::Verdef>() as u32);
        // Offset to the next entry, unless it's the last one
        let offset = if i < verdefs.len() - 1 {
            checked_verdef_next_offset(
                size_of::<crate::Verdef>(),
                size_of::<crate::Verdaux>(),
                aux_count,
            )
            .context("Version definition entry offset overflow")?
        } else {
            0
        };
        verdef_out.vd_next.set(e, offset);

        let verdaux = table_writer.version_writer.take_verdaux()?;
        verdaux.vda_name.set(e, name_offset);
        let next_vda = if verdef.parent_index.is_some() {
            size_of::<crate::Verdaux>() as u32
        } else {
            0
        };
        verdaux.vda_next.set(e, next_vda);

        if let Some(parent_index) = verdef.parent_index {
            let slot = checked_verdef_parent_slot(parent_index, version_string_offsets.len())
                .with_context(|| {
                    format!("Invalid version definition parent index {parent_index}")
                })?;
            let name_offset = version_string_offsets[slot];
            let verdaux = table_writer.version_writer.take_verdaux()?;
            verdaux.vda_name.set(e, name_offset);
            verdaux.vda_next.set(e, 0);
        }
    }

    Ok(())
}

pub(crate) fn copy_symbol_version(
    versym_in: &[Versym],
    local_symbol_index: usize,
    version_mapping: &[object::elf::VersionIndex],
    versym_out: &mut &mut [Versym],
) -> Result {
    let output_version = match versym_in.get(local_symbol_index) {
        None => object::elf::VER_NDX_GLOBAL,
        Some(versym) => {
            let input_version = versym.0.get(LittleEndian).index();
            if input_version.is_special() {
                input_version
            } else {
                let slot = checked_version_mapping_offset(input_version.0, version_mapping.len())
                    .with_context(|| {
                    format!(
                        "Symbol version index {} out of mapping bounds",
                        input_version.0
                    )
                })?;
                version_mapping[slot]
            }
        }
    };

    write_symbol_version(versym_out, output_version.into())
}

pub(crate) fn write_symbol_version(
    versym_out: &mut &mut [Versym],
    version: object::elf::VersymIndex,
) -> Result {
    versym_out
        .split_off_first_mut()
        .context("Insufficient .gnu.version allocation")?
        .0
        .set(LittleEndian, version);

    Ok(())
}

#[cfg(test)]
mod version_bounds_tests {
    use super::{
        checked_verdef_next_offset, checked_verdef_parent_slot, checked_version_mapping_offset,
    };

    #[test]
    fn verdef_parent_slot_rejects_zero_and_out_of_range() {
        assert_eq!(checked_verdef_parent_slot(0, 4), None);
        assert_eq!(checked_verdef_parent_slot(1, 0), None);
        assert_eq!(checked_verdef_parent_slot(1, 2), Some(0));
        assert_eq!(checked_verdef_parent_slot(2, 2), Some(1));
        assert_eq!(checked_verdef_parent_slot(3, 2), None);
        assert_eq!(checked_verdef_parent_slot(u16::MAX, 2), None);
    }

    #[test]
    fn verdef_next_offset_checks_overflow() {
        assert_eq!(checked_verdef_next_offset(20, 8, 1), Some(28));
        assert_eq!(checked_verdef_next_offset(20, 8, 2), Some(36));
        assert_eq!(checked_verdef_next_offset(usize::MAX, 8, 1), None);
        assert_eq!(checked_verdef_next_offset(0, u32::MAX as usize, 2), None);
    }

    #[test]
    fn version_mapping_offset_handles_bounds_and_underflow() {
        assert_eq!(checked_version_mapping_offset(0, 4), None);
        assert_eq!(checked_version_mapping_offset(1, 0), None);
        assert_eq!(checked_version_mapping_offset(1, 4), Some(0));
        assert_eq!(checked_version_mapping_offset(2, 4), Some(1));
        assert_eq!(checked_version_mapping_offset(5, 4), None);
        assert_eq!(checked_version_mapping_offset(u16::MAX, 4), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        checked_verdef_next_offset, checked_verdef_parent_slot, checked_version_mapping_offset,
    };

    #[kani::proof]
    fn kani_verdef_parent_slot_in_bounds() {
        let parent_index: u16 = kani::any();
        let emitted: usize = kani::any();
        match checked_verdef_parent_slot(parent_index, emitted) {
            Some(slot) => {
                assert!(parent_index >= 1);
                assert!(slot == (parent_index - 1) as usize);
                assert!(slot < emitted);
            }
            None => {
                assert!(parent_index == 0 || (parent_index - 1) as usize >= emitted);
            }
        }
    }

    #[kani::proof]
    fn kani_version_mapping_and_verdef_offset_safe() {
        let raw_idx: u16 = kani::any();
        let map_len: usize = kani::any();
        if let Some(slot) = checked_version_mapping_offset(raw_idx, map_len) {
            assert!(raw_idx >= object::elf::VER_NDX_GLOBAL.0);
            assert!(slot < map_len);
        }
        let aux_count: u16 = kani::any();
        if let Some(off) = checked_verdef_next_offset(20, 8, aux_count) {
            assert!(off as u64 == 20 + 8 * (aux_count as u64));
        }
    }
}
