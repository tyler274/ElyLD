use crate::part_id;
use crate::types::{ElfClass, ElfCrel, ElfRel, ElfRela};
use elyld_error::ensure;
use elyld_error::error::{Context as _, Result};
use elyld_layout as layout;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_platform::{FileId, FrameIndex, Relocation, SymbolId};
use smallvec::SmallVec;
use std::mem::offset_of;
use std::ops::Range;
use std::sync::Mutex;
use zerocopy::{FromBytes, IntoBytes, KnownLayout};

/// See <https://refspecs.linuxfoundation.org/LSB_1.3.0/gLSB/gLSB/ehframehdr.html>
#[derive(FromBytes, IntoBytes, KnownLayout, Clone, Copy)]
#[repr(C)]
pub struct EhFrameHdr {
    pub version: u8,
    pub frame_pointer_encoding: u8,
    pub count_encoding: u8,
    pub table_encoding: u8,
    // For now we just use 32 bit pointer and count because it means that they're aligned. If we
    // need to upgrade these to u64, then we'd have to write these as unaligned fields.
    pub frame_pointer: i32,
    pub entry_count: u32,
}

pub(crate) const FRAME_POINTER_FIELD_OFFSET: usize = offset_of!(EhFrameHdr, frame_pointer);

/// The offset of the offset within the structure passed to __tls_get_addr.
#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct EhFrameHdrEntry {
    pub frame_ptr: i32,
    pub frame_info_ptr: i32,
}

#[derive(FromBytes, Clone, Copy)]
#[repr(C)]
pub(crate) struct EhFrameEntryPrefix {
    pub(crate) length: u32,
    pub(crate) cie_id: u32,
}

pub(crate) struct EhFrameRecord {
    pub(crate) range: Range<usize>,
    pub(crate) cie_id: u32,
}

impl EhFrameRecord {
    /// Returns the input offset of the CIE referenced by this FDE.
    pub(crate) fn cie_offset(&self) -> Result<u32> {
        let cie_pointer_pos = self.range.start as u32 + 4;
        cie_pointer_pos.checked_sub(self.cie_id).with_context(|| {
            format!(
                "CIE pointer is {}, but we're at offset {cie_pointer_pos}",
                self.cie_id
            )
        })
    }
}

pub(crate) struct EhFrameRecords<'data> {
    data: &'data [u8],
    offset: usize,
}

impl<'data> EhFrameRecords<'data> {
    pub(crate) fn new(data: &'data [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub(crate) fn next(&mut self) -> Result<Option<EhFrameRecord>> {
        let Some(bytes) = self.remaining().get(..size_of::<EhFrameEntryPrefix>()) else {
            return Ok(None);
        };

        // Archive members need not be aligned, so read the prefix by value.
        let prefix = EhFrameEntryPrefix::read_from_bytes(bytes).unwrap();

        if prefix.length == 0 {
            // Like LLD, stop at a zero-length record even if more records follow.
            self.offset = self.data.len();
            return Ok(None);
        }

        let end = self.offset + size_of::<u32>() + prefix.length as usize;
        ensure!(
            prefix.length >= size_of::<u32>() as u32 && end <= self.data.len(),
            "Invalid .eh_frame data"
        );
        let range = self.offset..end;
        self.offset = end;

        Ok(Some(EhFrameRecord {
            range,
            cie_id: prefix.cie_id,
        }))
    }

    pub(crate) fn remaining(&self) -> &'data [u8] {
        &self.data[self.offset..]
    }
}

pub(crate) fn is_eh_frame_terminator(data: &[u8]) -> bool {
    data.len() == size_of::<u32>() && data.iter().all(|&b| b == 0)
}

/// The offset of the pc_begin field in an FDE.
pub(crate) const FDE_PC_BEGIN_OFFSET: usize = 8;

/// Returns `relocations` in offset order, preserving the order of those at the same offset. Most
/// inputs are ordered already, in which case we don't allocate, but that isn't required. e.g.
/// partial links can reorder frame entries without reordering their relocations.
pub(crate) fn ordered_relocations<R: Relocation, I: Iterator<Item = R> + Clone>(
    relocations: I,
) -> itertools::Either<I, std::vec::IntoIter<R>> {
    if relocations.clone().is_sorted_by_key(|rel| rel.offset()) {
        itertools::Either::Left(relocations)
    } else {
        let mut relocations: Vec<_> = relocations.collect();
        relocations.sort_by_key(Relocation::offset);
        itertools::Either::Right(relocations.into_iter())
    }
}

/// Space allocated for dynamic relocations originating in input sections.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DynamicRelocationSizes {
    pub(crate) general: u64,
    pub(crate) relative: u64,
    pub(crate) relr: u64,
}

impl DynamicRelocationSizes {
    pub(crate) fn allocated<C: ElfClass>(
        common: &layout::CommonGroupState<'_, crate::Elf<C>>,
    ) -> Self {
        Self {
            general: common.allocated(part_id::RELA_DYN_GENERAL),
            relative: common.allocated(part_id::RELA_DYN_RELATIVE),
            relr: common.allocated(part_id::RELR_DYN),
        }
    }

    pub(crate) fn since(self, before: Self) -> Self {
        Self {
            general: self.general - before.general,
            relative: self.relative - before.relative,
            relr: self.relr - before.relr,
        }
    }

    pub(crate) fn add(&mut self, other: Self) {
        self.general += other.general;
        self.relative += other.relative;
        self.relr += other.relr;
    }

    pub(crate) fn allocate(self, sizes: &mut OutputSectionPartMap<u64>) {
        sizes.increment(part_id::RELA_DYN_GENERAL, self.general);
        sizes.increment(part_id::RELA_DYN_RELATIVE, self.relative);
        sizes.increment(part_id::RELR_DYN, self.relr);
    }

    pub(crate) fn deallocate<C: ElfClass>(
        self,
        common: &mut layout::CommonGroupState<'_, crate::Elf<C>>,
    ) {
        if self.general > 0 {
            common.deallocate(part_id::RELA_DYN_GENERAL, self.general);
        }
        if self.relative > 0 {
            common.deallocate(part_id::RELA_DYN_RELATIVE, self.relative);
        }
        if self.relr > 0 {
            common.deallocate(part_id::RELR_DYN, self.relr);
        }
    }
}

pub const MINIMUM_CIE_SIZE: usize = 16;

#[derive(Debug, Default)]
pub struct InitialFrames {
    pub frames: Mutex<Vec<InitialFrame>>,
}

#[derive(Debug)]
pub struct InitialFrame {
    pub file: FileId,
    pub section: object::SectionIndex,
    pub address: u64,
    pub size: usize,
    pub entries: Vec<EhFrameHdrEntry>,
}

pub fn eh_frame_used_size<C: ElfClass>(layout: &layout::Layout<crate::Elf<C>>) -> usize {
    layout
        .group_layouts
        .iter()
        .map(|group| group.file_sizes.get(part_id::EH_FRAME))
        .sum()
}

pub fn write_frame_placeholder(output: &mut [u8]) -> Result {
    if output.is_empty() {
        return Ok(());
    }

    ensure!(
        output.len() >= MINIMUM_CIE_SIZE,
        "Incremental .eh_frame gap is too small for a CIE"
    );
    let length =
        u32::try_from(output.len() - 4).context("Incremental .eh_frame gap is too large")?;
    output.fill(0);
    output[..4].copy_from_slice(&length.to_le_bytes());
    output[8..13].copy_from_slice(&[1, 0, 1, 0x78, 16]);
    Ok(())
}

pub fn pad_frame_data(output: &mut [u8], used: usize, last_record: Option<Range<usize>>) -> Result {
    let remaining = output.len() - used;

    if remaining == 0 {
        return Ok(());
    }

    if remaining >= MINIMUM_CIE_SIZE {
        return write_frame_placeholder(&mut output[used..]);
    }

    let record = last_record
        .filter(|record| record.end == used)
        .context("Cannot pad incremental .eh_frame allocation")?;
    let length = u32::try_from(output.len() - record.start - size_of::<u32>())?;
    output[record.start..record.start + size_of::<u32>()].copy_from_slice(&length.to_le_bytes());
    output[used..].fill(0);

    Ok(())
}

pub fn initialize_eh_frame_padding<C: ElfClass>(
    layout: &layout::Layout<crate::Elf<C>>,
    output: &mut [u8],
) -> Result {
    let used = eh_frame_used_size(layout);

    if output.len() > used {
        ensure!(used >= 4, "Missing incremental .eh_frame terminator");
        let end = output.len() - 4;
        write_frame_placeholder(&mut output[used - 4..end])?;
        output[end..].fill(0);
    }

    Ok(())
}

/// A "common information entry". This is part of the .eh_frame data in ELF.
#[derive(PartialEq, Eq, Hash)]
pub(crate) struct Cie<'data> {
    pub(crate) bytes: &'data [u8],
}

pub(crate) struct CieAtOffset<'data, R: Relocation> {
    /// Offset within .eh_frame
    pub(crate) offset: u32,

    /// The .eh_frame section that the CIE is in. An object can have more than one.
    pub(crate) eh_frame_section_index: object::SectionIndex,

    pub(crate) cie: Cie<'data>,

    /// The relocations that need to be processed if we load this CIE.
    pub(crate) relocations: R::Sequence<'data>,

    /// Whether we've loaded an FDE that references this CIE.
    pub(crate) loaded: bool,

    /// How many of the object's frames come before this CIE, counting all its .eh_frame sections.
    pub(crate) frames_before: u32,

    /// The space in .rela.dyn that we allocated when we loaded this CIE.
    pub(crate) dynamic_relocations: DynamicRelocationSizes,
}

/// What makes two CIEs identical for deduplication: the same bytes, and relocations at the same
/// places with the same types and addends that refer to the same symbols.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct CieKey<'data> {
    pub(crate) bytes: &'data [u8],
    pub(crate) relocations: SmallVec<[CieRelocationKey; 1]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CieRelocationKey {
    /// Offset of the relocation within the CIE.
    pub(crate) offset: u32,
    pub(crate) r_type: u32,
    pub(crate) addend: i64,

    /// The symbol that the relocation refers to, after symbol resolution, if any.
    pub(crate) symbol_id: Option<SymbolId>,
}

/// Where we write a CIE whose FDEs might be in other objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CieLocation {
    pub(crate) group_index: u32,

    /// Offset from the start of the group's part of .eh_frame.
    pub(crate) offset_in_group: u64,
}

/// A CIE that we loaded, and which copy of it the FDEs that reference it use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SharedCie {
    /// The .eh_frame section that the CIE is in.
    pub(crate) eh_frame_section_index: object::SectionIndex,

    /// The CIE's offset in that section.
    pub(crate) input_offset: u32,

    /// Where we write the copy of this CIE that the object's FDEs reference.
    pub(crate) location: CieLocation,

    /// Whether that copy is this CIE. Otherwise it's an identical CIE that comes earlier in the
    /// output.
    pub(crate) is_written_here: bool,
}

/// The result of `CieDedupPlan::apply`.
#[derive(Debug, Default)]
pub(crate) struct SharedCies {
    pub(crate) by_group: Vec<GroupSharedCies>,
}

#[derive(Debug)]
pub(crate) struct GroupSharedCies {
    /// For each object, the CIEs that we loaded, in input order: ordered by section index, then by
    /// offset.
    pub(crate) cies: Vec<SharedCie>,
    pub(crate) file_offsets: Vec<usize>,
}

impl SharedCies {
    pub(crate) fn for_file(&self, file_id: FileId) -> &[SharedCie] {
        let Some(group) = self.by_group.get(file_id.group()) else {
            return &[];
        };

        &group.cies[group.file_offsets[file_id.file()]..group.file_offsets[file_id.file() + 1]]
    }
}

/// The CIEs and FDEs from an object's .eh_frame sections.
pub(crate) struct EhFrameEntries<'data, R: Relocation> {
    /// Indexed by `FrameIndex`.
    pub(crate) frames: Vec<ExceptionFrame<'data, R>>,

    /// Indexed by `ExceptionFrame::cie_index`.
    pub(crate) cies: Vec<CieAtOffset<'data, R>>,
}

impl<R: Relocation> Default for EhFrameEntries<'_, R> {
    fn default() -> Self {
        Self {
            frames: Vec::new(),
            cies: Vec::new(),
        }
    }
}

impl<'data, R: Relocation> EhFrameEntries<'data, R> {
    pub(crate) fn extend(&mut self, other: Self) {
        self.frames.extend(other.frames);
        self.cies.extend(other.cies);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty() && self.cies.is_empty()
    }

    /// Unloads the frames of sections that ICF folded, and the CIEs that no loaded frame then
    /// references. Returns the number of frames that are still loaded and the size of those frames
    /// and their CIEs.
    pub(crate) fn unload_folded(
        &mut self,
        sections: &[elyld_layout::resolution::SectionSlot],
        unused_dynamic_relocations: &mut DynamicRelocationSizes,
    ) -> EhFrameSizes {
        let mut sizes = EhFrameSizes {
            num_frames: 0,
            eh_frame_size: 0,
        };
        let mut referenced = vec![false; self.cies.len()];

        for frame in self.frames.iter_mut().filter(|frame| frame.loaded) {
            if matches!(
                sections[frame.target_section.0],
                elyld_layout::resolution::SectionSlot::IcfFolded(_)
            ) {
                frame.loaded = false;
            } else {
                sizes.num_frames += 1;
                sizes.eh_frame_size += u64::from(frame.frame_size);
                referenced[frame.cie_index as usize] = true;
            }
        }

        for (cie, referenced) in self.cies.iter_mut().zip(referenced) {
            if referenced {
                sizes.eh_frame_size += cie.cie.bytes.len() as u64;
            } else if cie.loaded {
                cie.loaded = false;
                unused_dynamic_relocations.add(cie.dynamic_relocations);
            }
        }

        sizes
    }
}

pub(crate) enum ExceptionFrames<'data, C: ElfClass> {
    Rela(EhFrameEntries<'data, ElfRela<C>>),
    Rel(EhFrameEntries<'data, ElfRel<C>>),
    Crel(EhFrameEntries<'data, ElfCrel<C>>),
}

impl<'data, C: ElfClass> ExceptionFrames<'data, C> {
    pub(crate) fn extend(&mut self, other: Self) {
        match (self, other) {
            (ExceptionFrames::Rela(a), ExceptionFrames::Rela(b)) => a.extend(b),
            (ExceptionFrames::Rel(a), ExceptionFrames::Rel(b)) => a.extend(b),
            (ExceptionFrames::Crel(a), ExceptionFrames::Crel(b)) => a.extend(b),
            (a, b) if a.is_empty() => *a = b,
            _ => panic!("Mixed exception frame relocations"),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        match self {
            ExceptionFrames::Rela(a) => a.is_empty(),
            ExceptionFrames::Rel(a) => a.is_empty(),
            ExceptionFrames::Crel(a) => a.is_empty(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            ExceptionFrames::Rela(f) => f.frames.len(),
            ExceptionFrames::Rel(f) => f.frames.len(),
            ExceptionFrames::Crel(f) => f.frames.len(),
        }
    }

    pub(crate) fn num_cies(&self) -> usize {
        match self {
            ExceptionFrames::Rela(f) => f.cies.len(),
            ExceptionFrames::Rel(f) => f.cies.len(),
            ExceptionFrames::Crel(f) => f.cies.len(),
        }
    }
}

impl<'data, C: ElfClass> Default for ExceptionFrames<'data, C> {
    fn default() -> Self {
        ExceptionFrames::Rela(EhFrameEntries::default())
    }
}

pub(crate) struct ExceptionFrame<'data, R: Relocation> {
    /// The relocations that need to be processed if we load this frame.
    pub(crate) relocations: R::Sequence<'data>,

    /// Number of bytes required to store this frame.
    pub(crate) frame_size: u32,

    /// The index of the previous frame that is for the same section.
    pub(crate) previous_frame_for_section: Option<FrameIndex>,

    pub(crate) eh_frame_section_index: object::SectionIndex,

    /// The section that this frame describes.
    pub(crate) target_section: object::SectionIndex,

    /// Index into `EhFrameEntries::cies` for the CIE that this FDE references.
    pub(crate) cie_index: u32,

    /// Whether this frame was loaded during GC.
    pub(crate) loaded: bool,
}

pub(crate) struct EhFrameSizes {
    pub(crate) num_frames: u64,
    pub(crate) eh_frame_size: u64,
}
