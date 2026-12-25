#![forbid(unsafe_code)]

use elyld_layout::output_section_id::OutputSectionId;
use elyld_layout::part_id::PartId;

pub(crate) mod abi;
pub mod bounds;
pub(crate) mod file;
pub(crate) mod macho_aarch64;
pub(crate) mod macho_stub_library;
pub(crate) mod macho_writer;
pub(crate) mod output;
pub(crate) mod types;

#[allow(unused_imports)]
pub(crate) use abi::*;
#[allow(unused_imports)]
pub(crate) use file::File;
pub(crate) use object::Endianness;
pub use object::macho::SectionFlags;
#[allow(unused_imports)]
pub(crate) use output::{
    DEFAULT_SECTION_RULES, DynamicLayoutExt, DynamicLayoutStateExt, EpilogueLayoutExt,
    ResolutionExt, SECTION_DEFINITIONS, add_sections_in_segment, allocate_got, allocate_plt,
    count_sections_for_segment, create_dynamic_layout_ext, get_segment_sections, install_name,
    process_relocation,
};
pub(crate) use types::{
    BuildVersionCommand, CHAINED_FIXUP_PAGE_START_SIZE, CS_BLOB_HEADERS_SIZE, CS_BLOCK_SIZE,
    CS_BLOCK_SIZE_EXP, CS_CODE_DIRECTORY_SIZE, CS_HASH_SIZE, CS_HEADERS_SIZE, ChainedFixupsHeader,
    ChainedStartsInSegment, CodeSignatureCommand, DYLINKER_PATH, DyldChainedFixupsCommand,
    DylibCommand, DylinkerCommand, EntryPointCommand, FileHeader, MACHO_COMMAND_ALIGNMENT,
    MACHO_START_MEM_ADDRESS, MAX_SEGMENT_COUNT, PLT_ENTRY_SIZE, SectionEntry, SegmentCommand,
    SegmentName, SymtabCommand, UuidCommand, code_signature_identifier,
    code_signature_padded_identifier_size, load_dylib_command_size,
};

#[derive(Debug, Copy, Clone, Default)]
pub struct MachO;

impl elyld_layout::EnginePlatform for MachO {}
impl<'data, 'scope> elyld_layout::EngineScope<'data, 'scope> for MachO where 'data: 'scope {}
impl<'writer, 'out> elyld_layout::EngineWriter<'writer, 'out> for MachO where 'out: 'writer {}

pub use macho_aarch64::MachOAArch64;
pub use macho_stub_library::parse_defined_library;

#[repr(u32)]
#[derive(Clone, Copy)]
pub(crate) enum SinglePartSectionId {
    Strtab = elyld_layout::output_section_id::NUM_COMMON_SINGLE_PART_SECTIONS,
    Got,
    PltGot,
    SymtabGlobal,
    LinkEditSegment,
    LoadCommands,
    CodeSignature,
    ChainedFixupTable,
    ExportsTrie,
    InitOffsets,

    // Must be last.
    Count,
}

pub(crate) mod part_id {
    use super::SinglePartSectionId;
    use elyld_layout::part_id::PartId;

    pub(crate) const STRTAB: PartId = SinglePartSectionId::Strtab.part_id();
    pub(crate) const GOT: PartId = SinglePartSectionId::Got.part_id();
    pub(crate) const PLT_GOT: PartId = SinglePartSectionId::PltGot.part_id();
    pub(crate) const SYMTAB_GLOBAL: PartId = SinglePartSectionId::SymtabGlobal.part_id();
    pub(crate) const LOAD_COMMANDS: PartId = SinglePartSectionId::LoadCommands.part_id();
    pub(crate) const CODE_SIGNATURE: PartId = SinglePartSectionId::CodeSignature.part_id();
    pub(crate) const CHAINED_FIXUP_TABLE: PartId = SinglePartSectionId::ChainedFixupTable.part_id();
    pub(crate) const EXPORTS_TRIE: PartId = SinglePartSectionId::ExportsTrie.part_id();
    pub(crate) const INIT_OFFSETS: PartId = SinglePartSectionId::InitOffsets.part_id();
}

pub(crate) mod output_section_id {
    use super::SinglePartSectionId;
    use elyld_layout::output_section_id::OutputSectionId;

    pub(crate) const COMMON: OutputSectionId =
        elyld_layout::output_section_id::regular_section_base::<super::MachO>();
    pub(crate) const STRTAB: OutputSectionId = SinglePartSectionId::Strtab.output_section_id();
    pub(crate) const GOT: OutputSectionId = SinglePartSectionId::Got.output_section_id();
    pub(crate) const PLT_GOT: OutputSectionId = SinglePartSectionId::PltGot.output_section_id();
    pub(crate) const SYMTAB_GLOBAL: OutputSectionId =
        SinglePartSectionId::SymtabGlobal.output_section_id();
    pub(crate) const LINK_EDIT_SEGMENT: OutputSectionId =
        SinglePartSectionId::LinkEditSegment.output_section_id();
    pub(crate) const LOAD_COMMANDS: OutputSectionId =
        SinglePartSectionId::LoadCommands.output_section_id();
    pub(crate) const CODE_SIGNATURE: OutputSectionId =
        SinglePartSectionId::CodeSignature.output_section_id();
    pub(crate) const CHAINED_FIXUP_TABLE: OutputSectionId =
        SinglePartSectionId::ChainedFixupTable.output_section_id();
    pub(crate) const EXPORTS_TRIE: OutputSectionId =
        SinglePartSectionId::ExportsTrie.output_section_id();
    pub(crate) const INIT_OFFSETS: OutputSectionId =
        SinglePartSectionId::InitOffsets.output_section_id();
}

impl SinglePartSectionId {
    const fn part_id(self) -> PartId {
        PartId::from_u32(self as u32)
    }

    const fn output_section_id(self) -> OutputSectionId {
        OutputSectionId::from_u32(self as u32)
    }
}
