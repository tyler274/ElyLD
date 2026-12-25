use super::ExceptionFrames;
use crate::gdb_index::InputDebugIndexSection;
#[allow(unused_imports)]
use crate::types::Elf;
use crate::types::{ElfClass, File, File64};
use elyld_args::elf::ElfArgs;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure};
use elyld_layout as layout;
use elyld_layout::{objects_iter, timing_phase};
use elyld_platform::{Arch, ObjectFile};
use hashbrown::HashMap;
use indexmap::IndexMap;
use itertools::Itertools as _;
use leb128::write::unsigned_len as uleb128_size;
use linker_utils::elf::RISCV_ATTRIBUTE_VENDOR_NAME;
use linker_utils::elf::riscvattr::{
    TAG_RISCV_ARCH, TAG_RISCV_ATOMIC_ABI, TAG_RISCV_PRIV_SPEC, TAG_RISCV_PRIV_SPEC_MINOR,
    TAG_RISCV_PRIV_SPEC_REVISION, TAG_RISCV_STACK_ALIGN, TAG_RISCV_UNALIGNED_ACCESS,
    TAG_RISCV_WHOLE_FILE, TAG_RISCV_X3_REG_USAGE,
};
use linker_utils::utils::{read_string, read_u32, read_uleb128};
use object::LittleEndian;
use object::read::elf::SectionHeader as _;
use std::num::NonZeroU32;
use std::sync::atomic::AtomicBool;
use zerocopy::{FromBytes, IntoBytes, KnownLayout};

pub(crate) const GNU_NOTE_NAME: &[u8] = b"GNU\0";
/// For additional information on Elf_Prop, see
/// Linux Extensions to gABI at https://gitlab.com/x86-psABIs/Linux-ABI.
///
/// Right now, all properties have pr_datasz equal to 4. Any padding required for the ELF class is
/// written separately.
///
/// typedef struct {
/// Elf_Word pr_type;
/// Elf_Word pr_datasz;
/// unsigned char pr_data[PR_DATASZ];
/// unsigned char pr_padding[PR_PADDING];
/// } Elf_Prop;

#[derive(FromBytes, IntoBytes, KnownLayout, Clone, Copy)]
#[repr(C)]
pub(crate) struct NoteProperty {
    pub(crate) pr_type: u32,
    pub(crate) pr_datasz: u32,
    pub(crate) pr_data: u32,
}

pub(crate) use elyld_platform::PropertyClass;

#[derive(Debug)]
pub(crate) struct GnuProperty {
    pub(crate) ptype: object::elf::GnuPropertyType,
    pub(crate) data: GnuPropertyData,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum GnuPropertyData {
    U32(u32),
    AArch64PAuth(AArch64PAuth),
}

impl GnuProperty {
    pub(crate) fn entry_size<C: ElfClass>(&self) -> u64 {
        C::GNU_PROPERTY_ALIGNMENT.align_up(match self.data {
            GnuPropertyData::U32(_) => 12,
            GnuPropertyData::AArch64PAuth(_) => 24,
        })
    }
}

#[derive(Debug)]
pub(crate) struct RiscVArch {
    pub(crate) map: IndexMap<String, (u64, u64)>,
}

impl RiscVArch {
    pub(crate) fn to_attribute_string(&self) -> String {
        self.map
            .iter()
            .map(|(arch, (major, minor))| format!("{arch}{major}p{minor}"))
            .join("_")
    }
}

#[derive(Debug)]
pub(crate) struct RiscVAttributes {
    pub(crate) attributes: Vec<RiscVAttribute>,
    pub(crate) section_size: u64,
}

#[derive(Debug)]
pub(crate) enum RiscVAttribute {
    /// Indicates the stack alignment requirement in bytes.
    StackAlign(u64),
    /// Indicates the target architecture of this object.
    Arch(RiscVArch),
    /// Indicates whether to impose unaligned memory accesses in code generation.
    UnalignedAccess(bool),
    /// Indicates the major version of the privileged specification.
    PrivilegedSpecMajor(u64),
    /// Indicates the major version of the privileged specification.
    PrivilegedSpecMinor(u64),
    /// Indicates the revision version of the privileged specification.
    PrivilegedSpecRevision(u64),
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct AArch64BuildAttributes {
    pub(crate) feature_and_bits: Option<u32>,
    pub(crate) pauth: Option<AArch64PAuth>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AArch64PAuth {
    pub(crate) platform: u64,
    pub(crate) version: u64,
}

pub(crate) fn process_aarch64_build_attributes(
    object: &File64,
    section_index: object::SectionIndex,
) -> Result<AArch64BuildAttributes> {
    let section = object.section(section_index)?;
    let mut content = section.data(LittleEndian, object.data)?;
    ensure!(content.starts_with(b"A"), "Header must start with 'A'");
    content = &content[1..];
    let mut attributes = AArch64BuildAttributes::default();
    while !content.is_empty() {
        let subsection_size =
            read_u32(&mut content).context("Cannot read AArch64 subsection size")? as usize;
        ensure!(
            subsection_size >= 4,
            "Invalid AArch64 attribute subsection size"
        );
        let payload_size = subsection_size - 4;
        ensure!(
            content.len() >= payload_size,
            "AArch64 attribute subsection extends beyond section"
        );
        let (mut subsection, rest) = content.split_at(payload_size);
        content = rest;
        let name = read_string(&mut subsection).context("Cannot read AArch64 subsection name")?;
        ensure!(
            subsection.len() >= 2,
            "Invalid AArch64 attribute subsection header"
        );
        let comprehension = subsection[0];
        let parameter_type = subsection[1];
        subsection = &subsection[2..];
        ensure!(
            comprehension <= 1,
            "Invalid AArch64 build attribute comprehension value {comprehension}"
        );
        ensure!(
            parameter_type <= 1,
            "Invalid AArch64 build attribute parameter type {parameter_type}"
        );
        match name.as_str() {
            "aeabi_feature_and_bits" => {
                ensure!(
                    comprehension == 1,
                    "aeabi_feature_and_bits must be optional"
                );
                ensure!(
                    parameter_type == 0,
                    "aeabi_feature_and_bits must use ULEB128 values"
                );
                let mut bits = 0u32;
                while !subsection.is_empty() {
                    let tag =
                        read_uleb128(&mut subsection).context("Cannot read AArch64 feature tag")?;
                    let value = read_uleb128(&mut subsection)
                        .context("Cannot read AArch64 feature value")?;
                    ensure!(tag < 128, "Invalid AArch64 feature tag {tag}");
                    if value != 0 && tag < u64::from(u32::BITS) {
                        bits |= 1u32 << tag;
                    }
                }
                attributes.feature_and_bits = Some(bits);
            }
            "aeabi_pauthabi" => {
                ensure!(comprehension == 0, "aeabi_pauthabi must be required");
                ensure!(
                    parameter_type == 0,
                    "aeabi_pauthabi must use ULEB128 values"
                );
                let mut pauth = AArch64PAuth {
                    platform: 0,
                    version: 0,
                };
                while !subsection.is_empty() {
                    let tag =
                        read_uleb128(&mut subsection).context("Cannot read AArch64 PAuth tag")?;
                    let value =
                        read_uleb128(&mut subsection).context("Cannot read AArch64 PAuth value")?;
                    match tag {
                        1 => pauth.platform = value,
                        2 => pauth.version = value,
                        _ => {
                            bail!("Unrecognized tag {tag} in required AArch64 subsection `{name}`")
                        }
                    }
                }
                attributes.pauth = Some(pauth);
            }
            _ => ensure!(
                !name.starts_with("aeabi_") || comprehension == 1,
                "Unsupported required AArch64 build attribute subsection `{name}`"
            ),
        }
    }
    Ok(attributes)
}

#[derive(Default)]
pub struct ObjectLayoutStateExt<'data, C: ElfClass> {
    pub(crate) gnu_property_notes: Vec<GnuProperty>,
    pub(crate) riscv_attributes: Vec<RiscVAttribute>,
    pub(crate) aarch64_build_attributes: Option<AArch64BuildAttributes>,

    pub(crate) has_eh_frame_input: bool,
    /// The input ended with a 4-byte zero terminator, which is omitted from
    /// the copied size and written back once at the end of the output.
    pub(crate) omitted_eh_frame_terminator: bool,

    pub(crate) eh_frame_size: u64,

    /// Indexed by `FrameIndex`.
    pub(crate) exception_frames: ExceptionFrames<'data, C>,

    /// The space that we allocated for dynamic relocations in each section and its FDEs, so that
    /// ICF can give it back. Populated only when ICF is enabled.
    pub(crate) dynamic_relocations:
        hashbrown::HashMap<object::SectionIndex, crate::DynamicRelocationSizes>,

    /// Lazily populated sorted `(sh_info_target, reloc_section_index)` index for
    /// `--emit-relocs`, avoiding O(N^2) section-table scans on large objects.
    pub(crate) reloc_sections_by_target: Option<Box<[(u32, object::SectionIndex)]>>,

    pub(crate) debug_index_sections: Vec<InputDebugIndexSection<'data>>,
}

impl<C: ElfClass> ObjectLayoutStateExt<'_, C> {
    pub(crate) fn record_dynamic_relocations(
        &mut self,
        section_index: object::SectionIndex,
        sizes: crate::DynamicRelocationSizes,
        args: &elyld_args::elf::ElfArgs,
    ) {
        if args.icf != elyld_args::elf::IcfMode::None
            && sizes != crate::DynamicRelocationSizes::default()
        {
            self.dynamic_relocations
                .entry(section_index)
                .or_default()
                .add(sizes);
        }
    }
}

#[derive(Debug, Default)]
pub struct InitialSymbolTable {
    pub objects: std::sync::Mutex<Vec<InitialObjectSymbolAllocation>>,
}

#[derive(Debug)]
pub struct InitialObjectSymbolAllocation {
    pub file: elyld_platform::FileId,
    pub locals: std::ops::Range<usize>,
    pub globals: std::ops::Range<usize>,
    pub strings: std::ops::Range<usize>,
}

pub fn used_section_size<C: ElfClass>(
    layout: &layout::Layout<Elf<C>>,
    section: elyld_layout::output_section_id::OutputSectionId,
) -> Option<u64> {
    let used = |part| {
        layout
            .group_layouts
            .iter()
            .map(|group| group.file_sizes.get(part) as u64)
            .sum::<u64>()
    };

    match section {
        crate::output_section_id::SYMTAB_LOCAL => {
            Some(used(crate::part_id::SYMTAB_LOCAL) + used(crate::part_id::SYMTAB_GLOBAL))
        }
        crate::output_section_id::SYMTAB_SHNDX_LOCAL => Some(
            used(crate::part_id::SYMTAB_SHNDX_LOCAL) + used(crate::part_id::SYMTAB_SHNDX_GLOBAL),
        ),
        crate::output_section_id::STRTAB => Some(used(crate::part_id::STRTAB)),
        _ => None,
    }
}

#[derive(Debug)]
pub struct LayoutExt {
    pub incremental_frames: Option<crate::InitialFrames>,
    pub incremental_symbols: Option<InitialSymbolTable>,
    pub(crate) gnu_property_notes: Vec<GnuProperty>,
    pub(crate) riscv_attributes: RiscVAttributes,
    pub(crate) eflags: object::elf::FileFlags,
    pub(crate) has_eh_frame_input: bool,
    pub(crate) omitted_eh_frame_terminator: bool,
    num_got_plt_header_entries: u64,
    /// Three reserved `.got` slots for an x86-64 shared object with no other GOT.
    pub(crate) shared_got_header: AtomicBool,
    pub(crate) shared_cies: crate::SharedCies,
    pub(crate) strtab: crate::FinalizedStrtab,
}

impl LayoutExt {
    pub(crate) fn has_aarch64_bti(&self) -> bool {
        self.gnu_property_notes.iter().any(|property| {
            property.ptype == object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND
                && matches!(property.data, GnuPropertyData::U32(bits) if bits & object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_BTI != 0)
        })
    }

    pub(crate) fn new<
        'files,
        'states,
        'data: 'files + 'states,
        C: ElfClass,
        A: Arch<Platform = Elf<C>>,
    >(
        groups: &'files [layout::GroupState<'data, Elf<C>>],
        args: &ElfArgs,
    ) -> Result<Self> {
        let states = objects_iter(groups).map(|o| &o.format_specific);
        let mut gnu_property_notes =
            merge_gnu_property_notes::<C, A>(states.clone(), args.z_isa, args.z_x86_feature_1_and);
        merge_aarch64_build_attributes(states.clone(), &mut gnu_property_notes)?;
        if args.force_bti {
            apply_force_bti::<C, A>(groups, args, &mut gnu_property_notes)?;
        }
        let riscv_attributes = merge_riscv_attributes::<C>(states)?;
        let eflags = merge_eflags::<C, A>(objects_iter(groups).map(|o| o.object))?;
        let has_eh_frame_input = objects_iter(groups).any(|o| o.format_specific.has_eh_frame_input);
        let omitted_eh_frame_terminator =
            objects_iter(groups).any(|o| o.format_specific.omitted_eh_frame_terminator);

        Ok(Self {
            incremental_frames: None,
            incremental_symbols: None,
            gnu_property_notes,
            riscv_attributes,
            eflags,
            has_eh_frame_input,
            omitted_eh_frame_terminator,
            num_got_plt_header_entries: A::NUM_GOT_PLT_HEADER_ENTRIES,
            shared_got_header: AtomicBool::new(false),
            shared_cies: crate::SharedCies::default(),
            strtab: crate::FinalizedStrtab::default(),
        })
    }

    pub(crate) fn num_got_plt_header_entries(&self, has_plt_relocations: bool) -> u64 {
        if has_plt_relocations {
            self.num_got_plt_header_entries
        } else {
            0
        }
    }
}

fn apply_force_bti<'files, 'data: 'files, C: ElfClass, A: Arch<Platform = Elf<C>>>(
    groups: &'files [layout::GroupState<'data, Elf<C>>],
    args: &ElfArgs,
    gnu_property_notes: &mut Vec<GnuProperty>,
) -> Result {
    use elyld_platform::Args as _;

    ensure!(
        A::arch_identifier() == object::elf::EM_AARCH64,
        "-z force-bti is only supported on AArch64"
    );

    let bti = object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_BTI;
    if let Some(property) = gnu_property_notes
        .iter_mut()
        .find(|property| property.ptype == object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND)
    {
        match &mut property.data {
            GnuPropertyData::U32(bits) => *bits |= bti,
            GnuPropertyData::AArch64PAuth(_) => bail!("Invalid AArch64 feature GNU property"),
        }
    } else {
        gnu_property_notes.push(GnuProperty {
            ptype: object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND,
            data: GnuPropertyData::U32(bti),
        });
        gnu_property_notes.sort_by_key(|property| property.ptype);
    }

    for obj in objects_iter(groups) {
        let mut gnu_features = None;
        for property in &obj.format_specific.gnu_property_notes {
            if property.ptype == object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND
                && let GnuPropertyData::U32(bits) = property.data
            {
                gnu_features = Some(gnu_features.unwrap_or(0) | bits);
            }
        }
        let build_features = obj
            .format_specific
            .aarch64_build_attributes
            .and_then(|a| a.feature_and_bits);
        let features = build_features.or(gnu_features).unwrap_or(0);
        if features & bti == 0 {
            let filename = obj.input.file.filename.to_string_lossy();
            args.warning(format!(
                "{filename}: -z force-bti: file does not have BTI property"
            ));
        }
    }

    Ok(())
}

fn merge_aarch64_build_attributes<'s, 'data: 's, C: ElfClass>(
    states: impl Iterator<Item = &'s ObjectLayoutStateExt<'data, C>> + Clone,
    output: &mut Vec<GnuProperty>,
) -> Result {
    let has_attributes = states.clone().any(|s| {
        s.aarch64_build_attributes
            .is_some_and(|a| a.feature_and_bits.is_some() || a.pauth.is_some())
    });
    let mut features = u32::MAX;
    let mut saw_features = false;
    let mut pauth_values = Vec::new();
    for state in states {
        let attributes = state.aarch64_build_attributes.unwrap_or_default();
        let mut gnu_features = None;
        let mut gnu_pauth = None;
        for property in &state.gnu_property_notes {
            match property.data {
                GnuPropertyData::U32(bits)
                    if property.ptype == object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND =>
                {
                    gnu_features = Some(gnu_features.unwrap_or(0) | bits);
                }
                GnuPropertyData::AArch64PAuth(pauth) => {
                    ensure!(
                        gnu_pauth.is_none_or(|old| old == pauth),
                        "conflicting AArch64 PAuth GNU properties"
                    );
                    gnu_pauth = Some(pauth);
                }
                GnuPropertyData::U32(_) => {}
            }
        }
        if let (Some(build), Some(gnu)) = (attributes.feature_and_bits, gnu_features) {
            ensure!(
                build == gnu,
                "GNU properties and build attributes have conflicting AArch64 features"
            );
        }
        let effective = attributes.feature_and_bits.or(gnu_features);
        saw_features |= effective.is_some();
        features &= effective.unwrap_or(0);
        let build_pauth = match attributes.pauth {
            None
            | Some(AArch64PAuth {
                platform: 0,
                version: 0,
            }) => None,
            Some(AArch64PAuth {
                platform: 0,
                version: 1,
            }) => Some(AArch64PAuth {
                platform: 0,
                version: 0,
            }),
            Some(AArch64PAuth {
                platform: 0,
                version,
            }) => bail!("reserved AArch64 PAuth build attribute tuple (0, {version})"),
            value => value,
        };
        if let (Some(build), Some(gnu)) = (build_pauth, gnu_pauth) {
            ensure!(
                build == gnu,
                "GNU properties and build attributes have conflicting AArch64 PAuth data"
            );
        }
        pauth_values.push(build_pauth.or(gnu_pauth));
    }
    if has_attributes {
        output.retain(|p| p.ptype != object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND);
        if saw_features && features != 0 {
            output.push(GnuProperty {
                ptype: object::elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND,
                data: GnuPropertyData::U32(features),
            });
        }
    }
    if pauth_values.iter().any(Option::is_some) {
        let mut merged = None;
        for value in pauth_values {
            let value = if has_attributes {
                value
            } else {
                Some(value.unwrap_or(AArch64PAuth {
                    platform: 0,
                    version: 0,
                }))
            };
            if let Some(value) = value {
                ensure!(
                    merged.is_none_or(|old| old == value),
                    "incompatible AArch64 PAuth properties"
                );
                merged = Some(value);
            }
        }
        if let Some(pauth) = merged {
            output.push(GnuProperty {
                ptype: object::elf::GNU_PROPERTY_AARCH64_FEATURE_PAUTH,
                data: GnuPropertyData::AArch64PAuth(pauth),
            });
        }
    }
    output.sort_by_key(|property| property.ptype);
    Ok(())
}

pub(crate) fn merge_gnu_property_notes<'states, 'data: 'states, C: ElfClass, A>(
    states: impl Iterator<Item = &'states ObjectLayoutStateExt<'data, C>>,
    isa_needed: Option<NonZeroU32>,
    x86_feature_1_and: u32,
) -> Vec<GnuProperty>
where
    A: Arch<Platform = Elf<C>>,
{
    timing_phase!("Merge GNU property notes");

    let properties_per_file = states.map(|state| &state.gnu_property_notes).collect_vec();

    // Merge bits of each property type based on type: OR or AND operation.
    // Within a single file, OR the bits (accumulate all features the file has).
    // Across files, AND the bits (only keep features all files support).
    let mut property_map: HashMap<_, (u32, PropertyClass)> = HashMap::new();

    for file_props in &properties_per_file {
        // First OR within file to accumulate all features this file has.
        let mut file_map: HashMap<_, (u32, PropertyClass)> = HashMap::new();
        for prop in *file_props {
            let GnuPropertyData::U32(data) = prop.data else {
                continue;
            };
            let Some(property_class) = A::get_property_class(prop.ptype.0) else {
                continue;
            };
            file_map
                .entry(prop.ptype)
                .and_modify(|entry: &mut (u32, PropertyClass)| {
                    entry.0 |= data;
                })
                .or_insert_with(|| (data, property_class));
        }
        // Then AND across files to keep only features all files support.
        for (ptype, (data, class)) in file_map {
            property_map
                .entry(ptype)
                .and_modify(|entry: &mut (u32, PropertyClass)| {
                    if matches!(class, PropertyClass::And) {
                        entry.0 &= data;
                    } else {
                        entry.0 |= data;
                    }
                })
                .or_insert_with(|| (data, class));
        }
    }

    // Merge needed ISA from CLI if set.
    if let Some(isa_needed) = isa_needed {
        property_map
            .entry(object::elf::GNU_PROPERTY_X86_ISA_1_NEEDED)
            .or_insert((0, PropertyClass::Or))
            .0 |= isa_needed.get();
    }

    // Iterate the properties sorted by property_type so that we have a stable output!

    let mut properties = property_map
        .into_iter()
        .sorted_by_key(|x| x.0)
        .filter_map(|(property_type, (property_value, property_class))| {
            let type_present_in_all = properties_per_file.iter().all(|props_per_file| {
                props_per_file
                    .iter()
                    .any(|prop| prop.ptype == property_type)
            });
            if match property_class {
                PropertyClass::Or => property_value != 0,
                PropertyClass::And => type_present_in_all && property_value != 0,
                PropertyClass::AndOr => type_present_in_all,
            } {
                Some(GnuProperty {
                    ptype: property_type,
                    data: GnuPropertyData::U32(property_value),
                })
            } else {
                None
            }
        })
        .collect_vec();

    // CLI `-z ibt` / `-z shstk` force x86 feature bits even if not all inputs carry them.
    if x86_feature_1_and != 0 {
        let ptype = object::elf::GNU_PROPERTY_X86_FEATURE_1_AND;
        if let Some(existing) = properties.iter_mut().find(|p| p.ptype == ptype) {
            if let GnuPropertyData::U32(val) = &mut existing.data {
                *val |= x86_feature_1_and;
            }
        } else {
            properties.push(GnuProperty {
                ptype,
                data: GnuPropertyData::U32(x86_feature_1_and),
            });
            properties.sort_by_key(|p| p.ptype);
        }
    }

    properties
}

pub(crate) fn merge_eflags<'files, 'data: 'files, C: ElfClass, A: Arch<Platform = Elf<C>>>(
    objects: impl Iterator<Item = &'files File<'data, C>>,
) -> Result<object::elf::FileFlags> {
    timing_phase!("Merge e_flags");

    A::merge_eflags(objects.map(|object| object.eflags))
}

pub(crate) fn merge_riscv_attributes<'groups, 'data: 'groups, C: ElfClass>(
    states: impl Iterator<Item = &'groups ObjectLayoutStateExt<'data, C>>,
) -> Result<RiscVAttributes> {
    timing_phase!("Merge .riscv.attributes sections");

    let attributes = states
        .map(|state| &state.riscv_attributes)
        // Sort by the number of ISAs: better output ordering
        .sorted_by_key(|x| x.len())
        .rev()
        .flatten()
        .collect_vec();

    let mut merged = Vec::new();

    let mut arch_components = IndexMap::new();
    for (name, version) in attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::Arch(arch) = a {
                Some(&arch.map)
            } else {
                None
            }
        })
        .flatten()
    {
        arch_components
            .entry(name.clone())
            .and_modify(|v: &mut (u64, u64)| *v = (*v).max(*version))
            .or_insert(*version);
    }

    verify_riscv_ext_conflicts(&arch_components)?;

    if !arch_components.is_empty() {
        merged.push(RiscVAttribute::Arch(RiscVArch {
            map: arch_components,
        }));
    }

    if let Some(align) = attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::StackAlign(align) = a {
                Some(align)
            } else {
                None
            }
        })
        .max()
    {
        merged.push(RiscVAttribute::StackAlign(*align));
    }
    if let Some(access) = attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::UnalignedAccess(access) = a {
                Some(access)
            } else {
                None
            }
        })
        .max()
    {
        merged.push(RiscVAttribute::UnalignedAccess(*access));
    }
    if let Some(version) = attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::PrivilegedSpecMajor(version) = a {
                Some(version)
            } else {
                None
            }
        })
        .max()
    {
        merged.push(RiscVAttribute::PrivilegedSpecMajor(*version));
    }
    if let Some(version) = attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::PrivilegedSpecMinor(version) = a {
                Some(version)
            } else {
                None
            }
        })
        .max()
    {
        merged.push(RiscVAttribute::PrivilegedSpecMinor(*version));
    }
    if let Some(version) = attributes
        .iter()
        .filter_map(|a| {
            if let RiscVAttribute::PrivilegedSpecRevision(version) = a {
                Some(version)
            } else {
                None
            }
        })
        .max()
    {
        merged.push(RiscVAttribute::PrivilegedSpecRevision(*version));
    }

    let section_size = riscv_attributes_section_size(&merged);

    Ok(RiscVAttributes {
        attributes: merged,
        section_size,
    })
}

/// Conflicting pairs of RISC-V ISA extensions.
pub(crate) const RISCV_CONFLICTING_EXT_PAIRS: &[(&str, &str)] = &[
    ("f", "zfinx"),
    ("d", "zdinx"),
    ("q", "zqinx"),
    ("zfh", "zhinx"),
    ("zfhmin", "zhinxmin"),
];

pub(crate) fn verify_riscv_ext_conflicts(arch_components: &IndexMap<String, (u64, u64)>) -> Result {
    if arch_components.is_empty() {
        return Ok(());
    }

    let mut conflicts = Vec::new();
    for &(std_ext, inx_ext) in RISCV_CONFLICTING_EXT_PAIRS {
        if arch_components.contains_key(std_ext) && arch_components.contains_key(inx_ext) {
            conflicts.push(format!("'{std_ext}' is incompatible with '{inx_ext}'"));
        }
    }

    if conflicts.is_empty() {
        Ok(())
    } else {
        bail!(
            "Conflicting RISC-V ISA extensions in merged .riscv.attributes:\n  - {}",
            conflicts.join("\n  - ")
        );
    }
}

pub(crate) fn gnu_property_notes_section_size<C: ElfClass>(
    gnu_property_notes: &[GnuProperty],
) -> u64 {
    if gnu_property_notes.is_empty() {
        0
    } else {
        C::NOTE_HEADER_SIZE
            + GNU_NOTE_NAME.len() as u64
            + gnu_property_notes
                .iter()
                .map(GnuProperty::entry_size::<C>)
                .sum::<u64>()
    }
}

pub(crate) fn riscv_attributes_section_size(riscv_attributes: &[RiscVAttribute]) -> u64 {
    let attribute_size = |attr: &RiscVAttribute| match attr {
        RiscVAttribute::StackAlign(align) => {
            uleb128_size(TAG_RISCV_STACK_ALIGN) + uleb128_size(*align)
        }
        RiscVAttribute::Arch(arch) => {
            uleb128_size(TAG_RISCV_ARCH) + arch.to_attribute_string().len() + 1
        }
        RiscVAttribute::UnalignedAccess(_) => uleb128_size(TAG_RISCV_UNALIGNED_ACCESS) + 1,
        RiscVAttribute::PrivilegedSpecMajor(version) => {
            uleb128_size(TAG_RISCV_PRIV_SPEC) + uleb128_size(*version)
        }
        RiscVAttribute::PrivilegedSpecMinor(version) => {
            uleb128_size(TAG_RISCV_PRIV_SPEC_MINOR) + uleb128_size(*version)
        }
        RiscVAttribute::PrivilegedSpecRevision(version) => {
            uleb128_size(TAG_RISCV_PRIV_SPEC_REVISION) + uleb128_size(*version)
        }
    };

    (if riscv_attributes.is_empty() {
        0
    } else {
        1 // 'A'
            + 4 // sizeof(u32)
            + uleb128_size(TAG_RISCV_WHOLE_FILE)
            + 4 // sizeof(u32)
            + RISCV_ATTRIBUTE_VENDOR_NAME.len() + 1
            + riscv_attributes.iter().map(attribute_size).sum::<usize>()
    }) as u64
}

pub(crate) fn process_riscv_attributes<C: ElfClass>(
    object: &File<C>,
    riscv_attributes_section_index: object::SectionIndex,
) -> Result<Vec<RiscVAttribute>> {
    let section = object.section(riscv_attributes_section_index)?;
    let e = LittleEndian;

    let content = section.data(e, object.data)?;
    ensure!(content.starts_with(b"A"), "Header must start with 'A'");
    let mut content = &content[1..];

    // Expect only one subsection
    let _size = read_u32(&mut content)?;
    let vendor = read_string(&mut content).context("Cannot read vendor string")?;
    ensure!(
        vendor == RISCV_ATTRIBUTE_VENDOR_NAME,
        "Unsupported vendor ('{vendor:?}') subsection"
    );

    // Assume only one sub-sub-section
    let tag = read_uleb128(&mut content).context("Cannot read tag of subsection")?;
    ensure!(tag == TAG_RISCV_WHOLE_FILE, "Whole file tag expected");
    let _size = read_u32(&mut content)?;
    let mut attributes = Vec::new();

    while !content.is_empty() {
        let tag = read_uleb128(&mut content).context("Cannot read tag of sub-subsection")?;
        let attribute = match tag {
            TAG_RISCV_STACK_ALIGN => {
                let align = read_uleb128(&mut content).context("Cannot read stack alignment")?;
                RiscVAttribute::StackAlign(align)
            }
            TAG_RISCV_ARCH => {
                let arch = read_string(&mut content).context("Cannot read arch attributes")?;
                let components = arch
                    .split('_')
                    .map(|part| {
                        let mut it = part.chars().rev();
                        let minor = it
                            .next()
                            .ok_or_else(|| elyld_error::error!("Cannot parse minor"))?
                            .to_string();
                        let p = it
                            .next()
                            .ok_or_else(|| elyld_error::error!("Cannot parse 'p' separator"))?;
                        ensure!(p == 'p', "Separator expected");
                        let major = it
                            .next()
                            .ok_or_else(|| elyld_error::error!("Cannot parse major"))?
                            .to_string();
                        let name = it.rev().collect();
                        Ok((name, (major.parse()?, minor.parse()?)))
                    })
                    .collect::<Result<IndexMap<_, _>>>()?;

                RiscVAttribute::Arch(RiscVArch { map: components })
            }
            TAG_RISCV_UNALIGNED_ACCESS => {
                let access = read_uleb128(&mut content).context("Cannot read unaligned access")?;
                RiscVAttribute::UnalignedAccess(access > 0)
            }
            TAG_RISCV_PRIV_SPEC => {
                let version =
                    read_uleb128(&mut content).context("Cannot read privileged major version")?;
                RiscVAttribute::PrivilegedSpecMajor(version)
            }
            TAG_RISCV_PRIV_SPEC_MINOR => {
                let version =
                    read_uleb128(&mut content).context("Cannot read privileged minor version")?;
                RiscVAttribute::PrivilegedSpecMinor(version)
            }
            TAG_RISCV_PRIV_SPEC_REVISION => {
                let version = read_uleb128(&mut content)
                    .context("Cannot read privileged revision version")?;
                RiscVAttribute::PrivilegedSpecRevision(version)
            }
            TAG_RISCV_ATOMIC_ABI => {
                let _abi = read_uleb128(&mut content).context("Cannot read atomic ABI")?;
                bail!("TAG_RISCV_ATOMIC_ABI is not supported yet");
            }
            TAG_RISCV_X3_REG_USAGE => {
                let _x3 = read_uleb128(&mut content).context("Cannot read x3 register usage")?;
                bail!("TAG_RISCV_X3_REG_USAGE is not supported yet");
            }
            _ => {
                bail!("Unsupported tag: {tag}");
            }
        };
        attributes.push(attribute);
    }

    ensure!(content.is_empty(), "Unexpected multiple sub-sections");

    Ok(attributes)
}
