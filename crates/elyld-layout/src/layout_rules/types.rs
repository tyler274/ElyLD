use super::SectionRule;
use crate::EnginePlatform;
use crate::output_section_id::{OutputSectionId, SectionIdentity};
use crate::parsing::SymbolLoc;
use elyld_platform::{
    Platform, SectionHeader, SectionOutputInfo, SectionRuleInput, SectionRuleOutcome,
};
use elyld_scripts::linker_script;
use hashbrown::{HashSet, HashTable};

pub struct LayoutRules<'data> {
    pub section_rules: SectionRules<'data>,
    pub has_linker_script: bool,
    pub orphan_rules: Option<SectionRules<'data>>,
}

impl<'data> LayoutRules<'data> {
    pub fn is_orphan<P: EnginePlatform>(
        &self,
        section_name: &[u8],
        file: Option<SectionRuleInput>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> bool {
        self.is_orphan_with::<P>(section_name, || file, section_header, only_if_writable)
    }

    pub fn is_orphan_with<'a, P: EnginePlatform>(
        &self,
        section_name: &[u8],
        get_file: impl FnOnce() -> Option<SectionRuleInput<'a>>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> bool {
        if section_header.should_exclude()
            || section_header.skip_linker_script_matching()
            || section_header.is_crel()
            || section_name.is_empty()
        {
            return false;
        }

        let rules = self.orphan_rules.as_ref().unwrap_or(&self.section_rules);
        if let Some(rule) =
            rules.lookup_rule_with(section_name, get_file, section_header, only_if_writable)
        {
            if rule.outcome == SectionRuleOutcome::Discard {
                return false;
            }
            self.has_linker_script && !rule.from_linker_script
        } else {
            true
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub enum SectionKind<'data, P: Platform> {
    /// This is the primary section.
    Primary(SectionIdentity<'data, P>),

    /// This is a secondary section that will be merged into the primary. The ID of the primary is
    /// supplied.
    Secondary(OutputSectionId),
}

/// Rules governing how input sections should be mapped to output sections.
pub struct SectionRules<'data> {
    /// Rules by the hash of the first 4 bytes of the name.
    pub rules: HashTable<SectionRule<'data>>,

    /// Subset of `rules` carrying `ONLY_IF_RO` / `ONLY_IF_RW`, pre-filtered so
    /// writable-section scans skip all unrelated linker-script rules.
    pub only_if_rules: Box<[SectionRule<'data>]>,
}

pub fn section_rule_from_id<P: EnginePlatform>(
    section_id: OutputSectionId,
    output_info: SectionOutputInfo,
) -> SectionRuleOutcome {
    if Some(section_id) == P::EH_FRAME_SECTION_ID {
        SectionRuleOutcome::EhFrame
    } else if Some(section_id) == P::NOTE_GNU_PROPERTY_SECTION_ID {
        SectionRuleOutcome::NoteGnuProperty
    } else if Some(section_id) == P::RISCV_ATTRIBUTES_SECTION_ID {
        SectionRuleOutcome::RiscVAttribute
    } else {
        SectionRuleOutcome::Section(output_info)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationCounter<'data> {
    Absolute(linker_script::Expression<'data>, SymbolLoc),
    Relative(linker_script::Expression<'data>, SymbolLoc, OutputSectionId),
}

impl<'data> LocationCounter<'data> {
    pub fn get_expression(&self) -> &linker_script::Expression<'data> {
        match self {
            LocationCounter::Absolute(expr, ..) => expr,
            LocationCounter::Relative(expr, ..) => expr,
        }
    }
}
