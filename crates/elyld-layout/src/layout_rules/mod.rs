//! Rules for helping determine how we're going to lay out the output file.

mod builder;
mod types;

use crate::EnginePlatform;
use crate::output_section_id::OutputSectionId;
#[allow(unused_imports)]
pub use builder::*;
use elyld_platform::SectionHeader;
#[allow(unused_imports)]
pub use elyld_platform::SectionRule;
#[allow(unused_imports)]
pub use elyld_platform::SectionRuleInput;
#[allow(unused_imports)]
pub use elyld_platform::SectionRuleOutcome;
#[allow(unused_imports)]
pub use elyld_platform::section_rules::SectionOutputInfo;
use elyld_util::hash::hash_bytes;
use hashbrown::{HashSet, HashTable};
#[allow(unused_imports)]
pub use types::*;

/// Multiplier for the rule-hashtable's capacity, relative to the number of entries. We want a
/// relatively sparse hashtable, since we may have a small number of entries with the same prefix
/// and thus the same hash. Also, during lookup, if there's no rule with a matching prefix, we want
/// to increase the chances of hitting an empty slot straight away. Experimentally, at least with
/// the built-in rules, multipliers larger than 2 don't further reduce the number of comparisons.
const RULE_TABLE_CAPACITY_MULTIPLIER: usize = 2;

impl<'data> SectionRules<'data> {
    pub fn from_rules(rules: &[SectionRule<'data>]) -> Self {
        let mut only_if_rules = Vec::new();
        let mut map = SectionRules {
            rules: HashTable::with_capacity(rules.len() * RULE_TABLE_CAPACITY_MULTIPLIER),
            only_if_rules: Box::new([]),
        };
        for rule in rules {
            if rule.only_if.is_some() {
                only_if_rules.push(rule.clone());
            }
            let hash = section_name_prefix_hash(rule.name_matcher.prefix_bytes()).unwrap_or(0);

            map.rules.insert_unique(hash, rule.clone(), |existing| {
                section_name_prefix_hash(existing.name_matcher.prefix_bytes()).unwrap_or(0)
            });
        }
        map.only_if_rules = only_if_rules.into_boxed_slice();

        map
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    #[inline(always)]
    pub fn lookup_rule(
        &self,
        section_name: &[u8],
        file: Option<SectionRuleInput>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> Option<&SectionRule<'data>> {
        self.lookup_rule_with(section_name, || file, section_header, only_if_writable)
    }

    #[inline(always)]
    pub fn lookup_rule_with<'a>(
        &self,
        section_name: &[u8],
        get_file: impl FnOnce() -> Option<SectionRuleInput<'a>>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> Option<&SectionRule<'data>> {
        let hash = section_name_prefix_hash(section_name)?;
        let sh_flags = section_header.elf_sh_flags();
        let mut get_file = Some(get_file);
        let mut file_cache = None;
        let mut cached_file = || {
            if let Some(file) = file_cache {
                return file;
            }
            let file = get_file.take().and_then(|f| f());
            file_cache = Some(file);
            file
        };
        self.rules.find(hash, |rule| {
            // Check cheap bitmask / ONLY_IF predicates before section or filename glob matching.
            rule.matches_input_section_flags(sh_flags)
                && rule.allows_only_if(only_if_writable)
                && rule.matches_with(section_name, &mut cached_file)
        })
    }

    #[inline(always)]
    pub fn lookup<P: EnginePlatform>(
        &self,
        section_name: &[u8],
        file: Option<SectionRuleInput>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> SectionRuleOutcome {
        self.lookup_with::<P>(section_name, || file, section_header, only_if_writable)
    }

    #[inline(always)]
    pub fn lookup_with<'a, P: EnginePlatform>(
        &self,
        section_name: &[u8],
        get_file: impl FnOnce() -> Option<SectionRuleInput<'a>>,
        section_header: &impl SectionHeader,
        only_if_writable: &HashSet<OutputSectionId>,
    ) -> SectionRuleOutcome {
        if section_header.should_exclude() {
            return SectionRuleOutcome::Discard;
        }

        // GNU ld and LLD ignore reloc and symbol/string-table sections for script
        // wildcards. Input `.rela.text` must not fill `.rela.dyn : { *(.rela.*) }`,
        // and input `.symtab` must not be concatenated into the linker's table.
        if section_header.skip_linker_script_matching() {
            return SectionRuleOutcome::Discard;
        }

        if let Some(rule) =
            self.lookup_rule_with(section_name, get_file, section_header, only_if_writable)
        {
            return match rule.outcome {
                SectionRuleOutcome::Section(info) if !section_header.is_alloc() => {
                    if section_name.starts_with(b".debug_") {
                        SectionRuleOutcome::SectionDebug(info)
                    } else if is_concatenable_non_alloc(section_header) {
                        SectionRuleOutcome::SectionNonAlloc(info)
                    } else {
                        rule.outcome
                    }
                }
                outcome => outcome,
            };
        }

        if section_name.is_empty() {
            return unnamed_section_output::<P>(section_header);
        }

        if is_concatenable_non_alloc(section_header) {
            return SectionRuleOutcome::CustomNonAlloc;
        }

        SectionRuleOutcome::Custom
    }

    /// Returns whether any linker-script rule uses `ONLY_IF_RO` / `ONLY_IF_RW`.
    pub fn has_only_if_rules(&self) -> bool {
        !self.only_if_rules.is_empty()
    }

    /// Record output sections whose `ONLY_IF_*` matchers see a writable input.
    /// GNU then uses the `ONLY_IF_RW` copy for every matching input, including
    /// read-only ones.
    pub fn note_writable_only_if(
        &self,
        section_name: &[u8],
        file: Option<SectionRuleInput>,
        is_writable: bool,
        sh_flags: u64,
        writable_sections: &mut HashSet<OutputSectionId>,
    ) {
        self.note_writable_only_if_with(
            section_name,
            || file,
            is_writable,
            sh_flags,
            writable_sections,
        );
    }

    pub fn note_writable_only_if_with<'a>(
        &self,
        section_name: &[u8],
        get_file: impl FnOnce() -> Option<SectionRuleInput<'a>>,
        is_writable: bool,
        sh_flags: u64,
        writable_sections: &mut HashSet<OutputSectionId>,
    ) {
        if !is_writable || self.only_if_rules.is_empty() {
            return;
        }
        let mut get_file = Some(get_file);
        let mut file_cache = None;
        for rule in &self.only_if_rules {
            let Some(id) = rule.only_if_section_id else {
                continue;
            };
            if writable_sections.contains(&id) {
                continue;
            }
            if rule.matches_input_section_flags(sh_flags)
                && rule.matches_with(section_name, || {
                    if let Some(file) = file_cache {
                        return file;
                    }
                    let file = get_file.take().and_then(|f| f());
                    file_cache = Some(file);
                    file
                })
            {
                writable_sections.insert(id);
            }
        }
    }
}

/// Returns a hash of the first four bytes of the supplied name, zero-padding if shorter than 4
/// bytes. Returns `None` if the name is empty.
fn section_name_prefix_hash(name: &[u8]) -> Option<u64> {
    if name.is_empty() {
        return None;
    }
    let mut buf = [0u8; 4];
    let len = name.len().min(4);
    buf[..len].copy_from_slice(&name[..len]);
    Some(hash_bytes(&buf))
}

/// Other types of non-alloc sections, e.g. SHT_GNU_ATTRIBUTES, can't simply be concatenated.
fn is_concatenable_non_alloc(section_header: &impl SectionHeader) -> bool {
    !section_header.is_alloc()
        && section_header.is_prog_bits()
        && section_header.link_order_target().is_none()
}

/// Determines, where if anywhere, we should place an input section with no name.
pub fn unnamed_section_output<P: EnginePlatform>(
    section_header: &impl SectionHeader,
) -> SectionRuleOutcome {
    if !section_header.is_alloc() {
        SectionRuleOutcome::Discard
    } else if section_header.is_prog_bits() {
        if section_header.is_executable() {
            regular_section_or_discard(P::TEXT_SECTION_ID)
        } else if section_header.is_tls() {
            regular_section_or_discard(P::TDATA_SECTION_ID)
        } else if section_header.is_writable() {
            regular_section_or_discard(P::DATA_SECTION_ID)
        } else {
            regular_section_or_discard(P::RODATA_SECTION_ID)
        }
    } else if section_header.is_no_bits() {
        if section_header.is_tls() {
            regular_section_or_discard(P::TBSS_SECTION_ID)
        } else {
            regular_section_or_discard(P::BSS_SECTION_ID)
        }
    } else {
        SectionRuleOutcome::Discard
    }
}

fn regular_section_or_discard(section_id: Option<OutputSectionId>) -> SectionRuleOutcome {
    section_id.map_or(SectionRuleOutcome::Discard, |section_id| {
        SectionRuleOutcome::Section(SectionOutputInfo::regular(section_id))
    })
}

#[test]
fn test_glob_section_matching() {
    let rule = SectionRule::new(b".mydata.[0-9]", None, SectionRuleOutcome::Discard).unwrap();

    assert!(rule.matches(b".mydata.0", None));
    assert!(rule.matches(b".mydata.5", None));
    assert!(!rule.matches(b".mydata.A", None));
    assert!(!rule.matches(b".mydata.10", None));
    assert!(!rule.matches(b".mydata.", None));
    assert!(!rule.matches(b".other.0", None));
}

#[test]
fn test_glob_star_anywhere() {
    let rule = SectionRule::new(b".text.*.foo", None, SectionRuleOutcome::Discard).unwrap();
    assert!(rule.matches(b".text.bar.foo", None));
    assert!(rule.matches(b".text.baz.foo", None));
    assert!(!rule.matches(b".text.bar.baz", None));
}

#[test]
fn test_glob_section_character_class() {
    let rule = SectionRule::new(b"foo[_-]bar", None, SectionRuleOutcome::Discard).unwrap();
    assert!(rule.matches(b"foo_bar", None));
    assert!(rule.matches(b"foo-bar", None));
    assert!(!rule.matches(b"foobar", None));
    assert!(!rule.matches(b"foo_barbaz", None));
    assert!(!rule.matches(b"fooxbar", None));

    // [a-z] alphabet range match
    let range_rule = SectionRule::new(b"foo[a-z]bar", None, SectionRuleOutcome::Discard).unwrap();
    assert!(range_rule.matches(b"fooabar", None));
    assert!(range_rule.matches(b"foozbar", None));
    assert!(range_rule.matches(b"foombar", None));
    assert!(!range_rule.matches(b"fooAbar", None));
    assert!(!range_rule.matches(b"foo1bar", None));

    // escaped character match
    let escape_rule = SectionRule::new(b"foo\\*bar", None, SectionRuleOutcome::Discard).unwrap();
    assert!(escape_rule.matches(b"foo*bar", None));
    assert!(!escape_rule.matches(b"fooxbar", None));
    assert!(!escape_rule.matches(b"foobar", None));
}

#[test]
fn test_only_if_rules_cached_and_deferred() {
    use elyld_scripts::linker_script::{InputSectionFlags, OnlyIf};

    let ro_id = OutputSectionId::from_usize(1);
    let plain = SectionRule::new(b".text*", None, SectionRuleOutcome::Discard).unwrap();
    let only_if_rule =
        SectionRule::new(b".data.oi*", Some(b"match.o"), SectionRuleOutcome::Discard)
            .unwrap()
            .with_only_if(Some(OnlyIf::Ro), ro_id)
            .with_input_section_flags(InputSectionFlags {
                with: 0x2,
                without: 0x1,
            });

    let rules = SectionRules::from_rules(&[plain, only_if_rule]);
    assert!(rules.has_only_if_rules());
    assert_eq!(rules.only_if_rules.len(), 1);

    let mut writable = HashSet::new();
    // Non-matching flags must not request the input file.
    rules.note_writable_only_if_with(
        b".data.oi.1",
        || panic!("file should not be requested when flags do not match"),
        true,
        0x1,
        &mut writable,
    );
    assert!(writable.is_empty());

    // Matching writable input records the output section ID and requests file once.
    let mut calls = 0;
    rules.note_writable_only_if_with(
        b".data.oi.1",
        || {
            calls += 1;
            Some(SectionRuleInput::file(b"match.o"))
        },
        true,
        0x2,
        &mut writable,
    );
    assert_eq!(calls, 1);
    assert!(writable.contains(&ro_id));

    // Once recorded, subsequent writable sections must not re-evaluate file matching.
    rules.note_writable_only_if_with(
        b".data.oi.2",
        || panic!("file should not be requested once output section is already writable"),
        true,
        0x2,
        &mut writable,
    );
}

/// Describes `input` for matching against linker-script file patterns.
pub fn section_rule_input(input: elyld_args::InputRef<'_>) -> SectionRuleInput<'_> {
    let script_filename = input.file.script_filename.as_os_str().as_encoded_bytes();
    if let Some(entry) = input.entry {
        let filename = entry.identifier.as_slice();
        SectionRuleInput::new(filename, Some(script_filename), Some(filename))
    } else {
        SectionRuleInput::new(
            script_filename,
            input
                .file
                .thin_archive_filename
                .map(|path| path.as_os_str().as_encoded_bytes()),
            input
                .file
                .filename
                .file_name()
                .map(|name| name.as_encoded_bytes()),
        )
    }
}
