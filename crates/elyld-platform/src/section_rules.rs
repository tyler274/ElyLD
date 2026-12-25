use super::output_section_id::OutputSectionId;
use elyld_error::error::Result;
use elyld_scripts::linker_script::OnlyIf;
use elyld_util::glob_match::{
    GlobPatternType, Pattern, analyze_glob_pattern, compile_glob_pattern, unescape_pattern,
};
use hashbrown::HashSet;
use std::borrow::Cow;

/// Determines how a section name pattern is matched against input section names.
#[derive(Debug, Clone)]
pub enum SectionNameMatcher<'data> {
    /// Matches sections whose name is exactly equal to the stored bytes.
    Exact(Cow<'data, [u8]>),

    /// Matches sections whose name starts with the stored bytes.
    Prefix(&'data [u8]),

    /// Matches sections whose name matches the glob pattern. The byte slice is the
    /// literal prefix used as hash table key.
    Glob(&'data [u8], Pattern),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_globs_match_sections_files_and_excludes() {
        let rule = SectionRule::new(b".text.?*", Some(b"*\xff.o"), SectionRuleOutcome::Discard)
            .unwrap()
            .with_excludes(&[b"skip*".as_slice()])
            .unwrap();
        assert!(rule.matches(b".text.\xfe", Some(SectionRuleInput::file(b"keep\xff.o"))));
        assert!(!rule.matches(b".text.\xfe", Some(SectionRuleInput::file(b"skip\xff.o"))));
        assert!(!rule.matches(b".text.\xfe", Some(SectionRuleInput::file(b"keep.o"))));
        assert!(!rule.matches(b".text.\xfe", None));
    }

    #[test]
    fn gnu_escapes_are_validated() {
        let rule = SectionRule::new(br".text.\*", None, SectionRuleOutcome::Discard).unwrap();
        assert!(rule.matches(b".text.*", None));
        assert!(!rule.matches(b".text.foo", None));
        assert!(SectionRule::new(br".text.\", None, SectionRuleOutcome::Discard).is_err());
        assert!(SectionRule::new(b".text.[", None, SectionRuleOutcome::Discard).is_err());
        assert!(SectionRule::new(b"*", Some(b"["), SectionRuleOutcome::Discard).is_err());
        assert!(rule.with_excludes(&[b"[".as_slice()]).is_err());
    }

    #[test]
    fn excluded_files_match_paths_and_archive_members() {
        let rule = |pattern: &'static [u8]| {
            SectionRule::new(b".text", None, SectionRuleOutcome::Discard)
                .unwrap()
                .with_excludes(&[pattern])
                .unwrap()
        };
        let member = SectionRuleInput::new(b"a.o", Some(b"libs/libx.a"), Some(b"a.o"));
        let object = SectionRuleInput::new(b"objs/a.o", None, Some(b"a.o"));

        assert!(!rule(b"objs/a.o").matches(b".text", Some(object)));
        assert!(rule(b"other/a.o").matches(b".text", Some(object)));
        assert!(!rule(b"libs/libx.a").matches(b".text", Some(member)));
        assert!(!rule(b"*libx.a:a.o").matches(b".text", Some(member)));
        assert!(!rule(b"*libx.a:").matches(b".text", Some(member)));
        assert!(rule(b"*libx.a:").matches(b".text", Some(object)));
        assert!(!rule(b":*a.o").matches(b".text", Some(object)));
        assert!(rule(b":*a.o").matches(b".text", Some(member)));
    }

    #[test]
    fn matches_with_defers_file_lookup_until_needed() {
        let no_file = SectionRule::new(b".text*", None, SectionRuleOutcome::Discard).unwrap();
        assert!(!no_file.needs_file());
        assert!(no_file.matches_with(b".text.foo", || panic!("file should not be requested")));
        assert!(!no_file.matches_with(b".data.foo", || panic!("file should not be requested")));

        let with_file =
            SectionRule::new(b".text*", Some(b"foo.o"), SectionRuleOutcome::Discard).unwrap();
        assert!(with_file.needs_file());
        assert!(!with_file.matches_with(b".data.foo", || panic!("file should not be requested")));
        let mut calls = 0;
        assert!(with_file.matches_with(b".text.foo", || {
            calls += 1;
            Some(SectionRuleInput::file(b"foo.o"))
        }));
        assert_eq!(calls, 1);

        let with_exclude = SectionRule::new(b".text*", None, SectionRuleOutcome::Discard)
            .unwrap()
            .with_excludes(&[b"skip.o".as_slice()])
            .unwrap();
        assert!(with_exclude.needs_file());
        assert!(
            !with_exclude.matches_with(b".text.foo", || Some(SectionRuleInput::file(b"skip.o")))
        );
        assert!(
            with_exclude.matches_with(b".text.foo", || Some(SectionRuleInput::file(b"keep.o")))
        );
    }
    #[test]
    fn trailing_star_rules_use_prefix_matcher() {
        let text_star = SectionRule::new(b".text.*", None, SectionRuleOutcome::Discard).unwrap();
        assert!(matches!(
            text_star.name_matcher,
            SectionNameMatcher::Prefix(b".text.")
        ));
        assert!(text_star.matches(b".text.foo", None));
        assert!(text_star.matches(b".text.", None));
        assert!(!text_star.matches(b".text", None));
        assert!(!text_star.matches(b".data.foo", None));

        // Short prefixes keep Glob so prefix_bytes() preserves the 4-byte table hash.
        let short = SectionRule::new(b"ab*", None, SectionRuleOutcome::Discard).unwrap();
        assert!(matches!(short.name_matcher, SectionNameMatcher::Glob(..)));

        // Non-trailing wildcards and other glob metacharacters keep Glob.
        let mid = SectionRule::new(b".text.*.foo", None, SectionRuleOutcome::Discard).unwrap();
        assert!(matches!(mid.name_matcher, SectionNameMatcher::Glob(..)));
        let qmark = SectionRule::new(b".text.?*", None, SectionRuleOutcome::Discard).unwrap();
        assert!(matches!(qmark.name_matcher, SectionNameMatcher::Glob(..)));
    }
}

/// Returns the literal prefix when `pattern` is at least 4 literal bytes followed by a single
/// trailing `*`, keeping the 4-byte `SectionRules` hash key identical while skipping regex/TLS.
fn simple_trailing_star_prefix(pattern: &[u8]) -> Option<&[u8]> {
    let prefix = pattern.strip_suffix(b"*")?;
    if prefix.len() >= 4
        && prefix
            .iter()
            .all(|&b| !matches!(b, b'*' | b'?' | b'\\' | b'[' | b']'))
    {
        Some(prefix)
    } else {
        None
    }
}

/// The input file that a section came from, as seen by linker-script file patterns.
#[derive(Debug, Clone, Copy)]
pub struct SectionRuleInput<'data> {
    /// The archive member name, or the path of a file that isn't in an archive.
    filename: &'data [u8],
    /// The archive containing this member, if any.
    archive_filename: Option<&'data [u8]>,
    /// The name matched by input-file patterns other than `EXCLUDE_FILE`.
    basename: Option<&'data [u8]>,
}

impl<'data> SectionRuleInput<'data> {
    #[must_use]
    pub fn new(
        filename: &'data [u8],
        archive_filename: Option<&'data [u8]>,
        basename: Option<&'data [u8]>,
    ) -> Self {
        Self {
            filename,
            archive_filename,
            basename,
        }
    }

    /// A file that isn't in an archive and is matched by `name` alone.
    #[must_use]
    pub fn file(name: &'data [u8]) -> Self {
        Self::new(name, None, Some(name))
    }
}

/// A pattern from `EXCLUDE_FILE`. `archive:member` matches archive members, `:file` matches files
/// that aren't in an archive and a plain pattern matches either a file or an archive.
#[derive(Debug, Clone)]
enum ExcludedFilePattern {
    File(Pattern),
    Archive { archive: Pattern, member: Pattern },
    NonArchive(Pattern),
}

impl ExcludedFilePattern {
    fn new(pattern: &[u8]) -> Result<Self> {
        let compile =
            |pattern: &[u8]| compile_glob_pattern(pattern).map_err(|e| elyld_error::error!("{e}"));

        let Some(colon) = pattern.iter().position(|&byte| byte == b':') else {
            return Ok(Self::File(compile(pattern)?));
        };

        let archive = &pattern[..colon];
        let member = &pattern[colon + 1..];
        let member = compile(if member.is_empty() { b"*" } else { member })?;

        if archive.is_empty() {
            Ok(Self::NonArchive(member))
        } else {
            Ok(Self::Archive {
                archive: compile(archive)?,
                member,
            })
        }
    }

    fn matches(&self, file: SectionRuleInput) -> bool {
        match self {
            Self::File(pattern) => {
                pattern.matches(file.filename)
                    || file
                        .archive_filename
                        .is_some_and(|name| pattern.matches(name))
            }
            Self::Archive { archive, member } => {
                file.archive_filename
                    .is_some_and(|name| archive.matches(name))
                    && member.matches(file.filename)
            }
            Self::NonArchive(pattern) => {
                file.archive_filename.is_none() && pattern.matches(file.filename)
            }
        }
    }
}

impl<'data> SectionNameMatcher<'data> {
    pub fn prefix_bytes(&self) -> &[u8] {
        match self {
            Self::Exact(n) => n.as_ref(),
            Self::Prefix(n) | Self::Glob(n, _) => n,
        }
    }
}

/// What should be done with a particular input section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionRuleOutcome {
    Section(SectionOutputInfo),
    /// As `Section`, but with the GC behaviour of `CustomNonAlloc`.
    SectionNonAlloc(SectionOutputInfo),
    /// As `Debug`, but placed in the output section selected by the linker script.
    SectionDebug(SectionOutputInfo),
    Discard,
    Custom,
    /// As `Custom`, but the section is kept even if nothing references it, like `KEEP` in a
    /// linker script.
    CustomKeep,
    /// As `Custom`, but GC treats the section like debug info. It's kept even if nothing references
    /// it, without keeping the sections that it references.
    CustomNonAlloc,
    EhFrame,
    NoteGnuProperty,
    NoteGnuStack,
    Debug,
    DebugIndex,
    RiscVAttribute,
    AArch64Attribute,
    SortedSection(SectionOutputInfo),
    InitFunc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionOutputInfo {
    pub section_id: OutputSectionId,
    pub must_keep: bool,
    pub sorted: bool,
    /// GNU `SORT_NONE`: keep input order even when `--sort-section` is set.
    pub sort_none: bool,
    pub sort_by_init_priority: bool,
    pub sort_by_alignment: bool,
    /// Name is a sort key together with alignment (`SORT_BY_NAME(SORT_BY_ALIGNMENT)` and the
    /// reverse).
    pub sort_by_name: bool,
    /// When both name and alignment are keys, name is the primary key.
    pub sort_name_primary: bool,
    /// GNU `REVERSE`: reverse the enclosed name or init-priority sort.
    pub sort_reversed: bool,
    /// GNU `SORT(*)(.text)`: sort matching input files by filename first.
    pub sort_by_file_name: bool,
    /// GNU `REVERSE(*)(.text)`: reverse filename order.
    pub sort_files_reversed: bool,
    /// GNU ld default for script matchers without `SORT*`: input order, each input
    /// aligned to its own `sh_addralign`.
    pub input_order: bool,
}

impl SectionOutputInfo {
    pub const fn regular(section_id: OutputSectionId) -> Self {
        Self {
            section_id,
            must_keep: false,
            sorted: false,
            sort_none: false,
            sort_by_init_priority: false,
            sort_by_alignment: false,
            sort_by_name: false,
            sort_name_primary: false,
            sort_reversed: false,
            sort_by_file_name: false,
            sort_files_reversed: false,
            input_order: false,
        }
    }

    pub const fn keep(section_id: OutputSectionId) -> Self {
        Self {
            section_id,
            must_keep: true,
            sorted: false,
            sort_none: false,
            sort_by_init_priority: false,
            sort_by_alignment: false,
            sort_by_name: false,
            sort_name_primary: false,
            sort_reversed: false,
            sort_by_file_name: false,
            sort_files_reversed: false,
            input_order: false,
        }
    }
}

/// A rule for determining what should be done with some input sections.
#[derive(Debug, Clone)]
pub struct SectionRule<'data> {
    /// Determine how the section rule matches against input section names.
    pub name_matcher: SectionNameMatcher<'data>,

    /// Pre-compiled glob pattern for matching input filenames. `None` means the rule matches all
    /// files.
    input_file_pattern: Option<Pattern>,

    /// Files matching any of these patterns are excluded even if `input_file_pattern` matches.
    exclude_file_patterns: Vec<ExcludedFilePattern>,

    /// What to do if the rule matches.
    pub outcome: SectionRuleOutcome,

    /// GNU `ONLY_IF_RO` / `ONLY_IF_RW` on the output section this rule feeds.
    pub only_if: Option<OnlyIf>,

    /// Output section used to group an `ONLY_IF_RO` copy with its `ONLY_IF_RW` pair.
    pub only_if_section_id: Option<OutputSectionId>,

    /// GNU `INPUT_SECTION_FLAGS`: require and forbid ELF `sh_flags` bits.
    input_section_flags: elyld_scripts::linker_script::InputSectionFlags,

    /// Whether this rule was defined by a user linker script (as opposed to built-in rules).
    pub from_linker_script: bool,
}

impl<'data> SectionRule<'data> {
    pub fn new(
        pattern: &'data [u8],
        input_file_pattern: Option<&'data [u8]>,
        outcome: SectionRuleOutcome,
    ) -> Result<Self> {
        let compiled_file_pattern = input_file_pattern
            .map(|pattern| compile_glob_pattern(pattern).map_err(|e| elyld_error::error!("{e}")))
            .transpose()?;

        let name_matcher = match analyze_glob_pattern(pattern) {
            GlobPatternType::Exact => SectionNameMatcher::Exact(Cow::Borrowed(pattern)),
            GlobPatternType::EscapedExact => SectionNameMatcher::Exact(Cow::Owned(
                unescape_pattern(pattern).map_err(|e| elyld_error::error!("{e}"))?,
            )),
            GlobPatternType::Star | GlobPatternType::NonStar => {
                if let Some(prefix) = simple_trailing_star_prefix(pattern) {
                    SectionNameMatcher::Prefix(prefix)
                } else {
                    let compiled_pattern =
                        compile_glob_pattern(pattern).map_err(|e| elyld_error::error!("{}", e))?;

                    SectionNameMatcher::Glob(pattern, compiled_pattern)
                }
            }
        };

        Ok(Self {
            name_matcher,
            input_file_pattern: compiled_file_pattern,
            exclude_file_patterns: Vec::new(),
            outcome,
            only_if: None,
            only_if_section_id: None,
            input_section_flags: elyld_scripts::linker_script::InputSectionFlags::EMPTY,
            from_linker_script: true,
        })
    }

    pub fn new_built_in(
        pattern: &'data [u8],
        input_file_pattern: &'data [u8],
        outcome: SectionRuleOutcome,
    ) -> Result<Self> {
        let mut rule = Self::new(pattern, Some(input_file_pattern), outcome)?;
        rule.from_linker_script = false;
        Ok(rule)
    }

    pub fn with_only_if(mut self, only_if: Option<OnlyIf>, section_id: OutputSectionId) -> Self {
        self.only_if = only_if;
        if only_if.is_some() {
            self.only_if_section_id = Some(section_id);
        }
        self
    }

    pub fn with_excludes(mut self, patterns: &[&'data [u8]]) -> Result<Self> {
        self.exclude_file_patterns = patterns
            .iter()
            .map(|pattern| ExcludedFilePattern::new(pattern))
            .collect::<Result<Vec<_>>>()?;
        Ok(self)
    }

    pub fn with_input_section_flags(
        mut self,
        flags: elyld_scripts::linker_script::InputSectionFlags,
    ) -> Self {
        self.input_section_flags = flags;
        self
    }

    pub fn matches_input_section_flags(&self, sh_flags: u64) -> bool {
        self.input_section_flags.matches(sh_flags)
    }

    /// Returns whether this rule inspects the input file name or archive path.
    #[inline(always)]
    pub fn needs_file(&self) -> bool {
        self.input_file_pattern.is_some() || !self.exclude_file_patterns.is_empty()
    }

    #[inline(always)]
    pub fn matches(&self, section_name: &[u8], file: Option<SectionRuleInput>) -> bool {
        self.matches_with(section_name, || file)
    }

    #[inline(always)]
    pub fn matches_with<'a>(
        &self,
        section_name: &[u8],
        get_file: impl FnOnce() -> Option<SectionRuleInput<'a>>,
    ) -> bool {
        let section_matches = match &self.name_matcher {
            SectionNameMatcher::Exact(name) => section_name == name.as_ref(),
            SectionNameMatcher::Prefix(prefix) => section_name.starts_with(prefix),
            SectionNameMatcher::Glob(_, pattern) => pattern.matches(section_name),
        };

        if !section_matches {
            return false;
        }

        if !self.needs_file() {
            return true;
        }

        self.matches_file(get_file())
    }

    #[inline(never)]
    fn matches_file(&self, file: Option<SectionRuleInput>) -> bool {
        // If the rule has no file pattern, it matches all files that aren't excluded.
        let Some(pattern) = &self.input_file_pattern else {
            return !self.file_is_excluded(file);
        };

        // If the caller didn't provide a filename, only match rules with no file filter.
        let Some(name) = file.and_then(|file| file.basename) else {
            return false;
        };

        pattern.matches(name) && !self.file_is_excluded(file)
    }

    fn file_is_excluded(&self, file: Option<SectionRuleInput>) -> bool {
        if self.exclude_file_patterns.is_empty() {
            return false;
        }
        let Some(file) = file else {
            return false;
        };
        self.exclude_file_patterns
            .iter()
            .any(|pattern| pattern.matches(file))
    }

    pub const fn exact_section(
        name: &'data [u8],
        section_id: OutputSectionId,
    ) -> SectionRule<'data> {
        Self::exact(
            name,
            SectionRuleOutcome::Section(SectionOutputInfo::regular(section_id)),
        )
    }

    pub const fn exact_section_keep(
        name: &'data [u8],
        section_id: OutputSectionId,
    ) -> SectionRule<'data> {
        Self::exact(
            name,
            SectionRuleOutcome::Section(SectionOutputInfo::keep(section_id)),
        )
    }

    pub const fn prefix_section(
        name: &'data [u8],
        section_id: OutputSectionId,
    ) -> SectionRule<'data> {
        Self::prefix(
            name,
            SectionRuleOutcome::Section(SectionOutputInfo::regular(section_id)),
        )
    }

    pub const fn prefix_section_sort(
        name: &'data [u8],
        section_id: OutputSectionId,
    ) -> SectionRule<'data> {
        SectionRule {
            name_matcher: SectionNameMatcher::Prefix(name),
            input_file_pattern: None,
            exclude_file_patterns: Vec::new(),
            outcome: SectionRuleOutcome::SortedSection(SectionOutputInfo::keep(section_id)),
            only_if: None,
            only_if_section_id: None,
            input_section_flags: elyld_scripts::linker_script::InputSectionFlags::EMPTY,
            from_linker_script: false,
        }
    }

    pub const fn exact(name: &'data [u8], outcome: SectionRuleOutcome) -> SectionRule<'data> {
        SectionRule {
            name_matcher: SectionNameMatcher::Exact(Cow::Borrowed(name)),
            input_file_pattern: None,
            exclude_file_patterns: Vec::new(),
            outcome,
            only_if: None,
            only_if_section_id: None,
            input_section_flags: elyld_scripts::linker_script::InputSectionFlags::EMPTY,
            from_linker_script: false,
        }
    }

    pub const fn prefix(name: &'data [u8], outcome: SectionRuleOutcome) -> SectionRule<'data> {
        SectionRule {
            name_matcher: SectionNameMatcher::Prefix(name),
            input_file_pattern: None,
            exclude_file_patterns: Vec::new(),
            outcome,
            only_if: None,
            only_if_section_id: None,
            input_section_flags: elyld_scripts::linker_script::InputSectionFlags::EMPTY,
            from_linker_script: false,
        }
    }

    pub fn allows_only_if(&self, writable_sections: &HashSet<OutputSectionId>) -> bool {
        match self.only_if {
            None => true,
            Some(OnlyIf::Ro) => !self
                .only_if_section_id
                .is_some_and(|id| writable_sections.contains(&id)),
            Some(OnlyIf::Rw) => self
                .only_if_section_id
                .is_some_and(|id| writable_sections.contains(&id)),
        }
    }
}
