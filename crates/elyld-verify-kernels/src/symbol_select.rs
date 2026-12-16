//! Pure symbol binding priority selection and visibility folding kernels (K10, K11).

/// Binding strength of a symbol candidate during alternative resolution.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum SymbolStrengthKernel {
    /// The object containing this symbol wasn't loaded, so the definition is ignored.
    Undefined,
    /// Weak definition (`STB_WEAK`).
    Weak,
    /// GNU unique definition (`STB_GNU_UNIQUE`).
    GnuUnique,
    /// Strong definition (`STB_GLOBAL`).
    Strong,
    /// Common symbol (`SHN_COMMON`) with byte size; largest size wins.
    Common(u64),
}

/// Accumulates symbol candidates and selects the winning definition by binding
/// priority: `Strong > Common(largest) > Weak/GnuUnique` on ELF (or
/// `Strong > Weak > Common` when `weak_overrides_common` is true).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolPrioritySelectorKernel<Id> {
    pub first_strong: Option<Id>,
    max_common: Option<(u64, Id)>,
    first_weak: Option<Id>,
}

impl<Id: Copy> SymbolPrioritySelectorKernel<Id> {
    pub const fn new() -> Self {
        Self {
            first_strong: None,
            max_common: None,
            first_weak: None,
        }
    }

    pub fn consider(&mut self, id: Id, strength: SymbolStrengthKernel) {
        match strength {
            SymbolStrengthKernel::Strong => {
                if self.first_strong.is_none() {
                    self.first_strong = Some(id);
                }
            }
            SymbolStrengthKernel::Weak | SymbolStrengthKernel::GnuUnique => {
                if self.first_weak.is_none() {
                    self.first_weak = Some(id);
                }
            }
            SymbolStrengthKernel::Common(size) => match self.max_common {
                Some((prev_size, _)) if size <= prev_size => {}
                _ => self.max_common = Some((size, id)),
            },
            SymbolStrengthKernel::Undefined => {}
        }
    }

    pub fn best(self, weak_overrides_common: bool) -> Option<Id> {
        if weak_overrides_common {
            self.first_strong
                .or(self.first_weak)
                .or(self.max_common.map(|(_, id)| id))
        } else {
            self.first_strong
                .or(self.max_common.map(|(_, id)| id))
                .or(self.first_weak)
        }
    }
}

impl<Id: Copy> Default for SymbolPrioritySelectorKernel<Id> {
    fn default() -> Self {
        Self::new()
    }
}

/// ELF symbol visibility ordered from least restrictive to most restrictive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VisibilityLevel {
    Default = 0,
    Protected = 1,
    Hidden = 2,
    Internal = 3,
}

/// Origin of a symbol alternative participating in visibility folding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateSource {
    LoadedObject,
    LoadedLto,
    Dynamic,
    NotLoaded,
}

impl CandidateSource {
    /// Only loaded relocatable objects and loaded LTO inputs contribute to
    /// visibility folding. Unextracted archive members (`NotLoaded`) and shared
    /// objects (`Dynamic`) must never narrow a loaded definition's visibility.
    pub const fn contributes_to_visibility(self) -> bool {
        matches!(self, Self::LoadedObject | Self::LoadedLto)
    }
}

/// Folds visibility across symbol alternatives, ignoring unextracted archive
/// members and shared libraries.
pub fn fold_definition_visibility(
    candidates: impl IntoIterator<Item = (CandidateSource, VisibilityLevel)>,
) -> VisibilityLevel {
    let mut acc = VisibilityLevel::Default;
    for (source, vis) in candidates {
        if source.contributes_to_visibility() && vis > acc {
            acc = vis;
        }
    }
    acc
}

/// Whether a non-dynamic symbol with folded visibility `vis` must be localized
/// (`DOWNGRADE_TO_LOCAL`) so it cannot leak into `.dynsym`.
pub const fn downgrades_to_local(vis: VisibilityLevel, is_dynamic: bool) -> bool {
    !is_dynamic && matches!(vis, VisibilityLevel::Hidden | VisibilityLevel::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_priority_order_and_ties() {
        let mut sel = SymbolPrioritySelectorKernel::new();
        sel.consider(1u32, SymbolStrengthKernel::Weak);
        sel.consider(2u32, SymbolStrengthKernel::Common(8));
        sel.consider(3u32, SymbolStrengthKernel::Common(16));
        sel.consider(4u32, SymbolStrengthKernel::Common(16));
        assert_eq!(sel.best(false), Some(3));

        sel.consider(5u32, SymbolStrengthKernel::Strong);
        sel.consider(6u32, SymbolStrengthKernel::Strong);
        assert_eq!(sel.best(false), Some(5));
    }

    #[test]
    fn unextracted_archive_hidden_does_not_narrow_loaded_default() {
        let vis = fold_definition_visibility([
            (CandidateSource::LoadedObject, VisibilityLevel::Default),
            (CandidateSource::NotLoaded, VisibilityLevel::Hidden),
            (CandidateSource::Dynamic, VisibilityLevel::Internal),
        ]);
        assert_eq!(vis, VisibilityLevel::Default);
        assert!(!downgrades_to_local(vis, false));
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    fn any_strength() -> SymbolStrengthKernel {
        let tag: u8 = kani::any();
        match tag % 5 {
            0 => SymbolStrengthKernel::Undefined,
            1 => SymbolStrengthKernel::Weak,
            2 => SymbolStrengthKernel::GnuUnique,
            3 => SymbolStrengthKernel::Strong,
            _ => SymbolStrengthKernel::Common(kani::any()),
        }
    }

    fn any_source() -> CandidateSource {
        let tag: u8 = kani::any();
        match tag % 4 {
            0 => CandidateSource::LoadedObject,
            1 => CandidateSource::LoadedLto,
            2 => CandidateSource::Dynamic,
            _ => CandidateSource::NotLoaded,
        }
    }

    fn any_vis() -> VisibilityLevel {
        let tag: u8 = kani::any();
        match tag % 4 {
            0 => VisibilityLevel::Default,
            1 => VisibilityLevel::Protected,
            2 => VisibilityLevel::Hidden,
            _ => VisibilityLevel::Internal,
        }
    }

    /// K10: `SymbolPrioritySelectorKernel` enforces exact ELF total priority
    /// (`Strong > Common(max size, first tie) > Weak/GnuUnique`) and is
    /// invariant to `Undefined` insertions (C2.1).
    #[kani::proof]
    #[kani::unwind(8)]
    fn symbol_priority_total_order_elf() {
        let strengths = [
            any_strength(),
            any_strength(),
            any_strength(),
            any_strength(),
            any_strength(),
        ];

        let mut sel = SymbolPrioritySelectorKernel::new();
        let mut sel_with_undefs = SymbolPrioritySelectorKernel::new();
        let mut i = 0usize;
        while i < 5 {
            sel.consider(i, strengths[i]);
            sel_with_undefs.consider(99, SymbolStrengthKernel::Undefined);
            sel_with_undefs.consider(i, strengths[i]);
            i += 1;
        }
        sel_with_undefs.consider(100, SymbolStrengthKernel::Undefined);

        let winner = sel.best(false);
        assert_eq!(winner, sel_with_undefs.best(false));

        // Independent reference specification:
        let first_strong = (0..5).find(|&idx| strengths[idx] == SymbolStrengthKernel::Strong);
        let mut best_common: Option<(u64, usize)> = None;
        let mut k = 0usize;
        while k < 5 {
            if let SymbolStrengthKernel::Common(sz) = strengths[k] {
                if best_common.is_none_or(|(prev, _)| sz > prev) {
                    best_common = Some((sz, k));
                }
            }
            k += 1;
        }
        let first_weak = (0..5).find(|&idx| {
            matches!(
                strengths[idx],
                SymbolStrengthKernel::Weak | SymbolStrengthKernel::GnuUnique
            )
        });
        let expected = first_strong
            .or(best_common.map(|(_, idx)| idx))
            .or(first_weak);
        assert_eq!(winner, expected);
    }

    /// K11: Unextracted archive members (`NotLoaded`) and shared objects
    /// (`Dynamic`) have zero effect on folded visibility, while any loaded
    /// `Hidden`/`Internal` definition forces `downgrades_to_local` (C2.2).
    #[kani::proof]
    #[kani::unwind(8)]
    fn unextracted_archive_and_dso_never_narrow_visibility() {
        let mut candidates = [(CandidateSource::NotLoaded, VisibilityLevel::Default); 5];
        let mut i = 0usize;
        while i < 5 {
            candidates[i] = (any_source(), any_vis());
            i += 1;
        }

        let folded = fold_definition_visibility(candidates);

        // Replacing every NotLoaded/Dynamic entry's visibility with Internal must
        // produce the exact same folded visibility.
        let mut mutated = candidates;
        let mut j = 0usize;
        while j < 5 {
            if !mutated[j].0.contributes_to_visibility() {
                mutated[j].1 = VisibilityLevel::Internal;
            }
            j += 1;
        }
        assert_eq!(folded, fold_definition_visibility(mutated));

        // Any loaded Hidden/Internal candidate forces local downgrade for non-dynamic symbols.
        let has_loaded_hidden_or_internal = candidates.iter().any(|&(src, vis)| {
            src.contributes_to_visibility()
                && matches!(vis, VisibilityLevel::Hidden | VisibilityLevel::Internal)
        });
        assert_eq!(
            downgrades_to_local(folded, false),
            has_loaded_hidden_or_internal
        );
        // Dynamic symbols are never downgraded to local.
        assert!(!downgrades_to_local(folded, true));
    }
}
