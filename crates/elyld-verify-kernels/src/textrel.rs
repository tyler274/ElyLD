//! Pure `DT_TEXTREL` / `-z text` / `-z notext` dynamic relocation classification
//! kernel (K19).

/// Text-relocation enforcement mode (`-z text`, `-z notext`, `-z warn-textrel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextRelMode {
    Allow,
    Warn,
    Error,
}

/// Action to take for a dynamic relocation targeting a section with effective
/// writability `section_is_writable && !is_builtin_eh_frame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextRelDecision {
    /// Target section is writable; emit dynamic relocation normally without `DT_TEXTREL`.
    AllowedWritable,
    /// Target section is read-only and text relocations are permitted; MUST set `DT_TEXTREL`.
    EmitTextRel,
    /// Target section is read-only under `-z text`; MUST reject with an error.
    ErrorTextRel,
}

/// Computes effective output writability for a section receiving a dynamic
/// relocation. Built-in `.eh_frame` is always emitted in a read-only `PT_LOAD`,
/// even if an input assembly section marked `.eh_frame` with `SHF_WRITE`.
pub const fn effective_dynamic_reloc_writable(
    input_section_is_writable: bool,
    is_builtin_eh_frame: bool,
) -> bool {
    input_section_is_writable && !is_builtin_eh_frame
}

/// Classifies how a dynamic relocation targeting a section must handle
/// `DT_TEXTREL` under `-z text` / `-z notext`.
pub const fn classify_dynamic_reloc_textrel(
    input_section_is_writable: bool,
    is_builtin_eh_frame: bool,
    mode: TextRelMode,
) -> TextRelDecision {
    if effective_dynamic_reloc_writable(input_section_is_writable, is_builtin_eh_frame) {
        TextRelDecision::AllowedWritable
    } else if matches!(mode, TextRelMode::Error) {
        TextRelDecision::ErrorTextRel
    } else {
        TextRelDecision::EmitTextRel
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_eh_frame_is_never_writable() {
        assert_eq!(
            classify_dynamic_reloc_textrel(true, true, TextRelMode::Allow),
            TextRelDecision::EmitTextRel
        );
        assert_eq!(
            classify_dynamic_reloc_textrel(true, true, TextRelMode::Error),
            TextRelDecision::ErrorTextRel
        );
        assert_eq!(
            classify_dynamic_reloc_textrel(true, false, TextRelMode::Error),
            TextRelDecision::AllowedWritable
        );
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K19: Every dynamic relocation targeting an effectively read-only section
    /// (including built-in `.eh_frame` regardless of input `SHF_WRITE`) NEVER
    /// slips through silently without `DT_TEXTREL`: it strictly returns either
    /// `ErrorTextRel` (under `-z text`) or `EmitTextRel` (C5.5).
    #[kani::proof]
    fn ro_dynamic_reloc_implies_textrel_or_error() {
        let input_writable: bool = kani::any();
        let is_builtin_eh_frame: bool = kani::any();
        let mode_tag: u8 = kani::any();
        let mode = match mode_tag % 3 {
            0 => TextRelMode::Allow,
            1 => TextRelMode::Warn,
            _ => TextRelMode::Error,
        };

        let decision = classify_dynamic_reloc_textrel(input_writable, is_builtin_eh_frame, mode);
        let eff_writable = effective_dynamic_reloc_writable(input_writable, is_builtin_eh_frame);

        if eff_writable {
            assert_eq!(decision, TextRelDecision::AllowedWritable);
            assert!(input_writable && !is_builtin_eh_frame);
        } else {
            assert_ne!(decision, TextRelDecision::AllowedWritable);
            if mode == TextRelMode::Error {
                assert_eq!(decision, TextRelDecision::ErrorTextRel);
            } else {
                assert_eq!(decision, TextRelDecision::EmitTextRel);
            }
        }
    }
}
