//! This module is responsible for parsing linker scripts.

use std::path::Path;

pub mod ast;
pub mod parse;

pub use ast::*;
pub use parse::{parse_expression, skip_comments_and_whitespace};

/// Checks if we need to prefix `input_path` with the sysroot. If we do, then returns the resulting
/// path. Otherwise, returns `None`. `linker_script_path` and `sysroot` should be canonical,
/// absolute paths, otherwise we might not apply the sysroot when we actually should.
pub fn maybe_apply_sysroot(
    linker_script_path: &Path,
    input_path: &Path,
    sysroot: &Path,
) -> Option<Box<Path>> {
    debug_assert!(linker_script_path.is_absolute());
    debug_assert!(sysroot.is_absolute());
    if linker_script_path.starts_with(sysroot) {
        Some(Box::from(sysroot.join(input_path.strip_prefix("/").ok()?)))
    } else {
        maybe_forced_sysroot(input_path, Some(sysroot))
    }
}

pub fn maybe_forced_sysroot(lib_path: &Path, sysroot: Option<&Path>) -> Option<Box<Path>> {
    let lib_path_str = lib_path.to_string_lossy();
    let stripped = lib_path_str
        .strip_prefix('=')
        .or_else(|| lib_path_str.strip_prefix("$SYSROOT"))?;
    if let Some(sysroot) = sysroot {
        Some(Box::from(sysroot.join(stripped.trim_start_matches('/'))))
    } else {
        Some(Box::from(Path::new(stripped)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_sysroot_with_and_without_root() {
        for prefix in ["=", "$SYSROOT"] {
            for suffix in ["/usr/lib/libc.so", "usr/lib/libc.so", ""] {
                let input = format!("{prefix}{suffix}");
                assert_eq!(
                    maybe_forced_sysroot(Path::new(&input), None).as_deref(),
                    Some(Path::new(suffix)),
                );
                assert_eq!(
                    maybe_forced_sysroot(Path::new(&input), Some(Path::new("/sysroot"))),
                    Some(
                        Path::new("/sysroot")
                            .join(suffix.trim_start_matches('/'))
                            .into_boxed_path()
                    ),
                );
            }
        }
        for root in [None, Some(Path::new("/sysroot"))] {
            assert_eq!(
                maybe_forced_sysroot(Path::new("/usr/lib/libc.so"), root),
                None
            );
        }
    }
}
