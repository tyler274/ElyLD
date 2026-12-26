//! Audited safe-over-unsafe byte-view, C-string, and FFI slice adapters for `elyld-elf`.
//!
//! Centralizes null, non-negative count, alignment, and overflow checks at ELF writer and
//! linker-plugin FFI boundaries so callers operate on validated Rust slices.

use core::ffi::CStr;

/// Searches a slice of NUL-terminated byte strings for an exact match to `needle`.
///
/// Pure safe: checks bounds without pointer arithmetic or integer wraparound. Returns the
/// starting byte offset of the first matching entry (preceded by start-of-slice or `0` and
/// terminated by `0`).
#[must_use]
pub fn find_nul_terminated_slice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if haystack.len() <= n {
        return None;
    }
    let limit = haystack.len() - n;
    let mut i = 0usize;
    while i < limit {
        if haystack[i + n] == 0 && &haystack[i..i + n] == needle && (i == 0 || haystack[i - 1] == 0)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Converts a signed FFI element count to `usize` if non-negative and within `isize::MAX /
/// elem_size`.
#[must_use]
pub fn checked_ffi_count(count: i32, elem_size: usize) -> Option<usize> {
    if count < 0 {
        return None;
    }
    let len = usize::try_from(count).ok()?;
    if elem_size == 0 {
        return Some(len);
    }
    let bytes = len.checked_mul(elem_size)?;
    if bytes > isize::MAX as usize {
        return None;
    }
    Some(len)
}

/// Validates a `(offset, len)` byte subrange against `total_len` without overflow.
#[must_use]
pub const fn checked_byte_span(
    total_len: usize,
    offset: usize,
    len: usize,
) -> Option<(usize, usize)> {
    let Some(end) = offset.checked_add(len) else {
        return None;
    };
    if end <= total_len {
        Some((offset, end))
    } else {
        None
    }
}

/// Converts a possibly-null C string pointer to `&'a [u8]` (without trailing NUL).
///
/// # Safety
/// When `ptr` is non-null, it must point to a valid, NUL-terminated byte array that remains
/// alive and immutable for `'a`.
#[cfg_attr(not(all(feature = "plugins", unix)), allow(dead_code))]
pub unsafe fn cstr_bytes_opt<'a>(ptr: *const core::ffi::c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees non-null `ptr` references a valid NUL-terminated string for `'a`.
    Some(unsafe { CStr::from_ptr(ptr) }.to_bytes())
}

/// Converts a possibly-null C string pointer to `&'a CStr`.
///
/// # Safety
/// When `ptr` is non-null, it must point to a valid, NUL-terminated byte array that remains
/// alive and immutable for `'a`.
#[cfg_attr(not(all(feature = "plugins", unix)), allow(dead_code))]
pub unsafe fn cstr_opt<'a>(ptr: *const core::ffi::c_char) -> Option<&'a CStr> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees non-null `ptr` references a valid NUL-terminated string for `'a`.
    Some(unsafe { CStr::from_ptr(ptr) })
}

/// Builds a shared slice from an FFI `(ptr, signed_len)` pair after rejecting negative counts,
/// byte-length overflow, null pointers (for non-empty slices), and misaligned non-null pointers.
///
/// # Safety
/// When `signed_len > 0`, `ptr` must be valid for reads of `signed_len` initialized `T` values
/// and remain immutable for `'a`.
#[cfg_attr(not(all(feature = "plugins", unix)), allow(dead_code))]
pub unsafe fn ffi_slice_from_signed<'a, T>(ptr: *const T, signed_len: i32) -> Option<&'a [T]> {
    let len = checked_ffi_count(signed_len, core::mem::size_of::<T>())?;
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    // SAFETY: `len` fits in `isize::MAX` bytes, and `ptr` is non-null, aligned, and caller-valid.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_nul_terminated_matches_whole_entries_only() {
        let table = b"\0foo\0foobar\0bar\0";
        assert_eq!(find_nul_terminated_slice(table, b"foo"), Some(1));
        assert_eq!(find_nul_terminated_slice(table, b"foobar"), Some(5));
        assert_eq!(find_nul_terminated_slice(table, b"bar"), Some(12));
        assert_eq!(find_nul_terminated_slice(table, b"oob"), None);
        assert_eq!(find_nul_terminated_slice(table, b"ar"), None);
        assert_eq!(find_nul_terminated_slice(b"abc", b"abcd"), None);
        assert_eq!(find_nul_terminated_slice(b"", b"a"), None);
        assert_eq!(find_nul_terminated_slice(b"a\0", b"a"), Some(0));
    }

    #[test]
    fn checked_ffi_count_rejects_negative_and_overflow() {
        assert_eq!(checked_ffi_count(-1, 8), None);
        assert_eq!(checked_ffi_count(i32::MIN, 1), None);
        assert_eq!(checked_ffi_count(0, 8), Some(0));
        assert_eq!(checked_ffi_count(4, 16), Some(4));
        assert_eq!(checked_ffi_count(1, usize::MAX), None);
    }

    #[test]
    fn checked_byte_span_rejects_oob_and_wrap() {
        assert_eq!(checked_byte_span(64, 16, 48), Some((16, 64)));
        assert_eq!(checked_byte_span(64, 16, 49), None);
        assert_eq!(checked_byte_span(64, usize::MAX, 1), None);
    }

    #[test]
    fn ffi_wrappers_reject_null_and_negative_len() {
        let empty = [0u32; 2];
        // SAFETY: Valid empty slice check and null rejection.
        unsafe {
            assert_eq!(cstr_bytes_opt(core::ptr::null()), None);
            assert_eq!(cstr_opt(core::ptr::null()), None);
            assert_eq!(ffi_slice_from_signed(core::ptr::null::<u32>(), 1), None);
            assert_eq!(
                ffi_slice_from_signed(core::ptr::null::<u32>(), 0),
                Some(&[][..])
            );
            assert_eq!(ffi_slice_from_signed(empty.as_ptr(), -3), None);
            assert_eq!(ffi_slice_from_signed(empty.as_ptr(), 2), Some(&empty[..]));
        }
    }

    #[test]
    fn cstr_wrapper_reads_valid_nul_terminated_bytes() {
        let c = b"elyld\0";
        // SAFETY: Static NUL-terminated ASCII bytes.
        let bytes = unsafe { cstr_bytes_opt(c.as_ptr().cast()) };
        assert_eq!(bytes, Some(&b"elyld"[..]));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_checked_ffi_count_non_negative_and_bounded() {
        let count: i32 = kani::any();
        let elem_size: usize = kani::any();
        if let Some(len) = checked_ffi_count(count, elem_size) {
            assert!(count >= 0);
            assert_eq!(len, count as usize);
            if elem_size > 0 {
                assert!(len.checked_mul(elem_size).unwrap() <= isize::MAX as usize);
            }
        }
    }

    #[kani::proof]
    fn kani_checked_byte_span_in_bounds() {
        let total: usize = kani::any();
        let offset: usize = kani::any();
        let len: usize = kani::any();
        if let Some((s, e)) = checked_byte_span(total, offset, len) {
            assert_eq!(s, offset);
            assert!(s <= e);
            assert!(e <= total);
            assert_eq!(e - s, len);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_find_nul_terminated_bounded_4() {
        let hay: [u8; 4] = kani::any();
        let needle: [u8; 2] = kani::any();
        if let Some(idx) = find_nul_terminated_slice(&hay, &needle) {
            assert!(idx + 2 < hay.len());
            assert_eq!(hay[idx + 2], 0);
            assert_eq!(&hay[idx..idx + 2], &needle);
            assert!(idx == 0 || hay[idx - 1] == 0);
        }
    }
}
