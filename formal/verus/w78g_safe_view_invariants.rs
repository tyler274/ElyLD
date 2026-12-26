use vstd::prelude::*;

verus! {

spec fn byte_span_valid(total: int, offset: int, len: int) -> bool {
    offset >= 0 && len >= 0 && offset + len <= total
}

spec fn ffi_count_valid(count: int, elem_size: int, isize_max: int) -> bool {
    count >= 0 && elem_size >= 0 && (elem_size == 0 || count * elem_size <= isize_max)
}

spec fn nul_entry_match(hay: Seq<u8>, needle: Seq<u8>, idx: int) -> bool {
    0 <= idx
        && idx + needle.len() < hay.len()
        && hay[idx + needle.len()] == 0u8
        && (idx == 0 || hay[idx - 1] == 0u8)
        && hay.subrange(idx, idx + needle.len()) =~= needle
}

proof fn lemma_byte_span_end_in_bounds(total: int, offset: int, len: int)
    requires
        byte_span_valid(total, offset, len),
    ensures
        0 <= offset <= offset + len <= total,
{
}

proof fn lemma_byte_span_empty_at_end_valid(total: int)
    requires
        total >= 0,
    ensures
        byte_span_valid(total, total, 0),
{
}

proof fn lemma_byte_span_overflow_rejected(total: int, offset: int, len: int)
    requires
        offset + len > total,
    ensures
        !byte_span_valid(total, offset, len),
{
}

proof fn lemma_byte_span_subslice_compose(total: int, off1: int, len1: int, off2: int, len2: int)
    requires
        byte_span_valid(total, off1, len1),
        byte_span_valid(len1, off2, len2),
    ensures
        byte_span_valid(total, off1 + off2, len2),
{
}

proof fn lemma_ffi_negative_count_rejected(count: int, elem_size: int, isize_max: int)
    requires
        count < 0,
    ensures
        !ffi_count_valid(count, elem_size, isize_max),
{
}

proof fn lemma_ffi_zero_count_always_valid(elem_size: int, isize_max: int)
    requires
        elem_size >= 0,
        isize_max >= 0,
    ensures
        ffi_count_valid(0, elem_size, isize_max),
{
}

proof fn lemma_ffi_bytes_bounded(count: int, elem_size: int, isize_max: int)
    requires
        ffi_count_valid(count, elem_size, isize_max),
        elem_size > 0,
    ensures
        count * elem_size <= isize_max,
{
}

proof fn lemma_ffi_monotone_count(c1: int, c2: int, elem_size: int, isize_max: int)
    requires
        0 <= c1 <= c2,
        ffi_count_valid(c2, elem_size, isize_max),
    ensures
        ffi_count_valid(c1, elem_size, isize_max),
    {
        if elem_size > 0 {
            assert(c1 * elem_size <= c2 * elem_size) by (nonlinear_arith)
                requires 0 <= c1 <= c2, elem_size > 0;
        }
    }

proof fn lemma_nul_match_strictly_inside(hay: Seq<u8>, needle: Seq<u8>, idx: int)
    requires
        nul_entry_match(hay, needle, idx),
    ensures
        idx < hay.len(),
        idx + needle.len() < hay.len(),
        hay[idx + needle.len()] == 0u8,
{
}

proof fn lemma_nul_match_requires_longer_haystack(hay: Seq<u8>, needle: Seq<u8>, idx: int)
    requires
        hay.len() <= needle.len(),
    ensures
        !nul_entry_match(hay, needle, idx),
{
}

proof fn lemma_nul_match_left_boundary(hay: Seq<u8>, needle: Seq<u8>, idx: int)
    requires
        nul_entry_match(hay, needle, idx),
        idx > 0,
    ensures
        hay[idx - 1] == 0u8,
{
}

proof fn lemma_nul_match_preserves_length(hay: Seq<u8>, needle: Seq<u8>, idx: int)
    requires
        nul_entry_match(hay, needle, idx),
    ensures
        hay.subrange(idx, idx + needle.len()).len() == needle.len(),
{
}

} // verus!

fn main() {}
