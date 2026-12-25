use vstd::prelude::*;

verus! {

spec const MAX_DECOMPRESSED_SECTION_BYTES: u64 = 1073741824;
spec const MAX_VERDEF_ENTRIES: u32 = 65536;
spec const MAX_EXPR_DEPTH: usize = 128;
spec const MAX_GROUP_DEPTH: usize = 64;
spec const MAX_INCLUDE_DEPTH: usize = 64;

spec fn checked_decompressed_ok(raw_len: u64) -> bool {
    raw_len <= MAX_DECOMPRESSED_SECTION_BYTES
}

spec fn checked_verdef_ok(verdefnum: u32) -> bool {
    verdefnum <= MAX_VERDEF_ENTRIES
}

spec fn checked_depth_enter_ok(cur: usize, limit: usize) -> bool {
    cur < limit
}

spec fn checked_suffix_mul_ok(base: u64, factor: u64) -> bool {
    factor > 0 && base <= u64::MAX / factor
}

proof fn lemma_depth_guard_preserves_bound(cur: usize, limit: usize)
    requires
        checked_depth_enter_ok(cur, limit),
    ensures
        cur + 1 <= limit,
{
}

proof fn lemma_suffix_mul_no_overflow(base: u64, factor: u64)
    requires
        checked_suffix_mul_ok(base, factor),
    ensures
        base * factor <= u64::MAX,
{
    assert(base * factor <= u64::MAX) by (nonlinear_arith)
        requires
            factor > 0,
            base <= u64::MAX / factor;
}

proof fn lemma_non_vacuity()
    ensures
        checked_decompressed_ok(0),
        checked_decompressed_ok(MAX_DECOMPRESSED_SECTION_BYTES),
        !checked_decompressed_ok((MAX_DECOMPRESSED_SECTION_BYTES + 1) as u64),
        checked_verdef_ok(0),
        checked_verdef_ok(MAX_VERDEF_ENTRIES),
        !checked_verdef_ok((MAX_VERDEF_ENTRIES + 1) as u32),
        checked_depth_enter_ok(0, MAX_EXPR_DEPTH),
        !checked_depth_enter_ok(MAX_EXPR_DEPTH, MAX_EXPR_DEPTH),
        checked_depth_enter_ok(0, MAX_GROUP_DEPTH),
        !checked_depth_enter_ok(MAX_GROUP_DEPTH, MAX_GROUP_DEPTH),
        checked_depth_enter_ok(0, MAX_INCLUDE_DEPTH),
        !checked_depth_enter_ok(MAX_INCLUDE_DEPTH, MAX_INCLUDE_DEPTH),
        checked_suffix_mul_ok(4, 1024),
        !checked_suffix_mul_ok(0x4000_0000_0000_0000u64, 1024),
{
    assert(!checked_suffix_mul_ok(0x4000_0000_0000_0000u64, 1024)) by (compute);
}

} // verus!

fn main() {}
