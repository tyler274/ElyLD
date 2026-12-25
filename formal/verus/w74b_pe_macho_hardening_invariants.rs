// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unbounded Verus invariants for `ElyLD` Wave 74B PE/COFF bounds, Mach-O load-command/segment/fat
//! bounds, and `elyld-hardening` RELRO/CET/PAC/BTI/NX flag monotonicity (`DAB-1293`).
//!
//! Zero escapes.

use vstd::prelude::*;

verus! {

pub spec const COFF_SECTION_HEADER_SIZE: nat = 40;
pub spec const PE_IMPORT_DESCRIPTOR_SIZE: nat = 20;
pub spec const MACHO_HEADER64_SIZE: nat = 32;
pub spec const MACHO_CMD_ALIGN_U64: nat = 8;
pub spec const MACHO_MIN_LOAD_CMD_SIZE: nat = 8;
pub spec const MAX_MACHO_LOAD_COMMANDS: nat = 4096;
pub spec const MACHO_FAT_HEADER_SIZE: nat = 8;
pub spec const MACHO_FAT_ARCH_SIZE: nat = 20;
pub spec const MACHO_FAT_ARCH64_SIZE: nat = 32;

pub const FLAG_NX: u32 = 0x01u32;
pub const FLAG_RELRO_PARTIAL: u32 = 0x02u32;
pub const FLAG_RELRO_FULL: u32 = 0x04u32;
pub const FLAG_CET_IBT: u32 = 0x08u32;
pub const FLAG_CET_SHSTK: u32 = 0x10u32;
pub const FLAG_AARCH64_BTI: u32 = 0x20u32;
pub const FLAG_AARCH64_PAC: u32 = 0x40u32;
pub const KNOWN_HARDENING_MASK: u32 = 0x7Fu32;

pub open spec fn ranges_overlap(a_start: nat, a_end: nat, b_start: nat, b_end: nat) -> bool {
    a_start < b_end && b_start < a_end
}

pub open spec fn pe_header_table_end(header_size: nat, opt_size: nat, section_count: nat) -> nat {
    header_size + opt_size + section_count * COFF_SECTION_HEADER_SIZE
}

pub open spec fn pe_header_valid(
    file_len: nat,
    header_size: nat,
    opt_size: nat,
    section_count: nat,
) -> bool {
    pe_header_table_end(header_size, opt_size, section_count) <= file_len
}

pub proof fn proof_pe_header_bounds_fit_in_file(
    file_len: nat,
    header_size: nat,
    opt_size: nat,
    section_count: nat,
)
    requires
        pe_header_valid(file_len, header_size, opt_size, section_count),
    ensures
        header_size <= pe_header_table_end(header_size, opt_size, section_count),
        pe_header_table_end(header_size, opt_size, section_count) <= file_len,
{
}

pub proof fn proof_pe_raw_section_bounded(
    file_len: nat,
    ptr_to_raw: nat,
    raw_size: nat,
    is_uninit: bool,
)
    requires
        !is_uninit && raw_size > 0 ==> ptr_to_raw + raw_size <= file_len,
    ensures
        !is_uninit && raw_size > 0 ==> ptr_to_raw <= file_len && raw_size <= file_len,
{
}

pub proof fn proof_pe_range_overlap_symmetric(
    a_start: nat,
    a_end: nat,
    b_start: nat,
    b_end: nat,
)
    ensures
        ranges_overlap(a_start, a_end, b_start, b_end)
            == ranges_overlap(b_start, b_end, a_start, a_end),
{
}

pub proof fn proof_pe_disjoint_ranges_do_not_overlap(
    a_start: nat,
    a_end: nat,
    b_start: nat,
    b_end: nat,
)
    requires
        a_start <= a_end,
        b_start <= b_end,
        a_end <= b_start,
    ensures
        !ranges_overlap(a_start, a_end, b_start, b_end),
{
}

pub proof fn proof_pe_reloc_bounds_within_section(
    offset: nat,
    width: nat,
    sec_size: nat,
    sym_idx: nat,
    num_syms: nat,
)
    requires
        sym_idx < num_syms,
        offset + width <= sec_size,
    ensures
        offset <= sec_size,
        width <= sec_size,
        sym_idx + 1 <= num_syms,
{
}

pub proof fn proof_pe_data_dir_within_image(dir_rva: nat, dir_size: nat, image_size: nat)
    requires
        dir_rva + dir_size <= image_size,
    ensures
        dir_rva <= image_size,
        dir_size <= image_size,
{
}

pub proof fn proof_pe_import_table_covers_terminator(table_len: nat, entry_count: nat)
    requires
        (entry_count + 1) * PE_IMPORT_DESCRIPTOR_SIZE <= table_len,
    ensures
        table_len >= PE_IMPORT_DESCRIPTOR_SIZE,
        entry_count * PE_IMPORT_DESCRIPTOR_SIZE + PE_IMPORT_DESCRIPTOR_SIZE <= table_len,
{
}

pub open spec fn macho_cmds_valid(file_len: nat, ncmds: nat, sizeofcmds: nat) -> bool {
    ncmds <= MAX_MACHO_LOAD_COMMANDS
        && sizeofcmds % MACHO_CMD_ALIGN_U64 == 0
        && MACHO_HEADER64_SIZE + sizeofcmds <= file_len
}

pub proof fn proof_macho_load_commands_fit_and_aligned(
    file_len: nat,
    ncmds: nat,
    sizeofcmds: nat,
)
    requires
        macho_cmds_valid(file_len, ncmds, sizeofcmds),
    ensures
        ncmds <= MAX_MACHO_LOAD_COMMANDS,
        sizeofcmds % 8 == 0,
        MACHO_HEADER64_SIZE + sizeofcmds <= file_len,
        MACHO_HEADER64_SIZE <= file_len,
{
}

pub proof fn proof_macho_load_command_step_advances(cmd_off: nat, cmdsize: nat, cmds_end: nat)
    requires
        cmdsize >= MACHO_MIN_LOAD_CMD_SIZE,
        cmdsize % MACHO_CMD_ALIGN_U64 == 0,
        cmd_off + cmdsize <= cmds_end,
    ensures
        cmd_off < cmd_off + cmdsize,
        cmd_off + cmdsize <= cmds_end,
        (cmd_off + cmdsize) - cmd_off == cmdsize,
{
}

pub proof fn proof_macho_segment_vm_and_file_safe(
    vmaddr: nat,
    vmsize: nat,
    fileoff: nat,
    filesize: nat,
    file_len: nat,
)
    requires
        vmaddr + vmsize <= u64::MAX,
        filesize <= vmsize,
        filesize > 0 ==> fileoff + filesize <= file_len,
    ensures
        vmaddr <= vmaddr + vmsize,
        filesize <= vmsize,
        filesize > 0 ==> fileoff <= file_len && filesize <= file_len,
{
}

pub proof fn proof_macho_fat_header_and_slice_bounded(
    file_len: nat,
    nfat_arch: nat,
    is_64: bool,
    slice_off: nat,
    slice_size: nat,
)
    requires
        slice_size > 0,
        MACHO_FAT_HEADER_SIZE
            + nfat_arch * (if is_64 { MACHO_FAT_ARCH64_SIZE } else { MACHO_FAT_ARCH_SIZE })
            <= file_len,
        slice_off + slice_size <= file_len,
        slice_off
            >= MACHO_FAT_HEADER_SIZE
                + nfat_arch * (if is_64 { MACHO_FAT_ARCH64_SIZE } else { MACHO_FAT_ARCH_SIZE }),
    ensures
        !ranges_overlap(
            slice_off,
            slice_off + slice_size,
            0,
            MACHO_FAT_HEADER_SIZE
                + nfat_arch * (if is_64 { MACHO_FAT_ARCH64_SIZE } else { MACHO_FAT_ARCH_SIZE }),
        ),
{
}

pub open spec fn hardening_valid(flags: u32) -> bool {
    (flags & !KNOWN_HARDENING_MASK) == 0u32
        && (((flags & FLAG_RELRO_FULL) != 0u32) ==> ((flags & FLAG_RELRO_PARTIAL) != 0u32))
}

pub open spec fn canonicalize_flags_spec(flags: u32) -> u32 {
    if (flags & FLAG_RELRO_FULL) != 0u32 {
        flags | FLAG_RELRO_PARTIAL
    } else {
        flags
    }
}

pub proof fn proof_hardening_canonical_relro_invariant(raw: u32)
    requires
        (raw & !KNOWN_HARDENING_MASK) == 0u32,
    ensures
        hardening_valid(canonicalize_flags_spec(raw)),
        (raw & canonicalize_flags_spec(raw)) == raw,
{
    assert((raw & !0x7Fu32) == 0u32 ==> ((raw | 0x02u32) & !0x7Fu32) == 0u32) by (bit_vector);
    assert((raw & (raw | 0x02u32)) == raw) by (bit_vector);
    assert((raw & raw) == raw) by (bit_vector);
    assert(((raw | 0x02u32) & 0x02u32) != 0u32) by (bit_vector);
}

pub proof fn proof_hardening_monotonic_merge_preserves_bits(cur: u32, req: u32)
    requires
        (cur & !KNOWN_HARDENING_MASK) == 0u32,
        (req & !KNOWN_HARDENING_MASK) == 0u32,
    ensures
        ((canonicalize_flags_spec(cur) | canonicalize_flags_spec(req)) & cur) == cur,
        ((canonicalize_flags_spec(cur) | canonicalize_flags_spec(req)) & req) == req,
        hardening_valid(canonicalize_flags_spec(cur) | canonicalize_flags_spec(req)),
{
    let c = canonicalize_flags_spec(cur);
    let r = canonicalize_flags_spec(req);
    proof_hardening_canonical_relro_invariant(cur);
    proof_hardening_canonical_relro_invariant(req);
    assert((c & !0x7Fu32) == 0u32 && (r & !0x7Fu32) == 0u32 ==> ((c | r) & !0x7Fu32) == 0u32)
        by (bit_vector);
    assert((cur & c) == cur ==> ((c | r) & cur) == cur) by (bit_vector);
    assert((req & r) == req ==> ((c | r) & req) == req) by (bit_vector);
    assert(
        (((c & 0x04u32) != 0u32 ==> (c & 0x02u32) != 0u32)
            && ((r & 0x04u32) != 0u32 ==> (r & 0x02u32) != 0u32))
            ==> (((c | r) & 0x04u32) != 0u32 ==> ((c | r) & 0x02u32) != 0u32)
    ) by (bit_vector);
}

pub proof fn proof_hardening_transition_and_combine_fail_closed(cur: u32, next: u32, req: u32)
    requires
        hardening_valid(cur),
        hardening_valid(next),
        (cur & next) == cur,
        ((cur & next) & req) == req,
    ensures
        hardening_valid(next),
        (next & req) == req,
        ((cur & FLAG_RELRO_FULL) != 0u32) ==> ((next & FLAG_RELRO_FULL) != 0u32),
        ((cur & FLAG_NX) != 0u32) ==> ((next & FLAG_NX) != 0u32),
{
    assert((cur & next) == cur && ((cur & next) & req) == req ==> (next & req) == req)
        by (bit_vector);
    assert((cur & next) == cur && (cur & 0x04u32) != 0u32 ==> (next & 0x04u32) != 0u32)
        by (bit_vector);
    assert((cur & next) == cur && (cur & 0x01u32) != 0u32 ==> (next & 0x01u32) != 0u32)
        by (bit_vector);
}

} // verus!

fn main() {}
