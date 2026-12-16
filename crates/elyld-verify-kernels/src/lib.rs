//! Pure, zero-dependency linker algorithmic kernels verified with Kani bounded
//! model checking (Layer 1 of ElyLD's formal verification architecture).
//!
//! Every kernel in this crate is imported and called directly by ElyLD's
//! production crates (`elyld-layout`, `elyld-elf`, `linker-utils`) so Kani
//! verifies the exact production logic rather than a disconnected model.

#![forbid(unsafe_code)]

pub mod copy_reloc;
pub mod gnu_hash;
pub mod interleave;
pub mod layout_math;
pub mod reloc_range;
pub mod relr;
pub mod segments;
pub mod symbol_select;
pub mod textrel;
pub mod tls;
