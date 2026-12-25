//! PE32+ / COFF and UEFI linking backend for ElyLD.
//!
//! Links COFF object files (`.obj` / `.o`, standard and BigObj) and archives (`.rlib` / `.lib` /
//! `.a`) into PE32+ executables with base relocation tables (`.reloc`), supporting `lld-link`-style
//! UEFI CLI flags (`/subsystem:efi_application`, `/entry:efi_main`, `/nodefaultlib`, etc.).

#![forbid(unsafe_code)]

pub mod bounds;
pub mod input;
pub mod layout;
pub mod pe_writer;
pub mod reloc;
pub mod resolve;

use elyld_args::coff::CoffArgs;
use elyld_error::error::Result;
use elyld_fs::fs::FileSystem;

/// Links COFF objects and archives described by `args` into a PE32+ image written through
/// `file_system`.
pub fn link<F: FileSystem>(args: &CoffArgs, file_system: &F) -> Result {
    let _span = tracing::info_span!("PE link").entered();
    let image = link_to_bytes(args, file_system)?;
    pe_writer::write_output(args, file_system, &image)
}

/// Links COFF objects and archives described by `args` and returns the complete PE32+ image bytes.
pub fn link_to_bytes<F: FileSystem>(args: &CoffArgs, file_system: &F) -> Result<Vec<u8>> {
    let loaded = input::load_inputs(args, file_system)?;
    let resolved = resolve::resolve_inputs(args, loaded)?;
    let laid_out = layout::layout_image(args, &resolved)?;
    let relocated = reloc::apply_relocations(args, &resolved, laid_out)?;
    pe_writer::emit_pe32_plus(args, &resolved, &relocated)
}
