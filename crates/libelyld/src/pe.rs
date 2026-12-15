use elyld_args::coff::CoffArgs;
use elyld_error::error::Result;
use elyld_fs::fs::FileSystem;

pub(crate) fn link_for_arch<'data, F: FileSystem>(
    linker: &'data crate::Linker<F>,
    args: &'data CoffArgs,
) -> Result<crate::LinkerOutput<'data>> {
    elyld_pe::link(args, linker.file_system.as_ref())?;
    Ok(crate::LinkerOutput::empty())
}
