#[allow(unused_imports)]
use crate::types::ElfClass;
use elyld_error::error::Result;
pub(crate) use elyld_verify_kernels::relr::RelrEntryEncoding;
use std::marker::PhantomData;

pub(crate) const fn relr_bitmap_slots<C: ElfClass>() -> u64 {
    elyld_verify_kernels::relr::relr_bitmap_slots(C::RELR_ENTRY_SIZE)
}

enum RelrEncoderInner {
    Elf32(elyld_verify_kernels::relr::RelrEncoder<4>),
    Elf64(elyld_verify_kernels::relr::RelrEncoder<8>),
}

/// RELR bitmap packing state used for both allocation and the actual writing of relocations
/// to the output stream. Delegates directly to `elyld_verify_kernels::relr::RelrEncoder`.
pub(crate) struct RelrEncoder<C: ElfClass> {
    inner: RelrEncoderInner,
    class: PhantomData<C>,
}

impl<C: ElfClass> Default for RelrEncoder<C> {
    fn default() -> Self {
        let inner = if C::RELR_ENTRY_SIZE == 4 {
            RelrEncoderInner::Elf32(elyld_verify_kernels::relr::RelrEncoder::new())
        } else {
            debug_assert_eq!(C::RELR_ENTRY_SIZE, 8);
            RelrEncoderInner::Elf64(elyld_verify_kernels::relr::RelrEncoder::new())
        };
        Self {
            inner,
            class: PhantomData,
        }
    }
}

impl<C: ElfClass> RelrEncoder<C> {
    pub(crate) fn encode(
        &mut self,
        address: u64,
        encode_fn: impl FnMut(u64, RelrEntryEncoding) -> Result,
    ) -> Result {
        match &mut self.inner {
            RelrEncoderInner::Elf32(enc) => enc.encode(address, encode_fn),
            RelrEncoderInner::Elf64(enc) => enc.encode(address, encode_fn),
        }
    }
}
