//! Bounded Kani formal verification harnesses and matching host unit test twins for PE32+
//! header bounds, `W^X` invariants, base relocation framing, and PE checksum properties.

#[cfg(kani)]
mod kani_proofs {
    use crate::layout::{
        FILE_ALIGNMENT, SECTION_ALIGNMENT, check_section_characteristics, checked_align_up_u32,
        has_wx_violation, is_aligned_u32, is_readonly_metadata_section,
    };
    use crate::pe_writer::{
        DllCharacteristicsConfig, SectionLayoutMeta, compute_dll_characteristics,
        compute_pe_checksum, plan_pe_headers,
    };
    use crate::reloc::{BaseReloc, BaseRelocKind, encode_base_relocations};
    use object::pe;

    #[kani::proof]
    fn kani_checked_align_up_u32_sound_and_idempotent() {
        let val: u32 = kani::any();
        let shift: u32 = kani::any();
        kani::assume(shift <= 16);
        let align = 1u32 << shift;
        let mask = align - 1;

        match checked_align_up_u32(val, align) {
            Some(aligned) => {
                assert!(val <= u32::MAX - mask);
                assert!(aligned >= val);
                assert!(aligned - val < align);
                assert!(is_aligned_u32(aligned, align));
                assert_eq!(checked_align_up_u32(aligned, align), Some(aligned));
            }
            None => {
                assert!(val > u32::MAX - mask);
            }
        }
    }

    #[kani::proof]
    fn kani_wx_violation_and_readonly_metadata_invariants() {
        let chars: u32 = kani::any();
        let writable = (chars & pe::IMAGE_SCN_MEM_WRITE.0) != 0;
        let executable = (chars & pe::IMAGE_SCN_MEM_EXECUTE.0) != 0;
        assert_eq!(has_wx_violation(chars), writable && executable);

        let names = [
            ".text", ".rdata", ".data", ".bss", ".sbat", ".osrel", ".cmdline", ".uname", ".reloc",
        ];
        let name_idx: usize = kani::any();
        kani::assume(name_idx < names.len());
        let name = names[name_idx];

        let res = check_section_characteristics(name, chars);
        if res.is_ok() {
            assert!(!(writable && executable));
            if is_readonly_metadata_section(name) {
                assert!(!writable && !executable);
            }
        } else {
            assert!(
                (writable && executable)
                    || (is_readonly_metadata_section(name) && (writable || executable))
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_pe_header_and_section_plan_bounds() {
        let count: usize = kani::any();
        kani::assume((1..=3).contains(&count));

        let mut secs = [SectionLayoutMeta {
            rva: 0,
            virtual_size: 0,
            raw_data_size: 0,
            characteristics: 0,
        }; 3];

        let mut i = 0;
        while i < count {
            secs[i] = SectionLayoutMeta {
                rva: kani::any(),
                virtual_size: kani::any(),
                raw_data_size: kani::any(),
                characteristics: kani::any(),
            };
            i += 1;
        }

        let entry_rva: u32 = kani::any();
        let has_reloc: bool = kani::any();
        let base_reloc_dir = if has_reloc {
            Some((kani::any(), kani::any()))
        } else {
            None
        };
        let mut raw_offsets = [0u32; 3];

        if let Ok(plan) = plan_pe_headers(
            &secs[..count],
            entry_rva,
            base_reloc_dir,
            None,
            &mut raw_offsets[..count],
        ) {
            assert_eq!(usize::from(plan.num_sections), count);
            assert!(plan.size_of_headers <= SECTION_ALIGNMENT);
            assert!(is_aligned_u32(plan.size_of_headers, FILE_ALIGNMENT));
            assert!(is_aligned_u32(plan.size_of_image, SECTION_ALIGNMENT));
            assert!(is_aligned_u32(plan.total_file_size, FILE_ALIGNMENT));
            assert_eq!(plan.total_file_size & 7, 0);
            assert!(entry_rva >= SECTION_ALIGNMENT && entry_rva < plan.size_of_image);

            let mut prev_rva_end = SECTION_ALIGNMENT;
            let mut prev_file_end = plan.size_of_headers;
            let mut found_entry = false;

            let mut j = 0;
            while j < count {
                let s = secs[j];
                // Strict W^X on every emitted section.
                assert!(!has_wx_violation(s.characteristics));
                // Page alignment and strict non-overlap.
                assert!(is_aligned_u32(s.rva, SECTION_ALIGNMENT));
                assert!(s.rva >= prev_rva_end);
                let rva_end = s.rva + s.virtual_size;
                assert!(rva_end <= plan.size_of_image);
                prev_rva_end = checked_align_up_u32(rva_end, SECTION_ALIGNMENT).unwrap();

                if (s.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0) != 0
                    && entry_rva >= s.rva
                    && entry_rva < rva_end
                {
                    found_entry = true;
                }

                if s.raw_data_size > 0 {
                    assert!(is_aligned_u32(s.raw_data_size, FILE_ALIGNMENT));
                    assert!(is_aligned_u32(raw_offsets[j], FILE_ALIGNMENT));
                    assert!(raw_offsets[j] >= prev_file_end);
                    prev_file_end = raw_offsets[j] + s.raw_data_size;
                    assert!(prev_file_end <= plan.total_file_size);
                } else {
                    assert_eq!(raw_offsets[j], 0);
                }
                j += 1;
            }
            assert!(found_entry);
            assert_eq!(prev_file_end, plan.total_file_size);

            if let Some((rva, size)) = base_reloc_dir {
                assert!(rva >= SECTION_ALIGNMENT);
                assert!(rva + size <= plan.size_of_image);
            }
        }
    }

    #[kani::proof]
    fn kani_dll_characteristics_nx_and_fixed_invariants() {
        let fixed: bool = kani::any();
        let dynamic_base: bool = kani::any();
        let high_entropy_va: bool = kani::any();
        let nxcompat: bool = kani::any();

        let dc = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed,
            dynamic_base,
            high_entropy_va,
            nxcompat,
        });
        assert_eq!(
            (dc & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0) != 0,
            nxcompat
        );
        if fixed {
            assert_eq!(dc & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0, 0);
            assert_eq!(dc & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0, 0);
        } else {
            assert_eq!(
                (dc & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0) != 0,
                dynamic_base
            );
            assert_eq!(
                (dc & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0) != 0,
                high_entropy_va
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_base_reloc_block_framing_and_4byte_alignment() {
        let mut relocs = [BaseReloc {
            rva: 0,
            kind: BaseRelocKind::Dir64,
        }; 2];
        let mut i = 0;
        while i < 2 {
            let is_dir64: bool = kani::any();
            let page: u32 = kani::any();
            kani::assume((1..=3).contains(&page));
            let off: u32 = kani::any();
            kani::assume(off < 0x1000);
            relocs[i] = BaseReloc {
                rva: (page << 12) | off,
                kind: if is_dir64 {
                    BaseRelocKind::Dir64
                } else {
                    BaseRelocKind::HighLow
                },
            };
            i += 1;
        }

        let encoded = encode_base_relocations(&mut relocs);
        assert!(!encoded.is_empty());
        assert_eq!(encoded.len() & 3, 0);

        let mut pos = 0usize;
        let mut prev_page: u32 = 0;
        while pos < encoded.len() {
            assert!(pos + 8 <= encoded.len());
            let page_rva = u32::from_le_bytes([
                encoded[pos],
                encoded[pos + 1],
                encoded[pos + 2],
                encoded[pos + 3],
            ]);
            let block_size = u32::from_le_bytes([
                encoded[pos + 4],
                encoded[pos + 5],
                encoded[pos + 6],
                encoded[pos + 7],
            ]);
            assert_eq!(page_rva & 0xFFF, 0);
            assert!(page_rva > prev_page);
            assert!(block_size >= 8);
            assert_eq!(block_size & 3, 0);
            let next_pos = pos + block_size as usize;
            assert!(next_pos <= encoded.len());

            let mut epos = pos + 8;
            while epos < next_pos {
                let word = u16::from_le_bytes([encoded[epos], encoded[epos + 1]]);
                let typ = word >> 12;
                assert!(
                    typ == pe::IMAGE_REL_BASED_ABSOLUTE.0
                        || typ == pe::IMAGE_REL_BASED_HIGHLOW.0
                        || typ == pe::IMAGE_REL_BASED_DIR64.0
                );
                epos += 2;
            }
            prev_page = page_rva;
            pos = next_pos;
        }
        assert_eq!(pos, encoded.len());
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_pe_checksum_ignores_checksum_field_and_is_deterministic() {
        let mut buf1: [u8; 8] = kani::any();
        let mut buf2 = buf1;
        buf2[4] = kani::any();
        buf2[5] = kani::any();
        buf2[6] = kani::any();
        buf2[7] = kani::any();

        let c1 = compute_pe_checksum(&buf1, 4);
        let c2 = compute_pe_checksum(&buf2, 4);
        assert_eq!(c1, c2);
        assert_eq!(c1, compute_pe_checksum(&buf1, 4));
    }
}

#[cfg(test)]
mod tests {
    use crate::layout::{
        FILE_ALIGNMENT, SECTION_ALIGNMENT, checked_align_up_u32, has_wx_violation, is_aligned_u32,
        validate_section_characteristics,
    };
    use crate::pe_writer::{
        DllCharacteristicsConfig, PePlanError, SectionLayoutMeta, compute_dll_characteristics,
        compute_pe_checksum, plan_pe_headers,
    };
    use crate::reloc::{BaseReloc, BaseRelocKind, encode_base_relocations};
    use object::pe;

    #[test]
    fn checked_align_up_detects_overflow_and_non_power_of_two() {
        assert_eq!(checked_align_up_u32(0, 0x1000), Some(0));
        assert_eq!(checked_align_up_u32(1, 0x1000), Some(0x1000));
        assert_eq!(checked_align_up_u32(0x1000, 0x1000), Some(0x1000));
        assert_eq!(checked_align_up_u32(u32::MAX, 0x1000), None);
        assert_eq!(checked_align_up_u32(u32::MAX - 0xFFE, 0x1000), None);
        assert_eq!(
            checked_align_up_u32(u32::MAX - 0xFFF, 0x1000),
            Some(0xFFFF_F000)
        );
        assert_eq!(checked_align_up_u32(10, 0), None);
        assert_eq!(checked_align_up_u32(10, 3), None);
    }

    #[test]
    fn wx_and_readonly_metadata_invariants_reject_bad_flags() {
        let rx = pe::IMAGE_SCN_CNT_CODE.0 | pe::IMAGE_SCN_MEM_READ.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;
        let ro = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 | pe::IMAGE_SCN_MEM_READ.0;
        let rw = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
            | pe::IMAGE_SCN_MEM_READ.0
            | pe::IMAGE_SCN_MEM_WRITE.0;
        let rwx = rx | pe::IMAGE_SCN_MEM_WRITE.0;

        assert!(!has_wx_violation(rx));
        assert!(!has_wx_violation(ro));
        assert!(!has_wx_violation(rw));
        assert!(has_wx_violation(rwx));

        assert!(validate_section_characteristics(".text", rx).is_ok());
        assert!(validate_section_characteristics(".rdata", ro).is_ok());
        assert!(validate_section_characteristics(".data", rw).is_ok());
        assert!(validate_section_characteristics(".text", rwx).is_err());

        for meta in [".sbat", ".osrel", ".cmdline", ".uname", ".reloc"] {
            assert!(validate_section_characteristics(meta, ro).is_ok());
            assert!(validate_section_characteristics(meta, rw).is_err());
            assert!(validate_section_characteristics(meta, rx).is_err());
            assert!(validate_section_characteristics(meta, rwx).is_err());
        }
    }

    #[test]
    fn plan_pe_headers_enforces_wx_alignment_and_entry_bounds() {
        let rx = pe::IMAGE_SCN_CNT_CODE.0 | pe::IMAGE_SCN_MEM_READ.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;
        let ro = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 | pe::IMAGE_SCN_MEM_READ.0;
        let rwx = rx | pe::IMAGE_SCN_MEM_WRITE.0;

        let valid = [
            SectionLayoutMeta {
                rva: 0x1000,
                virtual_size: 0x120,
                raw_data_size: 0x200,
                characteristics: rx,
            },
            SectionLayoutMeta {
                rva: 0x2000,
                virtual_size: 0x200,
                raw_data_size: 0x200,
                characteristics: ro,
            },
        ];
        let mut raw_offs = [0u32; 2];
        let plan = plan_pe_headers(&valid, 0x1000, Some((0x2000, 0x200)), None, &mut raw_offs)
            .expect("valid plan");
        assert!(is_aligned_u32(plan.size_of_headers, FILE_ALIGNMENT));
        assert!(plan.size_of_headers <= SECTION_ALIGNMENT);
        assert_eq!(plan.size_of_image, 0x3000);
        assert_eq!(raw_offs, [0x200, 0x400]);
        assert_eq!(plan.total_file_size, 0x600);

        // Reject W|X section.
        let mut bad_wx = valid;
        bad_wx[0].characteristics = rwx;
        assert_eq!(
            plan_pe_headers(&bad_wx, 0x1000, None, None, &mut raw_offs),
            Err(PePlanError::WxViolation(0))
        );

        // Reject entry point pointing into non-executable `.rdata`.
        assert_eq!(
            plan_pe_headers(&valid, 0x2000, None, None, &mut raw_offs),
            Err(PePlanError::InvalidEntryPoint)
        );

        // Reject overlapping section RVAs.
        let mut overlap = valid;
        overlap[1].rva = 0x1000;
        assert_eq!(
            plan_pe_headers(&overlap, 0x1000, None, None, &mut raw_offs),
            Err(PePlanError::SectionRvaOverlap(1))
        );

        // Reject out-of-bounds base reloc directory.
        assert_eq!(
            plan_pe_headers(&valid, 0x1000, Some((0x2F00, 0x200)), None, &mut raw_offs),
            Err(PePlanError::InvalidDataDirectory)
        );
    }

    #[test]
    fn dll_characteristics_and_checksum_and_reloc_dedup_invariants() {
        let normal = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed: false,
            dynamic_base: true,
            high_entropy_va: true,
            nxcompat: true,
        });
        assert_eq!(
            normal,
            pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0
                | pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0
                | pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0
        );
        let fixed = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed: true,
            dynamic_base: true,
            high_entropy_va: true,
            nxcompat: true,
        });
        assert_eq!(fixed, pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0);

        let mut buf1 = [0x11u8, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];
        let buf2 = [0x11u8, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(compute_pe_checksum(&buf1, 4), compute_pe_checksum(&buf2, 4));
        buf1[4] = 0xFF;
        assert_eq!(compute_pe_checksum(&buf1, 4), compute_pe_checksum(&buf2, 4));

        // Duplicate identical base relocs must deduplicate cleanly.
        let mut dup_relocs = [
            BaseReloc {
                rva: 0x2010,
                kind: BaseRelocKind::Dir64,
            },
            BaseReloc {
                rva: 0x2010,
                kind: BaseRelocKind::Dir64,
            },
        ];
        let encoded = encode_base_relocations(&mut dup_relocs);
        assert_eq!(encoded.len(), 12); // 8B header + 1 entry + 2B pad
    }
}
