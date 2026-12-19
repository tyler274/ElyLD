use super::{LE, MachOLayout, take_mut};
use crate::{
    CHAINED_FIXUP_PAGE_START_SIZE, CS_BLOB_HEADERS_SIZE, CS_BLOCK_SIZE, CS_BLOCK_SIZE_EXP,
    CS_CODE_DIRECTORY_SIZE, CS_HASH_SIZE, CS_HEADERS_SIZE, ChainedFixupsHeader,
    ChainedStartsInSegment, MACHO_START_MEM_ADDRESS, MAX_SEGMENT_COUNT, SegmentName, UuidCommand,
    code_signature_identifier, code_signature_padded_identifier_size, output_section_id,
};
use elyld_error::error::{Context, Result};
use elyld_error::{bail, ensure, error};
use elyld_fs::fs::OutputFileData;
use elyld_layout::file_writer::{SizedOutput, split_output_into_sections};
use elyld_layout::{FileLayout, SegmentLayout, verbose_timing_phase};
use elyld_util::alignment::MACHO_PAGE_ALIGNMENT;
use object::macho::{
    self, CS_ADHOC, CS_EXECSEG_MAIN_BINARY, CS_HASHTYPE_SHA256, CS_LINKER_SIGNED,
    CS_SUPPORTSEXECSEG, CSSLOT_CODEDIRECTORY, DYLD_CHAINED_IMPORT, DYLD_CHAINED_IMPORT_ADDEND,
    DYLD_CHAINED_PTR_64_OFFSET,
    LC_UUID, LoadCommand,
};
use object::write::macho::{CodeDirectory, CodeSignatureEncoder};
use object::{Endianness, U16, U32, from_bytes_mut, slice_from_bytes_mut};
use rayon::iter::{IndexedParallelIterator, ParallelIterator};
use rayon::slice::{ParallelSlice, ParallelSliceMut};
use sha2::{Digest, Sha256};
use std::mem::offset_of;
use zerocopy::FromZeros;

pub(crate) fn write_chained_fixup_table(
    layout: &MachOLayout,
    chained_fixup_table: &mut [u8],
) -> Result {
    let symbols = &layout.format_specific.imported_symbols;
    let imports_with_addend = &layout.format_specific.imports_with_addend;
    let active_segments = &layout.segment_layouts.segments;

    // The __PAGEZERO segment needs to be added manually.
    let segment_count = active_segments.len() + 1;
    ensure!(
        segment_count <= MAX_SEGMENT_COUNT,
        "unexpected number of active segments"
    );
    let starts_in_image_len = size_of::<u32>() * (segment_count + 1);
    let starts_in_segment_len =
        size_of::<ChainedStartsInSegment>() + CHAINED_FIXUP_PAGE_START_SIZE as usize;
    let imports_count = symbols.len() + imports_with_addend.len();
    // DYLD_CHAINED_IMPORT_ADDEND entries have an extra i32 for the addend.
    let (imports_format, words_per_import) = if imports_with_addend.is_empty() {
        (DYLD_CHAINED_IMPORT, 1)
    } else {
        (DYLD_CHAINED_IMPORT_ADDEND, 2)
    };
    let import_words = imports_count * words_per_import;
    let starts_offset = size_of::<ChainedFixupsHeader>();

    let (header, rest) = from_bytes_mut::<ChainedFixupsHeader>(chained_fixup_table)
        .map_err(|_| error!("Invalid chained fixups header allocation"))?;
    let (starts_in_image, mut rest) =
        slice_from_bytes_mut::<U32<Endianness>>(rest, segment_count + 1)
            .map_err(|_| error!("Invalid chained fixups starts allocation"))?;

    // 1) fill up ChainedFixupsHeader. `imports_offset` and `symbols_offset` are written later once
    //    we know how many DyldChainedStartsInSegment entries have been emitted
    header.fixups_version.set(LE, 0);
    header.starts_offset.set(LE, starts_offset as u32);
    header.imports_count.set(LE, imports_count as u32);
    header.imports_format.set(LE, imports_format);
    header.symbols_format.set(LE, 0);

    // 2) fill up dyld_chained_starts_in_image, which is `seg_count` (u32) followed by
    //    `seg_info_offset` ([u32; seg_count])
    starts_in_image[0].set(LE, segment_count as u32);
    starts_in_image[1..].fill(U32::new(LE, 0));

    // 3) fill up DyldChainedStartsInSegment entries
    let mut starts_in_segment_offset = starts_in_image_len;

    for (i, segment) in active_segments.iter().enumerate() {
        let segment_addresses =
            segment.sizes.mem_offset..segment.sizes.mem_offset + segment.sizes.mem_size;

        // TODO: For now, find the first fixup in a page for each segment. Once we support multiple
        // pages, we should reimplement this so that we have a linear scan through fixups instead.
        let Some(fixup) = layout
            .format_specific
            .fixups
            .iter()
            .find(|fixup| segment_addresses.contains(&fixup.fixup_address))
        else {
            continue;
        };

        // Accounts for both seg_count and __PAGEZERO.
        starts_in_image[i + 2].set(LE, u32::try_from(starts_in_segment_offset)?);
        let starts_in_segment = take_mut::<ChainedStartsInSegment>(&mut rest)?;
        let page_starts = take_mut::<U16<Endianness>>(&mut rest)?;

        starts_in_segment.size.set(LE, starts_in_segment_len as u32);
        starts_in_segment
            .page_size
            .set(LE, MACHO_PAGE_ALIGNMENT.value() as u16);
        starts_in_segment
            .pointer_format
            .set(LE, DYLD_CHAINED_PTR_64_OFFSET);
        starts_in_segment
            .segment_offset
            .set(LE, segment.sizes.mem_offset - MACHO_START_MEM_ADDRESS);
        starts_in_segment.max_valid_pointer.set(LE, 0);
        // TODO:
        starts_in_segment.page_count.set(LE, 1);
        page_starts.set(
            LE,
            u16::try_from(
                (fixup.fixup_address - segment.sizes.mem_offset) % MACHO_PAGE_ALIGNMENT.value(),
            )?,
        );

        starts_in_segment_offset += starts_in_segment_len;
    }

    let imports_offset = starts_offset + starts_in_segment_offset;
    let symbols_offset = imports_offset + size_of::<u32>() * import_words;
    header.imports_offset.set(LE, imports_offset as u32);
    header.symbols_offset.set(LE, symbols_offset as u32);

    let (imports, string_pool) = slice_from_bytes_mut::<U32<Endianness>>(rest, import_words)
        .map_err(|_| error!("Invalid chained fixups imports allocation"))?;

    // 4) fill up all imported symbols chunked by the pages
    // TODO: support more pages
    assert!(symbols.len() < MACHO_PAGE_ALIGNMENT.value() as usize / size_of::<u32>());

    let sorted_symbols = &layout.format_specific.imported_symbols;
    let mut symbol_offsets = Vec::with_capacity(sorted_symbols.len());
    let mut str_offset = 0;
    for imported_symbol in sorted_symbols {
        let symbol_name = layout
            .symbol_db
            .symbol_name(imported_symbol.symbol_id)
            .unwrap()
            .bytes();
        string_pool[str_offset..str_offset + symbol_name.len()].copy_from_slice(symbol_name);
        string_pool[str_offset + symbol_name.len()] = b'\0';
        symbol_offsets.push(str_offset);
        str_offset += symbol_name.len() + 1;
    }

    // Emit `dyld_chained_import` that is built by 3 pieces:
    // lib_ordinal: 8
    // weak_import: 1
    // name_offset: 23
    for (i, imported_symbol) in sorted_symbols.iter().enumerate() {
        let file_id = layout
            .symbol_db
            .file_id_for_symbol(imported_symbol.symbol_id);

        let dynamic = match layout.file_layout(file_id) {
            FileLayout::StubLibrary(file) => &file.format_specific,
            FileLayout::Dynamic(file) => &file.format_specific,
            _ => {
                bail!("Internal error: Internal symbol refers to non-stub library");
            }
        };

        let lib_ordinal = dynamic.ordinal.get();

        // TODO: support weak import handling

        let import = &mut imports[i * words_per_import..][..words_per_import];
        import.fill(U32::new(LE, 0));
        import[0].set(
            LE,
            u32::from(lib_ordinal) | ((symbol_offsets[i] as u32) << 9),
        );
    }

    // Emit an extra `dyld_chained_import_addend` for each large addend. The library ordinal and
    // name are the same as for the symbol's import without an addend.
    for (i, import) in imports_with_addend.iter().enumerate() {
        let symbol_index = sorted_symbols
            .iter()
            .position(|symbol| symbol.symbol_id == import.symbol_id)
            .context("Missing import for symbol with bind addend")?;
        let symbol_import = imports[symbol_index * words_per_import];
        let word_index = (sorted_symbols.len() + i) * words_per_import;
        imports[word_index] = symbol_import;
        imports[word_index + 1].set(LE, import.addend as u32);
    }

    // Pad a couple of bytes (related to the MAX_SEGMENT_COUNT).
    string_pool[str_offset..].fill(0);

    Ok(())
}

pub(crate) fn clear_uuid(
    layout: &MachOLayout,
    sized_output: &mut SizedOutput<impl OutputFileData>,
) -> Result<usize> {
    let mut command_offset = layout
        .section_layouts
        .get(output_section_id::LOAD_COMMANDS)
        .file_offset;
    let mut section_buffers = split_output_into_sections(layout, &mut sized_output.out).0;
    let load_commands = section_buffers.get_mut(output_section_id::LOAD_COMMANDS);

    while !load_commands.is_empty() {
        let header = object::from_bytes::<LoadCommand<Endianness>>(load_commands)
            .map_err(|_| error!("Invalid load command header"))?
            .0;
        let cmd_type = header.cmd.get(LE);
        let cmd_size = header.cmdsize.get(LE) as usize;
        let mut cmd = load_commands
            .split_off_mut(..cmd_size)
            .context("Invalid load command allocation")?;

        if cmd_type == LC_UUID {
            let uuid_cmd = take_mut::<UuidCommand>(&mut cmd)?;
            uuid_cmd.uuid.fill(0);
            return Ok(command_offset + offset_of!(UuidCommand, uuid));
        }
        command_offset += cmd_size;
    }

    bail!("Missing LC_UUID");
}

fn write_uuid(
    signed_data: &mut [u8],
    code_signature: &mut [u8],
    hashes_offset: usize,
    uuid_offset: usize,
) -> Result {
    verbose_timing_phase!("Write UUID");

    // Derive the UUID from the entire code signature with a zero UUID, avoiding another full-file
    // hash.
    let hash = blake3::hash(code_signature);
    let hashes = &mut code_signature[hashes_offset..];
    let uuid_size = size_of::<u128>();
    let uuid_end = uuid_offset + uuid_size;
    let uuid = signed_data
        .get_mut(uuid_offset..uuid_end)
        .context("Invalid UUID allocation")?;
    uuid.copy_from_slice(&hash.as_bytes()[..uuid_size]);
    // Match lld's UUID Version 3 from RFC 9562.
    uuid[6] = (uuid[6] & 0x0f) | 0x30;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;

    // Only the one or two pages containing the UUID need to be signed again.
    for page in uuid_offset / CS_BLOCK_SIZE..=(uuid_end - 1) / CS_BLOCK_SIZE {
        let start = page * CS_BLOCK_SIZE;
        let end = (start + CS_BLOCK_SIZE).min(signed_data.len());
        let hash = Sha256::digest(&signed_data[start..end]);
        let hash_start = page * usize::from(CS_HASH_SIZE);
        hashes[hash_start..hash_start + usize::from(CS_HASH_SIZE)].copy_from_slice(&hash);
    }

    Ok(())
}

pub(crate) fn write_code_signature_metadata(
    layout: &MachOLayout,
    sized_output: &mut SizedOutput<impl OutputFileData>,
) -> Result {
    verbose_timing_phase!("Write code signature metadata");

    let code_signature_section = layout
        .section_layouts
        .get(output_section_id::CODE_SIGNATURE);
    let code_signature_identifier = code_signature_identifier(layout.args());
    let padded_identifier_size = code_signature_padded_identifier_size(layout.args()) as usize;

    let mut section_buffers = split_output_into_sections(layout, &mut sized_output.out).0;
    let code_signature = section_buffers.get_mut(output_section_id::CODE_SIGNATURE);

    let encoder = CodeSignatureEncoder;
    let code_directory_size = encoder.code_directory_size(CS_SUPPORTSEXECSEG);
    ensure!(
        u64::from(code_directory_size) == CS_CODE_DIRECTORY_SIZE,
        "Unexpected code directory size"
    );

    let text_segment = get_text_segment_layout(layout)?;

    let code_directory = CodeDirectory {
        length: (code_signature_section.file_size - CS_BLOB_HEADERS_SIZE as usize) as u32,
        version: CS_SUPPORTSEXECSEG,
        flags: CS_ADHOC | CS_LINKER_SIGNED,
        hash_offset: code_directory_size + padded_identifier_size as u32,
        ident_offset: code_directory_size,
        n_special_slots: 0,
        n_code_slots: code_signature_section.file_offset.div_ceil(CS_BLOCK_SIZE) as u32,
        code_limit: code_signature_section.file_offset as u64,
        hash_size: CS_HASH_SIZE,
        hash_type: CS_HASHTYPE_SHA256,
        platform: 0,
        page_size: CS_BLOCK_SIZE_EXP,
        scatter_offset: 0,
        team_offset: 0,
        exec_seg_base: text_segment.sizes.file_offset as u64,
        exec_seg_limit: text_segment.sizes.file_size as u64,
        exec_seg_flags: if layout.symbol_db.output_kind.is_executable() {
            CS_EXECSEG_MAIN_BINARY
        } else {
            macho::CsExecSegFlags(0)
        },
    };

    let mut rest: &mut [u8] = code_signature;
    encoder.signature_super_blob(&mut rest, code_signature_section.file_size as u32, 1);
    encoder.blob_index(&mut rest, CSSLOT_CODEDIRECTORY, CS_BLOB_HEADERS_SIZE as u32);
    encoder.code_directory(&mut rest, &code_directory);

    let (identifier, hashes) = rest.split_at_mut(padded_identifier_size);
    identifier[..code_signature_identifier.len()].copy_from_slice(code_signature_identifier);
    identifier[code_signature_identifier.len()..].zero();
    hashes.zero();

    Ok(())
}

pub(crate) fn write_code_signature_hashes(
    layout: &MachOLayout,
    sized_output: &mut SizedOutput<impl OutputFileData>,
    uuid_offset: usize,
) -> Result {
    verbose_timing_phase!("Write code signature hashes");

    let code_signature_section = layout
        .section_layouts
        .get(output_section_id::CODE_SIGNATURE);
    let (signed_data, code_signature) = sized_output
        .out
        .split_at_mut(code_signature_section.file_offset);
    let hashes_offset =
        (CS_HEADERS_SIZE + code_signature_padded_identifier_size(layout.args())) as usize;
    let code_signature = code_signature
        .get_mut(..code_signature_section.file_size)
        .context("Invalid CODE_SIGNATURE allocation")?;
    let hashes = code_signature
        .get_mut(hashes_offset..)
        .context("Invalid CODE_SIGNATURE allocation")?;

    ensure!(
        hashes.len() == signed_data.len().div_ceil(CS_BLOCK_SIZE) * usize::from(CS_HASH_SIZE),
        "Invalid CODE_SIGNATURE hash allocation"
    );

    signed_data
        .par_chunks(CS_BLOCK_SIZE)
        .zip_eq(hashes.par_chunks_mut(usize::from(CS_HASH_SIZE)))
        .for_each(|(bytes, hash)| {
            verbose_timing_phase!("Hash block");
            hash.copy_from_slice(&Sha256::digest(bytes));
        });

    write_uuid(signed_data, code_signature, hashes_offset, uuid_offset)?;

    // Match lld's workaround for the macOS kernel caching signature-verification
    // data before the final code signature has been written:
    //
    // https://openradar.appspot.com/FB8914231
    sized_output
        .out
        .invalidate(code_signature_section.file_offset + code_signature_section.file_size);

    Ok(())
}

pub(crate) fn get_text_segment_layout<'a>(
    layout: &'a MachOLayout<'_>,
) -> Result<&'a SegmentLayout> {
    layout
        .segment_layouts
        .segments
        .iter()
        .find(|segment| layout.program_segments.segment_def(segment.id).name == SegmentName::TEXT)
        .context("Missing Mach-O __TEXT segment")
}
