use crate::types::{ElfClass, SectionHeader, SymtabEntry};
use crate::writable_elf::{WritableFileHeader, WritableSectionHeader, WritableSymbol};
use elyld_args::elf::{ElfArgs, ExecStackMode};
use elyld_error::error::Result;
use object::elf;
use std::path::Path;

/// Synthesize a relocatable ELF object (`ET_REL`) wrapping raw binary data for
/// GNU `-b binary` / `--format=binary`.
///
/// Mirrors GNU ld:
/// - `.data` (`SHT_PROGBITS`, `SHF_WRITE | SHF_ALLOC`, align 1) holds `raw_data`.
/// - `.note.GNU-stack` (`SHT_PROGBITS`, size 0) is emitted when `-z noexecstack`
///   or `-z execstack` is specified.
/// - Three global `STT_NOTYPE` symbols are defined using `original_path` with
///   every non-alphanumeric byte replaced by `_`:
///   - `_binary_<sanitized>_start` = `.data + 0`
///   - `_binary_<sanitized>_end`   = `.data + raw_data.len()`
///   - `_binary_<sanitized>_size`  = `SHN_ABS` with value `raw_data.len()`
pub(crate) fn synthesize_binary_input_object<C: ElfClass>(
    original_path: &Path,
    raw_data: &[u8],
    args: &ElfArgs,
) -> Result<Vec<u8>> {
    let machine = args.architecture().elf_machine()?;
    let data_len = raw_data.len() as u64;

    let gnu_stack_flags: Option<elf::SectionFlags> = match args.execstack_mode {
        ExecStackMode::ForceNo => Some(elf::SectionFlags(0)),
        ExecStackMode::ForceYes => Some(elf::SHF_EXECINSTR),
        ExecStackMode::Infer => None,
    };
    let has_gnu_stack = gnu_stack_flags.is_some();

    let sanitized: Vec<u8> = original_path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .map(|&b| if b.is_ascii_alphanumeric() { b } else { b'_' })
        .collect();

    let mut strtab = vec![0u8];
    let push_str = |table: &mut Vec<u8>, parts: &[&[u8]]| -> u32 {
        let offset = table.len() as u32;
        for part in parts {
            table.extend_from_slice(part);
        }
        table.push(0);
        offset
    };
    let start_name = push_str(&mut strtab, &[b"_binary_", &sanitized, b"_start"]);
    let end_name = push_str(&mut strtab, &[b"_binary_", &sanitized, b"_end"]);
    let size_name = push_str(&mut strtab, &[b"_binary_", &sanitized, b"_size"]);

    let mut shstrtab = vec![0u8];
    let shname_data = push_str(&mut shstrtab, &[b".data"]);
    let shname_gnu_stack = has_gnu_stack.then(|| push_str(&mut shstrtab, &[b".note.GNU-stack"]));
    let shname_symtab = push_str(&mut shstrtab, &[b".symtab"]);
    let shname_strtab = push_str(&mut shstrtab, &[b".strtab"]);
    let shname_shstrtab = push_str(&mut shstrtab, &[b".shstrtab"]);

    let data_shndx: u16 = 1;
    let gnu_stack_shndx: Option<u16> = has_gnu_stack.then_some(2);
    let symtab_shndx: u16 = if has_gnu_stack { 3 } else { 2 };
    let strtab_shndx: u16 = symtab_shndx + 1;
    let shstrtab_shndx: u16 = strtab_shndx + 1;
    let num_sections: u16 = shstrtab_shndx + 1;

    // Locals: null + .data section sym (+ optional .note.GNU-stack section sym)
    let first_global: u32 = if has_gnu_stack { 3 } else { 2 };
    let num_symbols: usize = first_global as usize + 3;

    let file_header_size = usize::from(C::FILE_HEADER_SIZE);
    let sym_size = C::SYMTAB_ENTRY_SIZE as usize;
    let shdr_size = usize::from(C::SECTION_HEADER_SIZE);

    let data_offset = file_header_size;
    let gnu_stack_offset = data_offset + raw_data.len();
    let symtab_offset = C::SYMTAB_ENTRY_ALIGNMENT.align_up_usize(gnu_stack_offset);
    let symtab_size = num_symbols * sym_size;
    let strtab_offset = symtab_offset + symtab_size;
    let shstrtab_offset = strtab_offset + strtab.len();
    let shoff = C::SECTION_HEADER_ALIGNMENT.align_up_usize(shstrtab_offset + shstrtab.len());
    let total_size = shoff + usize::from(num_sections) * shdr_size;

    let mut buf = vec![0u8; total_size];

    // Write ELF file header.
    {
        let (ehdr, _) = object::from_bytes_mut::<C::FileHeader>(&mut buf[..file_header_size])
            .expect("aligned ELF file header");
        let ident = ehdr.ident_mut();
        ident.magic = elf::ELFMAG;
        ident.class = C::FileHeader::CLASS;
        ident.data = elf::ELFDATA2LSB;
        ident.version = elf::EV_CURRENT;
        ident.os_abi = elf::ELFOSABI_NONE;
        ident.abi_version = 0;

        ehdr.set_type(elf::ET_REL);
        ehdr.set_machine(machine);
        ehdr.set_version(u32::from(elf::EV_CURRENT.0));
        ehdr.set_entry(0)?;
        ehdr.set_program_header_offset(0)?;
        ehdr.set_section_header_offset(shoff as u64)?;
        ehdr.set_flags(elf::FileFlags(0));
        ehdr.set_header_size(C::FILE_HEADER_SIZE);
        ehdr.set_program_header_entry_size(0);
        ehdr.set_program_header_count(0);
        ehdr.set_section_header_entry_size(C::SECTION_HEADER_SIZE);
        ehdr.set_section_header_count(num_sections);
        ehdr.set_section_name_table_index(elf::SymbolSection(shstrtab_shndx));
    }

    // Write raw binary payload into `.data`.
    buf[data_offset..data_offset + raw_data.len()].copy_from_slice(raw_data);

    // Write `.symtab`.
    {
        let (syms, _) = object::slice_from_bytes_mut::<SymtabEntry<C>>(
            &mut buf[symtab_offset..symtab_offset + symtab_size],
            num_symbols,
        )
        .expect("aligned ELF symtab");

        // sym 0: STN_UNDEF (already zeroed)
        // sym 1: STT_SECTION for .data
        syms[1].set_binding_and_type(elf::STB_LOCAL, elf::STT_SECTION);
        syms[1].set_section(elf::SymbolSection(data_shndx));

        if let Some(stack_shndx) = gnu_stack_shndx {
            syms[2].set_binding_and_type(elf::STB_LOCAL, elf::STT_SECTION);
            syms[2].set_section(elf::SymbolSection(stack_shndx));
        }

        let g = first_global as usize;
        syms[g].set_name(start_name);
        syms[g].set_binding_and_type(elf::STB_GLOBAL, elf::STT_NOTYPE);
        syms[g].set_section(elf::SymbolSection(data_shndx));
        syms[g].set_value(0)?;
        syms[g].set_size(0)?;

        syms[g + 1].set_name(end_name);
        syms[g + 1].set_binding_and_type(elf::STB_GLOBAL, elf::STT_NOTYPE);
        syms[g + 1].set_section(elf::SymbolSection(data_shndx));
        syms[g + 1].set_value(data_len)?;
        syms[g + 1].set_size(0)?;

        syms[g + 2].set_name(size_name);
        syms[g + 2].set_binding_and_type(elf::STB_GLOBAL, elf::STT_NOTYPE);
        syms[g + 2].set_section(elf::SHN_ABS);
        syms[g + 2].set_value(data_len)?;
        syms[g + 2].set_size(0)?;
    }

    // Write `.strtab` and `.shstrtab`.
    buf[strtab_offset..strtab_offset + strtab.len()].copy_from_slice(&strtab);
    buf[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(&shstrtab);

    // Write section headers.
    {
        let (shdrs, _) = object::slice_from_bytes_mut::<SectionHeader<C>>(
            &mut buf[shoff..total_size],
            usize::from(num_sections),
        )
        .expect("aligned ELF section headers");

        // [0]: SHT_NULL (already zeroed)
        // [1]: .data
        shdrs[usize::from(data_shndx)].set_name(shname_data);
        shdrs[usize::from(data_shndx)].set_type(elf::SHT_PROGBITS);
        shdrs[usize::from(data_shndx)].set_flags(elf::SHF_WRITE | elf::SHF_ALLOC)?;
        shdrs[usize::from(data_shndx)].set_offset(data_offset as u64)?;
        shdrs[usize::from(data_shndx)].set_size(data_len)?;
        shdrs[usize::from(data_shndx)].set_alignment(1)?;

        if let (Some(stack_shndx), Some(stack_name), Some(stack_flags)) =
            (gnu_stack_shndx, shname_gnu_stack, gnu_stack_flags)
        {
            let sh = &mut shdrs[usize::from(stack_shndx)];
            sh.set_name(stack_name);
            sh.set_type(elf::SHT_PROGBITS);
            sh.set_flags(stack_flags)?;
            sh.set_offset(gnu_stack_offset as u64)?;
            sh.set_size(0)?;
            sh.set_alignment(1)?;
        }

        // .symtab
        {
            let sh = &mut shdrs[usize::from(symtab_shndx)];
            sh.set_name(shname_symtab);
            sh.set_type(elf::SHT_SYMTAB);
            sh.set_offset(symtab_offset as u64)?;
            sh.set_size(symtab_size as u64)?;
            sh.set_link(u32::from(strtab_shndx));
            sh.set_info(first_global);
            sh.set_alignment(C::SYMTAB_ENTRY_ALIGNMENT.value())?;
            sh.set_entry_size(C::SYMTAB_ENTRY_SIZE)?;
        }

        // .strtab
        {
            let sh = &mut shdrs[usize::from(strtab_shndx)];
            sh.set_name(shname_strtab);
            sh.set_type(elf::SHT_STRTAB);
            sh.set_offset(strtab_offset as u64)?;
            sh.set_size(strtab.len() as u64)?;
            sh.set_alignment(1)?;
        }

        // .shstrtab
        {
            let sh = &mut shdrs[usize::from(shstrtab_shndx)];
            sh.set_name(shname_shstrtab);
            sh.set_type(elf::SHT_STRTAB);
            sh.set_offset(shstrtab_offset as u64)?;
            sh.set_size(shstrtab.len() as u64)?;
            sh.set_alignment(1)?;
        }
    }

    Ok(buf)
}
