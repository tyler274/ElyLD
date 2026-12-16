#![forbid(unsafe_code)]

pub(crate) use elyld_args as args;
pub(crate) use elyld_error::{bail, ensure, error};
pub(crate) use elyld_fs::fs::{FileSystem, OutputFileData};
pub(crate) use elyld_layout as layout;
pub(crate) use elyld_layout::{
    file_writer, layout_rules, output_section_id, output_section_part_map, parsing, part_id,
    resolution, symbol_db, timing_phase, verbose_timing_phase,
};
pub(crate) use elyld_platform::{
    self as platform, OutputKind, file_kind, output_kind, output_section_map, program_segments,
    value_flags,
};
pub(crate) use elyld_scripts::export_list;
pub(crate) use elyld_util::{alignment, symbol_name as symbol};

pub(crate) mod input_data {
    pub(crate) use elyld_platform::{FileId, PRELUDE_FILE_ID};
}

pub(crate) mod wasm;
pub(crate) mod wasm_wasm32;
pub(crate) mod wasm_writer;

pub use wasm::Wasm;
pub use wasm_wasm32::WasmWasm32;
