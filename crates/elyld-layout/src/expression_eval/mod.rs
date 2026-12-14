//! Evaluation of linker script ASSERT commands and location-counter expressions.

mod early;
mod value;

#[allow(unused_imports)]
pub use early::*;
pub use elyld_scripts::{evaluate_const, evaluate_const_with_symbols};
#[allow(unused_imports)]
pub use value::*;
