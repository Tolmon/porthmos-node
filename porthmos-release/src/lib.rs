mod keys;
mod manifest_build;
mod package;

pub mod command;

pub use manifest_build::build_manifest;
pub use package::package;

pub const GUI: porthmos_update::Product = porthmos_update::Product::new("gui", "porthmos-gui");
