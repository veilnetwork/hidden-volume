//! Askama's config feature only uses this one entry point. Remove the
//! workspace patch when UniFFI's Askama no longer needs basic-toml.
pub use toml::from_str;
