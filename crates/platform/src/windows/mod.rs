//! Authoritative Win32 primitives shared across `crates/platform` (Windows only).

mod handle;
mod path;
mod string;

pub use handle::{HandleGuard, LocalFreeGuard, ScHandleGuard, is_valid_handle};
pub use path::{atomic_replace_file, final_path_for_handle};
pub use string::wide_null;
