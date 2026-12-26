use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;

/// Encodes an `OsStr` as NUL-terminated UTF-16, rejecting any embedded NUL unit.
pub fn wide_null(value: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut out = Vec::new();
    for unit in value.as_ref().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "string contains an embedded NUL character",
            ));
        }
        out.push(unit);
    }
    out.push(0);
    Ok(out)
}
