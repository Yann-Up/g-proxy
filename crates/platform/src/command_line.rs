//! Shared Windows command-line argument quoting engine (CommandLineToArgvW / MSVCRT rules).

/// Quotes `arg` under MSVCRT `CommandLineToArgvW` rules when `always_quote` is false (bare strings
/// without spaces/tabs/quotes stay unquoted) or always wraps in quotes when `always_quote` is true.
/// With `strict_no_quotes_or_controls`, double quotes and control characters are rejected instead of
/// backslash-escaped (used for HKCU Run values and shell protocol registration strings).
pub fn quote_windows_arg_inner(
    arg: &str,
    always_quote: bool,
    strict_no_quotes_or_controls: bool,
) -> Result<String, &'static str> {
    if strict_no_quotes_or_controls {
        if arg.chars().any(|c| c == '"' || c.is_control()) {
            return Err("argument contains a double quote or control character");
        }
    } else if arg.contains('\0') {
        return Err("argument contains NUL byte");
    }

    if !always_quote && !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return Ok(arg.to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
        }
        backslashes = 0;
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}
