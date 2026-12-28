//! Input decoding: UTF-8 with latin-1 fallback, then universal-newline
//! normalization (matches Python's text-mode reads on every platform).

/// Decode raw bytes and normalize line endings.
pub fn decode_input(bytes: Vec<u8>) -> String {
    let s = match String::from_utf8(bytes) {
        Ok(s) => s,
        // latin-1: each byte maps to the code point of the same value
        Err(e) => e.into_bytes().iter().map(|&b| b as char).collect(),
    };
    normalize_newlines(s)
}

/// \r\n and lone \r -> \n (Python universal newlines).
pub fn normalize_newlines(s: String) -> String {
    if !s.contains('\r') {
        return s;
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}
