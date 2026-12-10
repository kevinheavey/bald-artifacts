//! Tokenize the linker options a COFF object's `.drectve` section holds.
//!
//! A `.drectve` section is a command-line fragment, split as lld-link's
//! `TokenizeWindowsCommandLine` splits one: whitespace separates options
//! only outside quotes, and the quotes themselves are dropped wherever they
//! sit. clang emits `/FAILIFMISMATCH:"name=a value with spaces"`, GCC
//! `-export:"dval",data`.
use std::borrow::Cow;
use std::ops::Range;

/// One option: its name and its `:`-separated value, if any. Both borrow the
/// section unless quoting had to be undone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Directive<'a> {
    name: Cow<'a, [u8]>,
    value: Option<Cow<'a, [u8]>>,
    start: usize,
    end: usize,
}

impl<'a> Directive<'a> {
    /// The name, without its leading `/` or `-`. A bare token, such as an
    /// input file (which lld-link refuses), has an empty name and its whole
    /// text as the value.
    #[inline]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The text after the name's first `:`, or `None` when there is no `:`.
    #[inline]
    pub fn value(&self) -> Option<&[u8]> {
        self.value.as_deref()
    }

    /// Where the option's text, quotes included, sits in the section.
    #[inline]
    pub const fn span(&self) -> Range<usize> {
        self.start..self.end
    }

    /// The name and value, still borrowing the section where they can.
    #[inline]
    pub fn into_parts(self) -> (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>) {
        (self.name, self.value)
    }
}

/// The options `data` holds, in order.
#[inline]
pub const fn directives(data: &[u8]) -> Directives<'_> {
    Directives { data, at: 0 }
}

/// The iterator [`directives`] returns.
#[derive(Clone, Debug)]
pub struct Directives<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Directives<'a> {
    type Item = Directive<'a>;

    fn next(&mut self) -> Option<Directive<'a>> {
        let data = self.data;
        loop {
            while self.at < data.len() && separator(data[self.at]) {
                self.at += 1;
            }
            if self.at == data.len() {
                return None;
            }
            let start = self.at;
            let (end, token) = token(data, start);
            self.at = end;
            if token.is_empty() {
                continue;
            }
            let (name, value) = match token {
                Cow::Borrowed(token) => match split(token) {
                    Some((name, value)) => (Cow::Borrowed(name), value.map(Cow::Borrowed)),
                    None => (Cow::Borrowed(b"".as_slice()), Some(Cow::Borrowed(token))),
                },
                Cow::Owned(token) => match split(&token) {
                    Some((name, value)) => (Cow::Owned(name.to_vec()), value.map(|value| Cow::Owned(value.to_vec()))),
                    None => (Cow::Borrowed(b"".as_slice()), Some(Cow::Owned(token))),
                },
            };
            return Some(Directive { name, value, start, end });
        }
    }
}

/// An option token's name and value, or None for a bare token.
fn split(token: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let rest = token.strip_prefix(b"/").or_else(|| token.strip_prefix(b"-"))?;
    Some(match rest.iter().position(|&byte| byte == b':') {
        Some(colon) => (&rest[..colon], Some(&rest[colon + 1..])),
        None => (rest, None),
    })
}

/// lld's (LLVM's TokenizeWindowsCommandLine) separators.
const fn separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0)
}

/// The bytes that end a plain run within a token: separators and quoting.
static SPECIAL: [bool; 256] = {
    let mut table = [false; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = separator(byte as u8) || byte == b'\\' as usize || byte == b'"' as usize;
        byte += 1;
    }
    table
};

/// The bytes of `data` before its first separator, backslash or quote
/// (`SPECIAL`): sixteen at a time where SSE2 (all of x86-64) compares them.
#[inline]
fn plain_len(data: &[u8]) -> usize {
    let at = 0;
    #[cfg(target_arch = "x86_64")]
    let mut at = at;
    #[cfg(target_arch = "x86_64")]
    while at + 16 <= data.len() {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8};
        // SAFETY: SSE2 is part of x86-64, and the load reads data[at..at + 16].
        let mask = unsafe {
            let bytes = _mm_loadu_si128(data.as_ptr().add(at).cast());
            let is = |byte: u8| _mm_cmpeq_epi8(bytes, _mm_set1_epi8(byte as i8));
            let blank = _mm_or_si128(_mm_or_si128(is(b' '), is(b'\t')), _mm_or_si128(is(b'\r'), is(b'\n')));
            _mm_movemask_epi8(_mm_or_si128(blank, _mm_or_si128(is(0), _mm_or_si128(is(b'\\'), is(b'"'))))) as u32
        };
        if mask != 0 {
            return at + mask.trailing_zeros() as usize;
        }
        at += 16;
    }
    at + data[at..].iter().position(|&byte| SPECIAL[usize::from(byte)]).unwrap_or(data.len() - at)
}

// The caller has checked the first byte is ordinary. Probe nearby delimiters
// inline, reserving the dispatched search for longer plain spans.
fn quoted_run(data: &[u8]) -> usize {
    let prefix = data.len().min(16);
    if let Some(end) = data[1..prefix].iter().position(|&b| matches!(b, b'\\' | b'"')) {
        return end + 1;
    }
    if prefix == data.len() {
        return prefix;
    }
    prefix + memchr::memchr2(b'\\', b'"', &data[prefix..]).unwrap_or(data.len() - prefix)
}

// Keep quote-state work out of the common borrowed-token scan.
#[inline(never)]
fn quoted(data: &[u8], mut at: usize, out: &mut Vec<u8>) -> usize {
    while at < data.len() {
        let byte = data[at];
        if byte == b'\\' {
            let run = data[at..].iter().take_while(|&&b| b == b'\\').count();
            if data.get(at + run) == Some(&b'"') {
                out.resize(out.len() + run / 2, b'\\');
                at += run;
                if run % 2 == 1 {
                    out.push(b'"');
                    at += 1;
                }
            } else {
                out.extend_from_slice(&data[at..at + run]);
                at += run;
            }
            continue;
        }
        if byte == b'"' {
            if data.get(at + 1) == Some(&b'"') {
                out.push(b'"');
                at += 2;
                continue;
            }
            return at + 1;
        }
        let run = quoted_run(&data[at..]);
        // Fixed short copies stay inline instead of calling memcpy per span.
        match &data[at..at + run] {
            [a] => out.push(*a),
            [a, b] => out.extend_from_slice(&[*a, *b]),
            [a, b, c] => out.extend_from_slice(&[*a, *b, *c]),
            bytes => out.extend_from_slice(bytes),
        }
        at += run;
    }
    at
}

/// The token starting at `start` and where it ends, Windows command-line
/// quoting undone as LLVM's TokenizeWindowsCommandLine undoes it: quotes
/// toggle and vanish, `""` inside quotes is one literal quote, an odd run of
/// backslashes before a quote makes it literal, and backslashes before a
/// quote halve. Most tokens hold no quote and borrow; the rest are copied.
fn token(data: &[u8], start: usize) -> (usize, Cow<'_, [u8]>) {
    let mut out: Option<Vec<u8>> = None;
    let mut at = start;
    while at < data.len() {
        // Skip a plain run with one table lookup a byte: rustc's MinGW objects
        // carry megabytes of `-exclude-symbols:` tokens without quotes.
        let plain = plain_len(&data[at..]);
        if let Some(out) = &mut out {
            out.extend_from_slice(&data[at..at + plain]);
        }
        at += plain;
        if at == data.len() {
            break;
        }
        let byte = data[at];
        if separator(byte) {
            break;
        }
        if byte == b'\\' {
            let run = data[at..].iter().take_while(|&&b| b == b'\\').count();
            if data.get(at + run) == Some(&b'"') {
                let out = out.get_or_insert_with(|| data[start..at].to_vec());
                out.resize(out.len() + run / 2, b'\\');
                at += run;
                if run % 2 == 1 {
                    out.push(b'"');
                    at += 1;
                }
                continue;
            }
            if let Some(out) = &mut out {
                out.extend_from_slice(&data[at..at + run]);
            }
            at += run;
            continue;
        }
        if byte == b'"' {
            let out = out.get_or_insert_with(|| data[start..at].to_vec());
            at = quoted(data, at + 1, out);
            continue;
        } else if let Some(out) = &mut out {
            out.push(byte);
        }
        at += 1;
    }
    match out {
        Some(out) => (at, Cow::Owned(out)),
        None => (at, Cow::Borrowed(&data[start..at])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sixteen-byte scan stops where the byte-by-byte one does: at each
    /// special byte in each position around the blocks, and at the end.
    #[test]
    fn plain_runs_end_where_the_table_says() {
        let scalar = |data: &[u8]| data.iter().position(|&byte| SPECIAL[usize::from(byte)]).unwrap_or(data.len());
        for len in 0..50 {
            let plain: Vec<u8> = (0..len).map(|at| b'a' + (at % 26) as u8).collect();
            assert_eq!(plain_len(&plain), scalar(&plain));
            for at in 0..len {
                for special in [b' ', b'\t', b'\r', b'\n', 0, b'\\', b'"', 0xff, b':'] {
                    let mut data = plain.clone();
                    data[at] = special;
                    assert_eq!(plain_len(&data), scalar(&data), "{len} {at} {special}");
                }
            }
        }
    }

    fn parse(data: &[u8]) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        directives(data).map(|d| (d.name().to_vec(), d.value().map(<[u8]>::to_vec))).collect()
    }

    fn owned(expected: &[(&[u8], Option<&[u8]>)]) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        (expected.iter()).map(|&(name, value)| (name.to_vec(), value.map(<[u8]>::to_vec))).collect()
    }

    #[test]
    fn quotes_vanish_wherever_they_sit() {
        assert_eq!(
            parse(b" -export:\"dval\",data /FAILIFMISMATCH:\"k=a b\"\0/include:x"),
            owned(&[
                (b"export".as_slice(), Some(b"dval,data".as_slice())),
                (b"FAILIFMISMATCH", Some(b"k=a b")),
                (b"include", Some(b"x")),
            ])
        );
        assert_eq!(
            parse(b"\"/export:a b\" /x:\\\"q\\\\\"r\" -y"),
            owned(&[(b"export".as_slice(), Some(b"a b".as_slice())), (b"x", Some(b"\"q\\r")), (b"y", None),])
        );
    }

    #[test]
    fn bare_tokens_keep_their_text_under_an_empty_name() {
        assert_eq!(
            parse(b"foo.lib /EXPORT:bar \xEF\xBB\xBF/x"),
            owned(&[
                (b"".as_slice(), Some(b"foo.lib".as_slice())),
                (b"EXPORT", Some(b"bar")),
                (b"", Some(b"\xEF\xBB\xBF/x")),
            ])
        );
    }

    /// As LLVM's TokenizeWindowsCommandLine: `""` inside quotes is a quote,
    /// outside them an empty quoted run; a form feed separates nothing.
    #[test]
    fn doubled_quotes_inside_quotes_are_literal() {
        assert_eq!(
            parse(b"/export:\"a\"\"b\"=f -x:\"\"c\"\"\"\" /y:d\x0ce"),
            owned(
                &[(b"export".as_slice(), Some(b"a\"b=f".as_slice())), (b"x", Some(b"c\"")), (b"y", Some(b"d\x0ce")),]
            )
        );
        assert_eq!(
            parse(b"/defaultlib:\"x\\\\\" /include:y"),
            owned(&[(b"defaultlib".as_slice(), Some(b"x\\".as_slice())), (b"include", Some(b"y")),])
        );
    }

    #[test]
    fn spans_cover_each_option_with_its_quotes() {
        let data = b" /a:b\t\"/c d\"\0-e";
        let spans: Vec<_> = directives(data).map(|d| &data[d.span()]).collect();
        assert_eq!(spans, [b"/a:b".as_slice(), b"\"/c d\"", b"-e"]);
    }
}
