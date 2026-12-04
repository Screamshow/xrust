//! Go `regexp` syntax that the `regex` crate spells differently.
//!
//! Rule-set regexes translate `\Q...\E`. Provider weights also translate
//! differences in Go's character-class and word-boundary syntax.
//!
//! The two syntaxes still differ elsewhere; see `docs/rule-set-regex.md`.

use std::borrow::Cow;

/// `pattern` with each `\Q...\E` span replaced by escaped literals.
pub fn translate(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains("\\Q") {
        return Cow::Borrowed(pattern);
    }
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        match c {
            '\\' => {
                let mut chars = rest.chars();
                chars.next();
                match chars.next() {
                    Some('Q') => {
                        rest = push_quoted_span(&rest[2..], &mut out);
                    }
                    Some(next) => {
                        // an escape pair, copied as is
                        let len = 1 + next.len_utf8();
                        out.push_str(&rest[..len]);
                        rest = &rest[len..];
                    }
                    None => {
                        out.push('\\');
                        rest = "";
                    }
                }
            }
            '[' => {
                let len = class_len(rest);
                out.push_str(&rest[..len]);
                rest = &rest[len..];
            }
            _ => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    Cow::Owned(out)
}

/// Translate Go character classes, ASCII Perl shorthands and word boundaries
/// before compiling a provider cost expression.
pub fn translate_for_weight(mut pattern: &str) -> String {
    let mut result = String::with_capacity(pattern.len());
    while let Some(character) = pattern.chars().next() {
        if character == '[' {
            pattern = push_weight_class(&pattern[1..], &mut result);
            continue;
        }
        if character == '\\'
            && let Some(next) = pattern[1..].chars().next()
        {
            let len = 1 + next.len_utf8();
            match next {
                'Q' => {
                    pattern = push_quoted_span(&pattern[len..], &mut result);
                    continue;
                }
                'b' => result.push_str(r"(?-u:\b)"),
                'B' => result.push_str(r"(?-u:\B)"),
                _ => result.push_str(ascii_group(next).unwrap_or(&pattern[..len])),
            }
            pattern = &pattern[len..];
        } else {
            result.push(character);
            pattern = &pattern[character.len_utf8()..];
        }
    }
    result
}

fn ascii_group(escape: char) -> Option<&'static str> {
    Some(match escape {
        'd' => "[0-9]",
        'D' => "[^0-9]",
        's' => r"[\t\n\f\r ]",
        'S' => r"[^\t\n\f\r ]",
        'w' => "[0-9A-Za-z_]",
        'W' => "[^0-9A-Za-z_]",
        _ => return None,
    })
}

fn push_weight_class<'a>(mut pattern: &'a str, out: &mut String) -> &'a str {
    out.push('[');
    if let Some(rest) = pattern.strip_prefix('^') {
        out.push('^');
        pattern = rest;
    }
    let mut first = true;
    while !pattern.is_empty() {
        if !first && let Some(rest) = pattern.strip_prefix(']') {
            out.push(']');
            return rest;
        }
        first = false;
        if let Some(inner) = pattern.strip_prefix("[:")
            && let Some(end) = inner.find(":]")
        {
            let (group, rest) = pattern.split_at(end + 4);
            out.push_str(group);
            pattern = rest;
            continue;
        }
        if let Some(inner) = pattern.strip_prefix('\\')
            && let Some(escape) = inner.chars().next()
        {
            if let Some(group) = ascii_group(escape) {
                out.push_str(group);
                pattern = &inner[1..];
                continue;
            }
            if matches!(escape, 'p' | 'P') {
                let name = &inner[1..];
                let len = if name.starts_with('{') {
                    name.find('}').map_or(0, |end| end + 1)
                } else {
                    name.chars().next().map_or(0, char::len_utf8)
                };
                let (group, rest) = pattern.split_at(2 + len);
                out.push_str(group);
                pattern = rest;
                continue;
            }
        }
        // Go treats a hyphen between two single-character atoms as a range.
        // Other raw hyphens, including the two in [a-z--], are literals.
        pattern = push_weight_class_rune(pattern, out);
        if let Some(end) = pattern.strip_prefix('-')
            && !end.is_empty()
            && !end.starts_with(']')
        {
            out.push('-');
            pattern = push_weight_class_rune(end, out);
        }
    }
    pattern
}

fn push_weight_class_rune<'a>(pattern: &'a str, out: &mut String) -> &'a str {
    let character = pattern.chars().next().expect("character-class atom");
    let rest = &pattern[character.len_utf8()..];
    if character == '\\'
        && let Some(escape) = rest.chars().next()
    {
        let suffix = &rest[escape.len_utf8()..];
        let length = match escape {
            // Keep each escaped code point intact when looking for a range.
            'x' if suffix.starts_with('{') => suffix.find('}').map_or(0, |end| end + 1),
            'x' => suffix
                .bytes()
                .take(2)
                .take_while(u8::is_ascii_hexdigit)
                .count(),
            '0'..='7' => suffix
                .bytes()
                .take(2)
                .take_while(|byte| matches!(*byte, b'0'..=b'7'))
                .count(),
            _ => 0,
        };
        let (atom, rest) = pattern.split_at(1 + escape.len_utf8() + length);
        out.push_str(atom);
        return rest;
    }
    // Rust otherwise reads these as nesting, negation, or set operators.
    if matches!(character, '[' | ']' | '^' | '-' | '&' | '~') {
        out.push('\\');
    }
    out.push(character);
    rest
}

fn push_quoted_span<'a>(span: &'a str, out: &mut String) -> &'a str {
    let (literal, rest) = match span.find("\\E") {
        Some(end) => (&span[..end], &span[end + 2..]),
        None => (span, ""),
    };
    push_literal(out, literal);
    rest
}

/// One literal per character: letters and digits as they are, everything
/// else as `\x{..}`, which no flag (`x`, `i`) reinterprets.
fn push_literal(out: &mut String, literal: &str) {
    for c in literal.chars() {
        if c.is_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push_str(&format!("\\x{{{:X}}}", c as u32));
        }
    }
}

/// Byte length of the class starting at `class[0] == '['`, Go's way: a `]`
/// right after `[` or `[^` is literal, `[:name:]` is one unit, `\` escapes
/// the next character. Unterminated: the rest of the pattern.
fn class_len(class: &str) -> usize {
    let bytes = class.as_bytes();
    let mut at = 1;
    if bytes.get(at) == Some(&b'^') {
        at += 1;
    }
    if bytes.get(at) == Some(&b']') {
        at += 1;
    }
    while at < bytes.len() {
        match bytes[at] {
            b']' => return at + 1,
            b'\\' => {
                at += 1;
                // skip the whole escaped character, which may be multi-byte
                if let Some(c) = class[at..].chars().next() {
                    at += c.len_utf8();
                }
            }
            b'[' if bytes.get(at + 1) == Some(&b':') => match class[at + 2..].find(":]") {
                Some(end) => at += 2 + end + 2,
                None => at += 1,
            },
            _ => at += 1,
        }
    }
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::translate;

    #[test]
    fn quoted_spans_become_literals() {
        assert_eq!(translate("^a.b$"), "^a.b$");
        assert_eq!(translate(r"^\Qa.b\E$"), r"^a\x{2E}b$");
        // unterminated: to the end of the pattern
        assert_eq!(translate(r"^\Qa.b"), r"^a\x{2E}b");
        // backslashes inside the span are literal; the first \E ends it
        assert_eq!(translate(r"^\Qa\b\E"), r"^a\x{5C}b");
        assert_eq!(translate(r"^\Qa\\E"), r"^a\x{5C}");
        assert_eq!(translate(r"^a\Q\E*$"), r"^a*$");
        // an escaped backslash before Q is not a quote
        assert_eq!(translate(r"^\\Qa"), r"^\\Qa");
        assert_eq!(translate(r"^\\\Q.\E"), r"^\\\x{2E}");
        // inside a class \Q is left for the engine to reject
        assert_eq!(translate(r"^[\Q]"), r"^[\Q]");
        assert_eq!(translate(r"[]\Q]\Q.\E"), r"[]\Q]\x{2E}");
        assert_eq!(translate(r"[[:alpha:]\Q]\Q.\E"), r"[[:alpha:]\Q]\x{2E}");
        assert_eq!(translate(r"\Qé ő\E"), r"é\x{20}ő");
    }
}
