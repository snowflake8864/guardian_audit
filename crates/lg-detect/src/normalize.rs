use sha2::{Digest, Sha256};

/// Normalize text before detection:
/// - remove zero-width characters
/// - map full-width digits/ASCII letters to ASCII
/// - normalize NBSP / ideographic space to a normal space
///
/// Note: spans recorded after normalization refer to the normalized text.
pub fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' => continue,
            '\u{00A0}' | '\u{3000}' => out.push(' '),
            c if ('\u{FF10}'..='\u{FF19}').contains(&c) => {
                out.push((b'0' + (c as u32 - 0xFF10) as u8) as char)
            }
            c if ('\u{FF21}'..='\u{FF3A}').contains(&c) => {
                out.push((b'A' + (c as u32 - 0xFF21) as u8) as char)
            }
            c if ('\u{FF41}'..='\u{FF5A}').contains(&c) => {
                out.push((b'a' + (c as u32 - 0xFF41) as u8) as char)
            }
            c => out.push(c),
        }
    }
    out
}

pub fn is_digit_separator(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '-' | '.' | '#' | '_' | '/')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitRun {
    pub digits: String,
    pub start: usize,
    pub end: usize,
}

/// Extract digit runs, collapsing separators that appear *between* digits.
/// Example: "4111 1111-1111 1111" -> digits "4111111111111111".
pub fn extract_digit_runs(text: &str) -> Vec<DigitRun> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut runs = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        if !chars[i].1.is_ascii_digit() {
            i += 1;
            continue;
        }

        let start = chars[i].0;
        let mut digits = String::new();
        let mut end = start;

        while i < chars.len() && chars[i].1.is_ascii_digit() {
            digits.push(chars[i].1);
            end = chars[i].0 + chars[i].1.len_utf8();
            i += 1;
        }

        loop {
            if digits.len() >= 64 {
                break;
            }
            let mut j = i;
            while j < chars.len() && is_digit_separator(chars[j].1) {
                j += 1;
            }
            if j == i || j >= chars.len() || !chars[j].1.is_ascii_digit() {
                break;
            }
            i = j;
            while i < chars.len() && chars[i].1.is_ascii_digit() {
                digits.push(chars[i].1);
                end = chars[i].0 + chars[i].1.len_utf8();
                i += 1;
            }
        }

        runs.push(DigitRun { digits, start, end });
    }

    runs
}

pub fn mask_value(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        return "*".repeat(chars.len().max(1));
    }
    let mut out = "*".repeat(chars.len() - 4);
    for ch in &chars[chars.len() - 4..] {
        out.push(*ch);
    }
    out
}

/// Stable value fingerprint used in audit records / dedup / cross-event correlation.
pub fn fingerprint(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"leakguard:value:v1:");
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_fullwidth_digits_and_zero_width_chars() {
        let raw = "１２３\u{200B}４５６";
        assert_eq!(normalize_text(raw), "123456");
    }

    #[test]
    fn extracts_digit_runs_across_separators() {
        let runs = extract_digit_runs("card: 4111 1111-1111 1111 end");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].digits, "4111111111111111");
    }

    #[test]
    fn does_not_merge_separated_numbers_without_digits_between() {
        let runs = extract_digit_runs("abc 123 -- xyz 456");
        let digits: Vec<_> = runs.iter().map(|r| r.digits.as_str()).collect();
        assert_eq!(digits, vec!["123", "456"]);
    }

    #[test]
    fn masks_all_but_last_four() {
        assert_eq!(mask_value("4111111111111111"), "************1111");
        assert_eq!(mask_value("abcd"), "****");
        assert_eq!(mask_value("abc"), "***");
    }
}
