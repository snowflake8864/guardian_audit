/// Keep only ASCII digits.
pub fn digits_only(input: &str) -> String {
    input.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Luhn checksum for payment card numbers (13..=19 digits).
pub fn luhn_valid(input: &str) -> bool {
    let digits = digits_only(input);
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let bytes = digits.as_bytes();
    if bytes.iter().all(|b| *b == bytes[0]) {
        return false;
    }
    let mut sum = 0u32;
    let parity = digits.len() % 2;
    for (i, b) in bytes.iter().enumerate() {
        let mut d = (b - b'0') as u32;
        if i % 2 == parity {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// GB 11643-1999 18-character resident identity card number validation.
pub fn cn_id_card_valid(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != 18 {
        return false;
    }
    if !bytes[..17].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let last = bytes[17].to_ascii_uppercase();
    if !last.is_ascii_digit() && last != b'X' {
        return false;
    }
    if bytes[0] == b'0' {
        return false;
    }

    let year = match std::str::from_utf8(&bytes[6..10]).ok().and_then(|s| s.parse::<u32>().ok()) {
        Some(v) => v,
        None => return false,
    };
    let month = match std::str::from_utf8(&bytes[10..12]).ok().and_then(|s| s.parse::<u32>().ok()) {
        Some(v) => v,
        None => return false,
    };
    let day = match std::str::from_utf8(&bytes[12..14]).ok().and_then(|s| s.parse::<u32>().ok()) {
        Some(v) => v,
        None => return false,
    };
    if !(1900..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
    {
        return false;
    }

    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let sum: u32 = bytes[..17]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(b, w)| ((b - b'0') as u32) * w)
        .sum();
    const CHECK_MAP: &[u8; 11] = b"10X98765432";
    let expected = CHECK_MAP[(sum % 11) as usize];
    last == expected
}

/// Simplified mainland China mobile number check (11 digits, 1[3-9]xxxxxxxxx).
pub fn cn_mobile_valid(input: &str) -> bool {
    let digits = digits_only(input);
    let bytes = digits.as_bytes();
    bytes.len() == 11 && bytes[0] == b'1' && (b'3'..=b'9').contains(&bytes[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_accepts_known_valid_and_rejects_invalid() {
        assert!(luhn_valid("4111111111111111"));
        assert!(luhn_valid("4111 1111 1111 1111"));
        assert!(!luhn_valid("4111111111111112"));
    }

    #[test]
    fn cn_id_accepts_valid_example_and_rejects_bad_checksum_or_date() {
        assert!(cn_id_card_valid("11010519491231002X"));
        // Last digit should be X, not 1.
        assert!(!cn_id_card_valid("110105194912310021"));
        // Invalid month.
        assert!(!cn_id_card_valid("11010519491331002X"));
    }

    #[test]
    fn mobile_requires_mainland_prefix() {
        assert!(cn_mobile_valid("13800138000"));
        assert!(!cn_mobile_valid("12800138000"));
        assert!(!cn_mobile_valid("1380013800"));
    }
}
