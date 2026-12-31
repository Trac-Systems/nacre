//! Compare recorded math answers without converting a decimal through binary64.

use num_bigint::{BigInt, Sign};
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

// Match the preparation runtime's integer conversion bound.
const MAX_NUMERIC_DIGITS: usize = 4300;

pub(super) fn final_answer(text: &str, expected: &str) -> bool {
    let Some(line) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
        return false;
    };
    let Some((label, answer)) = line.split_once([':', '=']) else {
        return false;
    };
    label
        .trim()
        .trim_matches('*')
        .trim()
        .eq_ignore_ascii_case("final answer")
        && same_answer(answer, expected)
}

fn clean(value: &str) -> &str {
    let mut value = value.trim();
    for _ in 0..3 {
        let Some(inner) = [("\\boxed{", "}"), ("$", "$"), ("\\(", "\\)"), ("**", "**")]
            .into_iter()
            .find_map(|(left, right)| {
                let inner = value.strip_prefix(left)?.strip_suffix(right)?;
                Some(if left == "$" {
                    inner.trim_matches('$')
                } else {
                    inner
                })
            })
        else {
            break;
        };
        value = inner.trim();
    }
    let value = value.trim_end_matches('.').trim();
    if let Some((label, value)) = value.split_once('=')
        && let [symbol] = label.trim().as_bytes()
        && symbol.is_ascii_alphabetic()
    {
        return value.trim();
    }
    value
}

fn same_answer(given: &str, expected: &str) -> bool {
    let given = clean(given.trim().trim_matches('*'));
    let expected = clean(expected);
    if let (Some((a, b)), Some((c, d))) = (ratio(given), ratio(expected)) {
        return a * d == c * b;
    }
    let given = answer_form(given);
    !given.is_empty() && given == answer_form(expected)
}

fn comparison_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}')
}

fn answer_form(value: &str) -> String {
    let mut marked = String::new();
    let mut previous = None;
    for ch in value.chars() {
        // Unicode 15.1 compatibility decomposition tags.
        let mark = match ch {
            '\u{aa}'
            | '\u{b2}'..='\u{b3}'
            | '\u{b9}'..='\u{ba}'
            | '\u{2b0}'..='\u{2b8}'
            | '\u{2e0}'..='\u{2e4}'
            | '\u{10fc}'
            | '\u{1d2c}'..='\u{1d2e}'
            | '\u{1d30}'..='\u{1d3a}'
            | '\u{1d3c}'..='\u{1d4d}'
            | '\u{1d4f}'..='\u{1d61}'
            | '\u{1d78}'
            | '\u{1d9b}'..='\u{1dbf}'
            | '\u{2070}'..='\u{2071}'
            | '\u{2074}'..='\u{207f}'
            | '\u{2120}'
            | '\u{2122}'
            | '\u{2c7d}'
            | '\u{2d6f}'
            | '\u{3192}'..='\u{319f}'
            | '\u{a69c}'..='\u{a69d}'
            | '\u{a770}'
            | '\u{a7f2}'..='\u{a7f4}'
            | '\u{a7f8}'..='\u{a7f9}'
            | '\u{ab5c}'..='\u{ab5f}'
            | '\u{ab69}'
            | '\u{10781}'..='\u{10785}'
            | '\u{10787}'..='\u{107b0}'
            | '\u{107b2}'..='\u{107ba}'
            | '\u{1e030}'..='\u{1e050}'
            | '\u{1e06b}'..='\u{1e06d}'
            | '\u{1f16a}'..='\u{1f16c}' => Some('^'),
            '\u{1d62}'..='\u{1d6a}'
            | '\u{2080}'..='\u{208e}'
            | '\u{2090}'..='\u{209c}'
            | '\u{2c7c}'
            | '\u{1e051}'..='\u{1e06a}' => Some('_'),
            _ => None,
        };
        if let Some(mark) = mark.filter(|_| mark != previous) {
            marked.push(mark);
        }
        marked.push(ch);
        previous = mark;
    }
    let mut form = String::new();
    for ch in marked.nfkc().filter(|&ch| !comparison_space(ch)) {
        nacre_codec::contributor_text::case_fold(ch, |part| form.push(part));
    }
    form
}

/// Compare a number from the raw prompt batch against the selected answer.
/// Normalize the sign, significant digits and decimal exponent exactly.
pub(super) fn same_decimal(a: &str, b: &str) -> bool {
    decimal(a).is_some_and(|actual| decimal(b).as_ref() == Some(&actual))
}

fn decimal(value: &str) -> Option<(bool, String, i64)> {
    let negative = value.starts_with('-');
    let value = value.strip_prefix(['-', '+']).unwrap_or(value);
    let (mantissa, power) = match value.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (value, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (whole.is_empty() && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = format!("{whole}{fraction}");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some((false, String::new(), 0));
    }
    let significant = digits.trim_end_matches('0');
    let power = power
        .checked_sub(i64::try_from(fraction.len()).ok()?)?
        .checked_add(i64::try_from(digits.len() - significant.len()).ok()?)?;
    Some((negative, significant.to_owned(), power))
}

fn decimal_digit(ch: char) -> char {
    let decimal = |ch| get_general_category(ch) == GeneralCategory::DecimalNumber;
    if ch.is_ascii() || !decimal(ch) {
        return ch;
    }
    // Decimal digits occur in ordered sets of ten, including adjacent sets.
    let previous = (0..u32::from(ch))
        .rev()
        .map_while(char::from_u32)
        .take_while(|&ch| decimal(ch))
        .count();
    char::from(b'0' + (previous % 10) as u8)
}

fn integer(value: &str) -> Option<BigInt> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.len() > MAX_NUMERIC_DIGITS || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn ratio(value: &str) -> Option<(BigInt, BigInt)> {
    let value: String = value
        .chars()
        .filter(|&ch| ch != ',')
        .map(decimal_digit)
        .collect();
    let mut pieces = value
        .split(comparison_space)
        .filter(|piece| !piece.is_empty());
    if let (Some(whole), Some(fraction), None) = (pieces.next(), pieces.next(), pieces.next())
        && let Some((top, bottom)) = fraction.split_once('/')
        && !top.starts_with(['+', '-'])
        && !bottom.starts_with(['+', '-'])
        && let (Some(whole_value), Some(top), Some(bottom)) =
            (integer(whole), integer(top), integer(bottom))
        && bottom.sign() == Sign::Plus
    {
        let top = if whole.starts_with('-') { -top } else { top };
        return Some((whole_value * &bottom + top, bottom));
    }
    let value = value.replace(' ', "");
    let negative = value.starts_with('-');
    let unsigned = value.strip_prefix('-').unwrap_or(&value);
    if let Some(args) = unsigned
        .strip_prefix("\\frac{")
        .or_else(|| unsigned.strip_prefix("\\dfrac{"))
    {
        let (top, bottom) = args.strip_suffix('}')?.split_once("}{")?;
        if top.starts_with('+')
            || bottom.starts_with('+')
            || (negative && (top.starts_with('-') || bottom.starts_with('-')))
        {
            return None;
        }
        let top = integer(top)?;
        let bottom = integer(bottom)?;
        return (bottom.sign() != Sign::NoSign)
            .then_some((if negative { -top } else { top }, bottom));
    }
    if let Some((top, bottom)) = value.split_once('/') {
        let bottom = integer(bottom)?;
        return (bottom.sign() != Sign::NoSign).then_some((integer(top)?, bottom));
    }
    if value.contains(['e', 'E'])
        || value.bytes().filter(u8::is_ascii_digit).count() > MAX_NUMERIC_DIGITS
    {
        return None;
    }
    let (negative, digits, exponent) = decimal(&value)?;
    if digits.is_empty() {
        return Some((BigInt::from(0), BigInt::from(1)));
    }
    let top = integer(&digits)?;
    let top = if negative { -top } else { top };
    let scale = BigInt::from(10).pow(u32::try_from(exponent.unsigned_abs()).ok()?);
    if exponent < 0 {
        Some((top, scale))
    } else {
        Some((top * scale, BigInt::from(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teacher_math_compares_unicode_without_flattening_super_or_subscripts() {
        assert!(final_answer("Final answer: ２２", "22"));
        assert!(final_answer("Final answer: ٢٢", "22.0"));
        assert!(final_answer("Final answer: Straße", "strasse"));
        assert!(final_answer("Final answer: 2¹²", "2^12"));
        assert!(final_answer("Final answer: a₁₂", "A_12"));
        assert!(!final_answer("Final answer: 2²", "22"));
        assert!(!final_answer("Final answer: a₂", "a2"));
    }

    #[test]
    fn teacher_math_compares_large_exact_fractions() {
        let low = format!("1{}", "0".repeat(38));
        let high = format!("2{}", "0".repeat(38));
        assert!(final_answer(&format!("Final answer: {low}/{high}"), "1/2"));
        assert!(final_answer(&format!("Final answer: {low}/{high}"), "0.5"));
        assert!(!final_answer(
            &format!("Final answer: {low}/{high}"),
            "0.500000000000000000000000000000000001"
        ));
    }

    #[test]
    fn teacher_math_keeps_exact_decimal_and_fraction_values() {
        for (answer, expected) in [
            ("0.75", "3/4"),
            ("$\\boxed{-\\frac{1}{2}}$", "-0.5"),
            ("x = 7", "7.0"),
            ("1,000", "1000"),
            ("-1 1/2", "-3/2"),
        ] {
            assert!(final_answer(
                &format!("**Final answer** = {answer}"),
                expected
            ));
        }
        assert!(same_decimal("9.007199254740993e15", "9007199254740993.0"));
        assert!(!same_decimal("9007199254740993.0", "9007199254740992.0"));
        assert!(!final_answer(
            "Final answer: 9007199254740992",
            "9007199254740993.0"
        ));
        assert!(!final_answer("Final answer: 1 1/2", "11/2"));
        assert!(!final_answer("Final answer: 2²", "22"));
    }
}
