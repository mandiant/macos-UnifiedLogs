// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

//! Message formatting: expand printf-style format strings with parsed item values.
//!
//! Single-pass scanner replaces format specifiers inline, working directly with
//! typed `RawItemValue` variants (no string reparsing needed).

use crate::helpers::utf8_str;

use base64::Engine;

use super::chunks::firehose::item::{RawFirehoseItem, RawItemKind, RawItemValue};
use super::decoders::darwin::errno_codes;
use super::decoders::decoder::find_decoder;
use std::borrow::Cow;
use std::fmt::{Display, Write};

// ---------------------------------------------------------------------------
// FormatSpec
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FormatSpec {
    left_justify: bool,
    show_sign: bool,
    alternate: bool,
    zero_pad: bool,
    width: usize,
    has_width: bool,
    precision: usize,
    has_precision: bool,
    conversion: char,
}

impl FormatSpec {
    fn new(conversion: char) -> Self {
        Self {
            left_justify: false,
            show_sign: false,
            alternate: false,
            zero_pad: false,
            width: 0,
            has_width: false,
            precision: 0,
            has_precision: false,
            conversion,
        }
    }
}

// ---------------------------------------------------------------------------
// Conversion categories
// ---------------------------------------------------------------------------

fn is_int_conversion(c: char) -> bool {
    matches!(c, 'd' | 'D' | 'i')
}

fn is_unsigned_conversion(c: char) -> bool {
    matches!(c, 'u' | 'U')
}

fn is_float_conversion(c: char) -> bool {
    matches!(c, 'f' | 'F' | 'e' | 'E' | 'g' | 'G')
}

fn is_hex_conversion(c: char) -> bool {
    matches!(c, 'x' | 'X' | 'a' | 'A' | 'p')
}

fn is_octal_conversion(c: char) -> bool {
    matches!(c, 'o' | 'O')
}

fn is_string_conversion(c: char) -> bool {
    matches!(c, 's' | 'S' | '@' | 'P')
}

fn is_char_conversion(c: char) -> bool {
    matches!(c, 'c' | 'C')
}

fn is_error_conversion(c: char) -> bool {
    c == 'm'
}

fn is_conversion_char(c: char) -> bool {
    matches!(
        c,
        'c' | 'm'
            | 'C'
            | 'd'
            | 'D'
            | 'i'
            | 'o'
            | 'O'
            | 'u'
            | 'U'
            | 'x'
            | 'X'
            | 'e'
            | 'E'
            | 'f'
            | 'F'
            | 'g'
            | 'G'
            | 'a'
            | 'A'
            | 'n'
            | 'p'
            | 's'
            | 'S'
            | 'Z'
            | 'P'
            | '@'
    )
}

fn is_length_modifier_start(c: char) -> bool {
    matches!(c, 'h' | 'l' | 'w' | 'I' | 'z' | 't' | 'q')
}

// ---------------------------------------------------------------------------
// Value extraction
// ---------------------------------------------------------------------------

fn extract_int(value: &RawItemValue<'_>) -> i64 {
    match value {
        RawItemValue::I64(n) => *n,
        RawItemValue::U64(n) => (*n).cast_signed(),
        RawItemValue::Str(s) => s.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

/// The value as unsigned, at the item's width, for `%u`, `%x` and `%o`, which read their
/// argument as unsigned. Number items are stored sign-extended: a 4-byte -1 is `0xFFFF_FFFF`,
/// not `u64::MAX`.
fn extract_uint(item: &RawFirehoseItem<'_>) -> u64 {
    let n = extract_int(&item.value).cast_unsigned();
    match (&item.value, item.item_size) {
        (RawItemValue::I64(_), 1) => n & 0xFF,
        (RawItemValue::I64(_), 2) => n & 0xFFFF,
        (RawItemValue::I64(_), 4) => n & 0xFFFF_FFFF,
        _ => n,
    }
}

fn extract_float(value: &RawItemValue<'_>) -> f64 {
    match value {
        RawItemValue::I64(n) => f64::from_bits((*n).cast_unsigned()),
        RawItemValue::U64(n) => f64::from_bits(*n),
        _ => 0.0,
    }
}

fn extract_str<'a>(value: &'a RawItemValue<'a>) -> &'a str {
    match value {
        RawItemValue::Str(s) => s,
        RawItemValue::Bytes(b) => utf8_str(b),
        RawItemValue::Null => "(null)",
        RawItemValue::Private { .. } => "<private>",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// apply_format — unified formatting with flags/width/precision
// ---------------------------------------------------------------------------

fn apply_format(output: &mut String, item: &RawFirehoseItem<'_>, spec: &FormatSpec) {
    let c = spec.conversion;

    if is_error_conversion(c) {
        let n = extract_int(&item.value);
        let _ = write!(output, "{}", errno_codes(n));
        return;
    }

    if is_char_conversion(c) {
        let n = extract_int(&item.value);
        output.push(n as u8 as char);
        return;
    }

    if is_string_conversion(c) {
        // Old pipeline: extract_string_size() returns "(null)" for ALL items with size=0
        if item.item_size == 0 && matches!(&item.value, RawItemValue::Str(s) if s.is_empty()) {
            apply_string_format(output, "(null)", spec);
            return;
        }

        // Old pipeline base64-encodes Bytes items at parsing stage, so all
        // format specifiers see base64 strings for byte data.
        if let RawItemValue::Bytes(b) = &item.value {
            let encoded = base64::engine::general_purpose::STANDARD.encode(b);
            apply_string_format(output, &encoded, spec);
            return;
        }

        let s = extract_str(&item.value);
        // For string items that are actually numbers (type mismatch), use raw string
        let display: &str = if s.is_empty() {
            if let RawItemValue::I64(n) = &item.value {
                // Legacy: number item with string formatter → show number as string
                let tmp = n.to_string();
                apply_string_format(output, &tmp, spec);
                return;
            }
            s
        } else {
            s
        };
        apply_string_format(output, display, spec);
        return;
    }

    if is_float_conversion(c) {
        let f = extract_float(&item.value);
        apply_float_format(output, f, spec);
        return;
    }

    if is_int_conversion(c) {
        let n = extract_int(&item.value);
        apply_int_format(output, n, spec);
        return;
    }

    if is_unsigned_conversion(c) {
        apply_int_format(output, extract_uint(item), spec);
        return;
    }

    if is_hex_conversion(c) {
        apply_hex_format(output, extract_uint(item), spec);
        return;
    }

    if is_octal_conversion(c) {
        apply_octal_format(output, extract_uint(item), spec);
        return;
    }

    // 'n' and 'Z' — just emit the raw value as a string
    if item.item_size == 0 && matches!(&item.value, RawItemValue::Str(s) if s.is_empty()) {
        output.push_str("(null)");
        return;
    }
    let s = extract_str(&item.value);
    output.push_str(s);
}

// --- String formatting ---

fn apply_string_format(output: &mut String, s: &str, spec: &FormatSpec) {
    // Old pipeline: precision=0 for strings means "show full string" (format_right special case).
    // This happens with %.*s when dynamic precision resolves to 0.
    let effective_precision = if spec.has_precision && spec.precision == 0 {
        s.len()
    } else {
        spec.precision
    };

    // The precision counts bytes, as in C: stop before a character it would cut.
    let displayed = if spec.has_precision && effective_precision < s.len() {
        let end = (0..=effective_precision)
            .rev()
            .find(|&end| s.is_char_boundary(end))
            .unwrap_or(0);
        s.get(..end).unwrap_or_default()
    } else {
        s
    };

    let plus = if spec.show_sign { "+" } else { "" };

    if spec.has_width && spec.width > displayed.len() + plus.len() {
        let pad = spec.width - displayed.len() - plus.len();
        let fill = if spec.zero_pad { '0' } else { ' ' };
        if spec.left_justify {
            output.push_str(plus);
            output.push_str(displayed);
            for _ in 0..pad {
                output.push(fill);
            }
        } else {
            for _ in 0..pad {
                output.push(fill);
            }
            output.push_str(plus);
            output.push_str(displayed);
        }
    } else {
        output.push_str(plus);
        output.push_str(displayed);
    }
}

// --- Integer formatting ---

fn apply_int_format<N: Display + PartialOrd + Default>(
    output: &mut String,
    n: N,
    spec: &FormatSpec,
) {
    if !spec.has_width && !spec.show_sign {
        let _ = write!(output, "{n}");
        return;
    }

    let negative = n < N::default();
    let plus = if spec.show_sign && !negative { "+" } else { "" };
    let formatted = format!("{n}");
    let core = format!("{plus}{formatted}");

    if spec.has_width && spec.width > core.len() {
        let pad = spec.width - core.len();
        if spec.zero_pad && !spec.left_justify {
            // Zero-pad: sign before zeros
            if negative {
                output.push('-');
                let digits = formatted.strip_prefix('-').unwrap_or(&formatted);
                let pad = spec.width - 1 - digits.len() - plus.len();
                output.push_str(plus);
                for _ in 0..pad {
                    output.push('0');
                }
                output.push_str(digits);
            } else {
                output.push_str(plus);
                for _ in 0..pad {
                    output.push('0');
                }
                output.push_str(&formatted);
            }
        } else if spec.left_justify {
            output.push_str(&core);
            for _ in 0..pad {
                output.push(if spec.zero_pad { '0' } else { ' ' });
            }
        } else {
            for _ in 0..pad {
                output.push(' ');
            }
            output.push_str(&core);
        }
    } else {
        output.push_str(&core);
    }
}

// --- Hex formatting (legacy: always uppercase) ---

fn apply_hex_format(output: &mut String, n: u64, spec: &FormatSpec) {
    let plus = if spec.show_sign { "+" } else { "" };

    if !spec.has_width {
        output.push_str(plus);
        if spec.alternate {
            output.push_str("0x");
        }
        let _ = write!(output, "{n:X}");
        return;
    }

    // Legacy quirk: both %x and %X produce uppercase hex
    let hex_str = if spec.alternate {
        format!("0x{n:X}")
    } else {
        format!("{n:X}")
    };

    let core = format!("{plus}{hex_str}");

    if spec.has_width && spec.width > core.len() {
        let pad = spec.width - core.len();
        if spec.zero_pad && !spec.left_justify {
            output.push_str(plus);
            if spec.alternate {
                // Old pipeline bug: format!("{:0>#width$X}") zero-pads the entire
                // string including the "0x" prefix from the left.
                let hex_str_alt = format!("0x{n:X}");
                for _ in 0..spec.width.saturating_sub(plus.len() + hex_str_alt.len()) {
                    output.push('0');
                }
                output.push_str(&hex_str_alt);
            } else {
                for _ in 0..pad {
                    output.push('0');
                }
                let _ = write!(output, "{n:X}");
            }
        } else if spec.left_justify {
            output.push_str(&core);
            for _ in 0..pad {
                output.push(if spec.zero_pad { '0' } else { ' ' });
            }
        } else {
            for _ in 0..pad {
                output.push(' ');
            }
            output.push_str(&core);
        }
    } else {
        output.push_str(&core);
    }
}

// --- Octal formatting ---

fn apply_octal_format(output: &mut String, n: u64, spec: &FormatSpec) {
    let plus = if spec.show_sign { "+" } else { "" };

    // Legacy: uses Rust's `#o` which gives `0o` prefix
    let oct_str = if spec.alternate {
        format!("{n:#o}")
    } else {
        format!("{n:o}")
    };

    let core = format!("{plus}{oct_str}");

    if spec.has_width && spec.width > core.len() {
        let pad = spec.width - core.len();
        if spec.zero_pad && !spec.left_justify {
            output.push_str(plus);
            if spec.alternate {
                output.push_str("0o");
                let digits = oct_str.strip_prefix("0o").unwrap_or(&oct_str);
                for _ in 0..spec.width.saturating_sub(plus.len() + 2 + digits.len()) {
                    output.push('0');
                }
                output.push_str(digits);
            } else {
                for _ in 0..pad {
                    output.push('0');
                }
                output.push_str(&oct_str);
            }
        } else if spec.left_justify {
            output.push_str(&core);
            for _ in 0..pad {
                output.push(if spec.zero_pad { '0' } else { ' ' });
            }
        } else {
            for _ in 0..pad {
                output.push(' ');
            }
            output.push_str(&core);
        }
    } else {
        output.push_str(&core);
    }
}

// --- Float formatting ---

fn apply_float_format(output: &mut String, f: f64, spec: &FormatSpec) {
    let plus = if spec.show_sign && (f >= 0.0 || f.is_nan()) {
        "+"
    } else {
        ""
    };

    let formatted = if spec.has_precision && spec.precision != 0 {
        format!("{f:.prec$}", prec = spec.precision)
    } else {
        legacy_natural_float(f)
    };

    let core = format!("{plus}{formatted}");

    if spec.has_width && spec.width > core.len() {
        let pad = spec.width - core.len();
        if spec.zero_pad && !spec.left_justify {
            // Sign before zeros
            if f < 0.0 {
                output.push('-');
                let digits = formatted.strip_prefix('-').unwrap_or(&formatted);
                output.push_str(plus);
                for _ in 0..spec.width.saturating_sub(1 + plus.len() + digits.len()) {
                    output.push('0');
                }
                output.push_str(digits);
            } else {
                output.push_str(plus);
                for _ in 0..pad {
                    output.push('0');
                }
                output.push_str(&formatted);
            }
        } else if spec.left_justify {
            output.push_str(&core);
            for _ in 0..pad {
                output.push(' ');
            }
        } else {
            for _ in 0..pad {
                output.push(' ');
            }
            output.push_str(&core);
        }
    } else {
        output.push_str(&core);
    }
}

fn legacy_natural_float(f: f64) -> String {
    // Old pipeline double-converts: format to string, count decimal digits, reformat with that
    // precision. This can round differently than direct formatting.
    let initial = format!("{f}");
    let decimal_digits = initial
        .find('.')
        .map(|pos| initial.len() - pos - 1)
        .unwrap_or(0);
    format!("{f:.decimal_digits$}")
}

// ---------------------------------------------------------------------------
// Specifier parsing
// ---------------------------------------------------------------------------

/// Parse a format specifier starting after `%`. Returns (`FormatSpec`, `bytes_consumed`, `has_dynamic_width`).
/// `bytes` is the format string slice starting right after `%`.
fn parse_specifier(bytes: &[u8]) -> (FormatSpec, usize, bool) {
    let at = |pos: usize| bytes.get(pos).copied();
    let mut pos = 0;
    let mut spec = FormatSpec::new('\0');
    let mut has_dynamic_width = false;

    // 1. Flags
    while let Some(byte) = at(pos) {
        match byte {
            b'-' => spec.left_justify = true,
            b'+' => spec.show_sign = true,
            b'#' => spec.alternate = true,
            b'0' => spec.zero_pad = true,
            b' ' => {} // space flag — consumed but ignored
            _ => break,
        }
        pos += 1;
    }

    // 2. Width
    if at(pos) == Some(b'*') {
        has_dynamic_width = true;
        pos += 1;
    } else if let Some(w) = parse_digits(bytes, &mut pos) {
        spec.width = w;
        spec.has_width = true;
    }

    // 3. Precision
    if at(pos) == Some(b'.') {
        // Precision may not have an additional value
        // Example: %.f or %.lf is valid precision. The precision value is 0
        pos += 1;
        spec.has_precision = true;
        if at(pos) == Some(b'*') {
            // Dynamic precision — will be filled from precision item
            pos += 1;
        } else if let Some(p) = parse_digits(bytes, &mut pos) {
            spec.precision = p;
        }
    }

    // 4. Length modifier (consumed but ignored)
    if let Some(modifier) = at(pos).filter(|&b| is_length_modifier_start(b as char)) {
        pos += 1;
        // Handle hh, ll (two-char modifiers)
        if matches!(modifier, b'h' | b'l') && at(pos) == Some(modifier) {
            pos += 1;
        }
    }

    // 5. Conversion type
    if let Some(conversion) = at(pos).map(char::from).filter(|&c| is_conversion_char(c)) {
        spec.conversion = conversion;
        pos += 1;
    }

    (spec, pos, has_dynamic_width)
}

/// Consume the ASCII digits starting at `pos` and parse them.
/// Returns `None` when there are no digits (or they overflow `usize`).
fn parse_digits(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let rest = bytes.get(*pos..).unwrap_or_default();
    let count = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    *pos += count;
    std::str::from_utf8(rest.get(..count)?).ok()?.parse().ok()
}

// ---------------------------------------------------------------------------
// format_message — main entry point
// ---------------------------------------------------------------------------

/// Format a printf-style log message by substituting items into the format string.
///
/// Returns an owned `String` — this is where the pipeline transitions from
/// zero-copy borrowed data to owned formatted output.
pub fn format_message(format_string: Option<&str>, items: &[RawFirehoseItem<'_>]) -> String {
    let mut result = String::new();
    format_message_into(&mut result, format_string, items);
    result
}

/// Like [`format_message`], but appends the message to `result`, so a caller
/// can reuse one buffer across messages.
pub fn format_message_into(
    result: &mut String,
    format_string: Option<&str>,
    items: &[RawFirehoseItem<'_>],
) {
    let fmt = match format_string {
        None => {
            result.push_str("<missing format string>");
            return;
        }
        Some("") => {
            // Empty format string → return first item as string (if any)
            if let Some(first) = items.first() {
                result.push_str(&item_to_string(first));
            }
            return;
        }
        Some(s) => s,
    };

    let bytes = fmt.as_bytes();
    result.reserve(bytes.len());
    let mut pos = 0;
    let mut item_index: usize = 0;

    while let Some(&byte) = bytes.get(pos) {
        if byte != b'%' {
            // Copy the literal run up to the next '%' in one go.
            let run_end = bytes
                .get(pos..)
                .and_then(|rest| rest.iter().position(|&b| b == b'%'))
                .map_or(bytes.len(), |i| pos + i);
            if let Some(run) = fmt.get(pos..run_end) {
                result.push_str(run);
                pos = run_end;
                continue;
            }
            if byte < 0x80 {
                // ASCII byte — safe to cast directly
                result.push(byte as char);
                pos += 1;
            } else {
                // Multi-byte UTF-8: decode the full character
                if let Some(ch) = fmt.get(pos..).and_then(|rest| rest.chars().next()) {
                    result.push(ch);
                    pos += ch.len_utf8();
                } else {
                    result.push(byte as char);
                    pos += 1;
                }
            }
            continue;
        }

        // We have a '%'
        pos += 1; // skip '%'
        let Some(&byte) = bytes.get(pos) else {
            result.push('%');
            break;
        };

        // %% → literal %
        if byte == b'%' {
            result.push('%');
            pos += 1;
            continue;
        }

        // % followed by space → literal "% "
        if byte == b' ' {
            result.push('%');
            result.push(' ');
            pos += 1;
            continue;
        }

        // %{...} → Apple-annotated specifier
        if byte == b'{' {
            let (consumed, annotation, closed) = parse_apple_annotation(bytes, pos);
            pos += consumed;

            if !closed {
                skip_precision_items(items, &mut item_index);
                if item_index >= items.len() {
                    result.push_str("<Missing message data>");
                } else {
                    let mut spec = FormatSpec::new(
                        annotation
                            .as_bytes()
                            .last()
                            .copied()
                            .map(char::from)
                            .unwrap_or('\0'),
                    );
                    spec.has_width = false;
                    format_annotated_item(result, &annotation, &spec, items, &mut item_index);
                }
                continue;
            }

            // If '}' is last char (no conversion type after it) → emit literal
            let next = bytes.get(pos).copied();
            if !next.is_some_and(|b| is_conversion_char(b as char)) {
                // Old pipeline regex only recognizes [-+0#] as flags (no space), digits,
                // and `*` as valid chars after `}` in annotated specifiers. Anything else
                // (space, `.` without preceding width, etc.) causes the regex to match
                // only `%{annotation}` with `}` as conversion → treated as literal.
                // Pipeline regex after `}`: flags [-+0#], width [\d*], precision
                // \.(?:\d+|\*)?, length modifiers [hlwIztq], then conversion. The digits
                // after the precision dot are optional, so a bare `.` is valid; space is not.
                let is_valid_spec_start = matches!(
                    next,
                    Some(
                        b'-' | b'+' | b'0' | b'#' | b'*' | b'.' | b'1'
                            ..=b'9' | b'h' | b'l' | b'w' | b'I' | b'z' | b't' | b'q'
                    )
                );

                if !is_valid_spec_start {
                    // Emit as literal — old pipeline treats this as typeless annotation
                    result.push('%');
                    result.push('{');
                    result.push_str(&annotation);
                    result.push('}');
                    continue;
                }

                // Check for flags/width/length before potential conversion
                let (spec, spec_consumed, _dynamic) =
                    parse_specifier(bytes.get(pos..).unwrap_or_default());

                if spec.conversion == '\0' {
                    // No valid conversion found → emit literal
                    result.push('%');
                    result.push('{');
                    result.push_str(&annotation);
                    result.push('}');
                    continue;
                }
                pos += spec_consumed;

                // We have a conversion after annotation+flags
                format_annotated_item(result, &annotation, &spec, items, &mut item_index);
                continue;
            }

            // Parse the specifier after annotation
            let (spec, spec_consumed, _has_dynamic_width) =
                parse_specifier(bytes.get(pos..).unwrap_or_default());
            pos += spec_consumed;

            if spec.conversion == '\0' {
                // No valid conversion → literal
                result.push('%');
                result.push('{');
                result.push_str(&annotation);
                result.push('}');
                continue;
            }

            format_annotated_item(result, &annotation, &spec, items, &mut item_index);
            continue;
        }

        // Plain specifier
        let (spec, spec_consumed, has_dynamic_width) =
            parse_specifier(bytes.get(pos..).unwrap_or_default());
        pos += spec_consumed;

        if spec.conversion == '\0' {
            // Not a valid specifier, emit raw
            result.push('%');
            continue;
        }

        // Skip precision items
        skip_precision_items(items, &mut item_index);

        if item_index >= items.len() {
            result.push_str("<Missing message data>");
            continue;
        }

        // Handle dynamic width
        let mut spec = spec;
        if has_dynamic_width {
            handle_dynamic_width(items, &mut item_index, &mut spec);
        }

        let Some(item) = items.get(item_index) else {
            result.push_str("<Missing message data>");
            continue;
        };

        // Check for private
        if matches!(item.value, RawItemValue::Private { .. }) {
            result.push_str("<private>");
            item_index += 1;
            continue;
        }

        apply_format(result, item, &spec);
        item_index += 1;
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_apple_annotation(bytes: &[u8], start: usize) -> (usize, Cow<'_, str>, bool) {
    // start points at '{', scan to '}'
    let rest = bytes.get(start + 1..).unwrap_or_default(); // skip '{'
    let annotation_len = rest.iter().take_while(|&&b| b != b'}').count();
    let raw = rest.get(..annotation_len).unwrap_or_default();
    // Bytes map to chars one-to-one (Latin-1); ASCII, the common case, is borrowed as-is.
    let annotation = match std::str::from_utf8(raw) {
        Ok(s) if raw.is_ascii() => Cow::Borrowed(s),
        _ => Cow::Owned(raw.iter().map(|&b| b as char).collect()),
    };
    let closed = annotation_len < rest.len();
    // '{' + annotation + '}' (if closed)
    let consumed = 1 + annotation_len + usize::from(closed);
    (consumed, annotation, closed)
}

fn skip_precision_items(items: &[RawFirehoseItem<'_>], item_index: &mut usize) {
    while items
        .get(*item_index)
        .is_some_and(|item| item.item_type == RawItemKind::Precision)
    {
        *item_index += 1;
    }
}

fn handle_dynamic_width(
    items: &[RawFirehoseItem<'_>],
    item_index: &mut usize,
    spec: &mut FormatSpec,
) {
    if let Some(item) = items.get(*item_index)
        && item.item_type == RawItemKind::Number
        && item.item_size == 0
    {
        spec.width = item.item_size as usize;
        spec.has_width = true;
        *item_index += 1;
    }
}

fn format_annotated_item(
    result: &mut String,
    annotation: &str,
    spec: &FormatSpec,
    items: &[RawFirehoseItem<'_>],
    item_index: &mut usize,
) {
    // Skip precision items
    skip_precision_items(items, item_index);

    let Some(item) = items.get(*item_index) else {
        result.push_str("<Missing message data>");
        return;
    };

    // Check for private
    if matches!(item.value, RawItemValue::Private { .. }) {
        result.push_str("<private>");
        *item_index += 1;
        return;
    }

    // A masked hash (kind 0xf2, logged with `mask.hash`) stands for a value that is not in
    // the log: show its bytes as base64, without decoding or formatting.
    if item.item_type == RawItemKind::BaseRaw {
        if let RawItemValue::Bytes(bytes) = item.value {
            base64::engine::general_purpose::STANDARD.encode_string(bytes, result);
        }
        *item_index += 1;
        return;
    }

    // Apple decoder (e.g. `%{network:in_addr}d`, `%{uuid_t}s`): writes the decoded value
    // or the decoder's error. Without one, the value is formatted normally.
    if let Some(decoder) = find_decoder(annotation) {
        decoder.write(result, &item.value);
        *item_index += 1;
        return;
    }

    // Normal formatting
    apply_format(result, item, spec);

    // Signpost annotation
    if annotation.contains("signpost") {
        let signpost_meta = extract_signpost_metadata(annotation);
        result.push_str(" (");
        result.push_str(&signpost_meta);
        result.push(')');
    }

    *item_index += 1;
}

fn extract_signpost_metadata(annotation: &str) -> String {
    // Annotation format: "public,signpost.description:attribute" or "signpost.telemetry:number1,name=..."
    // Extract the signpost part
    let mut parts = annotation.split(',');
    let first = parts.next().unwrap_or(annotation);
    if annotation.starts_with("signpost") || annotation.starts_with("sign") {
        // signpost is the first element
        first.trim().to_string()
    } else if let Some(part) = parts.next() {
        part.trim().to_string()
    } else {
        annotation.to_string()
    }
}

fn item_to_string(item: &RawFirehoseItem<'_>) -> String {
    match &item.value {
        RawItemValue::Str(s) => (*s).to_string(),
        RawItemValue::I64(n) => n.to_string(),
        RawItemValue::U64(n) => n.to_string(),
        RawItemValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        RawItemValue::Private { .. } => "<private>".to_string(),
        RawItemValue::Empty | RawItemValue::Pending => String::new(),
        RawItemValue::Null => String::from("(null)"),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunks::firehose::item::RawItemValue::{Bytes, Empty, I64, Null, Pending, Str, U64};
    use crate::chunks::firehose::item::{RawFirehoseItem, RawItemValue};
    use test_case::test_case;

    fn str_item(s: &str) -> RawFirehoseItem<'_> {
        RawFirehoseItem {
            item_type: RawItemKind::String,
            item_size: s.len() as u16,
            value: RawItemValue::Str(s),
        }
    }

    fn i64_item(n: i64) -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::Number,
            item_size: 8,
            value: RawItemValue::I64(n),
        }
    }

    fn u64_item(n: u64) -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::Number,
            item_size: 8,
            value: RawItemValue::U64(n),
        }
    }

    fn private_item() -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::PrivateNumber,
            item_size: 0,
            value: RawItemValue::Private {
                raw_item_type: 0x01,
            },
        }
    }

    fn null_item() -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::Object,
            item_size: 0,
            value: RawItemValue::Null,
        }
    }

    fn empty_zero_size_str_item() -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::String,
            item_size: 0,
            value: RawItemValue::Str(""),
        }
    }

    fn precision_item() -> RawFirehoseItem<'static> {
        RawFirehoseItem {
            item_type: RawItemKind::Precision,
            item_size: 4,
            value: RawItemValue::Empty,
        }
    }

    // --- Integer/hex/octal/char/error: single i64 item ---

    #[test_case("count: %d", 42  => "count: 42" ; "integer")]
    #[test_case("%x", 255        => "FF" ; "hex uppercase")]
    #[test_case("%#x", 255       => "0xFF" ; "hex alternate")]
    #[test_case("%04d", 2        => "0002" ; "zero pad width")]
    #[test_case("%+d", 42        => "+42" ; "plus sign")]
    #[test_case("%c", 65         => "A" ; "char")]
    #[test_case("err: %m", 2     => "err: No such file or directory" ; "error code")]
    #[test_case("%+04d", 2       => "+002" ; "plus zero pad width")]
    #[test_case("%d", -248       => "-248" ; "negative int")]
    #[test_case("%x", 10         => "A" ; "hex lowercase spec uppercase output")]
    #[test_case("%#4x", 2        => " 0x2" ; "hex hashtag width")]
    #[test_case("%#04o", 100     => "0o144" ; "octal hashtag zero pad")]
    #[test_case("%lld", 42       => "42" ; "length modifier ignored")]
    fn test_format_int(fmt: &str, n: i64) -> String {
        format_message(Some(fmt), &[i64_item(n)])
    }

    // Number items are stored sign-extended: `%u`, `%x` and `%o` read them as unsigned, at
    // the item's width.
    #[test_case("%u", 1, -1           => "255" ; "unsigned 1 byte")]
    #[test_case("%u", 2, -1           => "65535" ; "unsigned 2 bytes")]
    #[test_case("%u", 4, -1           => "4294967295" ; "unsigned 4 bytes")]
    #[test_case("%u", 8, -1           => "18446744073709551615" ; "unsigned 8 bytes")]
    #[test_case("%5u", 1, -1          => "  255" ; "unsigned width")]
    #[test_case("%x", 4, -1           => "FFFFFFFF" ; "hex 4 bytes")]
    #[test_case("%x", 4, -536_870_206 => "E00002C2" ; "hex 4 bytes error code")]
    #[test_case("%x", 8, -1           => "FFFFFFFFFFFFFFFF" ; "hex 8 bytes")]
    #[test_case("%08x", 2, -2         => "0000FFFE" ; "hex zero pad")]
    #[test_case("%o", 2, -1           => "177777" ; "octal 2 bytes")]
    #[test_case("%d", 4, -1           => "-1" ; "signed 4 bytes")]
    fn test_format_unsigned(fmt: &str, item_size: u16, n: i64) -> String {
        let item = RawFirehoseItem {
            item_type: RawItemKind::Number,
            item_size,
            value: RawItemValue::I64(n),
        };
        format_message(Some(fmt), &[item])
    }

    #[test]
    fn test_format_unsigned_u64() {
        assert_eq!(
            format_message(Some("%llu"), &[u64_item(u64::MAX)]),
            "18446744073709551615"
        );
    }

    #[test]
    fn octal() {
        let result = format_message(Some("%o"), &[i64_item(493)]);
        assert_eq!(result, "755");
    }

    #[test]
    fn octal_zero_pad() {
        let result = format_message(Some("%07o"), &[i64_item(100)]);
        assert_eq!(result, "0000144");
    }

    // --- Float: single i64 item (bits), literal expected ---

    #[test_case("%f", 4_614_253_070_214_989_087      => "3.14" ; "basic float")]
    #[test_case("%.2f", 4_614_253_070_214_989_087    => "3.14" ; "float precision")]
    #[test_case("%.0f", 4_645_604_456_808_463_729    => "392.04" ; "zero precision natural")]
    #[test_case("%f", -4_611_686_018_427_387_904     => "-2" ; "negative float")]
    #[test_case("%+09.4f", 4_570_111_009_880_014_848 => "+000.0035" ; "plus zero pad")]
    #[test_case("%9.4f", 4_570_111_009_880_014_848   => "   0.0035" ; "space pad")]
    #[test_case("%-8.4f", 4_570_111_009_880_014_848  => "0.0035  " ; "left justify")]
    fn test_format_float(fmt: &str, bits: i64) -> String {
        format_message(Some(fmt), &[i64_item(bits)])
    }

    // --- Float: expected computed from bits (Rust default display) ---

    #[test_case("%f", 4_614_286_721_111_404_799  ; "no precision natural")]
    #[test_case("%f", -4_484_628_366_119_329_180 ; "negative float natural")]
    fn test_format_float_natural(fmt: &str, bits: i64) {
        let value = f64::from_bits(bits as u64);
        let initial = value.to_string();
        let decimal_digits = initial
            .find('.')
            .map(|pos| initial.len() - pos - 1)
            .unwrap_or(0);
        let expected = format!("{value:.decimal_digits$}");
        let result = format_message(Some(fmt), &[i64_item(bits)]);
        assert_eq!(result, expected);
    }

    // --- String: single str item ---

    #[test_case("%s start", "hello" => "hello start" ; "basic string")]
    #[test_case("%-10s|", "hi"     => "hi        |" ; "left justify")]
    #[test_case("%.3s", "hello"    => "hel" ; "string precision")]
    #[test_case("%.0s", "hello"    => "hello" ; "zero string precision")]
    #[test_case("%.2s", "aé"       => "a" ; "string precision inside a character")]
    #[test_case("%.1s", "é"        => "" ; "string precision inside the first character")]
    #[test_case("%.3s", "aé"       => "aé" ; "string precision after a character")]
    #[test_case("%{public}s", "hi" => "hi" ; "apple public")]
    #[test_case("value: %@", "objc_value" => "value: objc_value" ; "at sign")]
    #[test_case(
    "opendirectoryd (build %{public}s) launched...", "796.100"
    => "opendirectoryd (build 796.100) launched..." ; "legacy public substitution"
  )]
    fn test_format_str(fmt: &str, s: &str) -> String {
        format_message(Some(fmt), &[str_item(s)])
    }

    // --- No-items tests ---

    #[test_case(Some("100%% done")  => "100% done" ; "literal percent")]
    #[test_case(Some("")            => "" ; "empty both")]
    #[test_case(None                => "<missing format string>" ; "none format")]
    #[test_case(Some("hello world") => "hello world" ; "no specifiers")]
    #[test_case(Some("end%")        => "end%" ; "percent at end")]
    #[test_case(Some("%{public}")   => "%{public}" ; "typeless annotation")]
    fn test_format_no_items(fmt: Option<&str>) -> String {
        format_message(fmt, &[])
    }

    // --- Edge cases (multi-item, special item types) ---

    #[test]
    fn test_private_item() {
        let result = format_message(Some("%{public}s"), &[private_item()]);
        assert_eq!(result, "<private>");
        // A private value is never decoded.
        let result = format_message(Some("%{bool}d"), &[private_item()]);
        assert_eq!(result, "<private>");
    }

    #[test]
    fn test_null_item() {
        let result = format_message(Some("%@"), &[null_item()]);
        assert_eq!(result, "(null)");
    }

    #[test]
    fn test_zero_size_string_item() {
        let result = format_message(Some("%s"), &[empty_zero_size_str_item()]);
        assert_eq!(result, "(null)");
    }

    #[test]
    fn test_missing_items() {
        let result = format_message(Some("%s %s"), &[str_item("hello")]);
        assert_eq!(result, "hello <Missing message data>");
    }

    #[test]
    fn test_multiple_specs() {
        let items = [str_item("x"), i64_item(5)];
        let result = format_message(Some("%s=%d"), &items);
        assert_eq!(result, "x=5");
    }

    #[test]
    fn test_signpost_annotation() {
        let result = format_message(
            Some("%{public,signpost.description:attr}d"),
            &[i64_item(42)],
        );
        assert_eq!(result, "42 (signpost.description:attr)");
    }

    #[test]
    fn test_empty_format_with_items() {
        let result = format_message(Some(""), &[str_item("val")]);
        assert_eq!(result, "val");
    }

    #[test]
    fn test_precision_item_skip() {
        let items = [precision_item(), i64_item(42)];
        let result = format_message(Some("%d"), &items);
        assert_eq!(result, "42");
    }

    #[test]
    fn test_u64_as_int() {
        let result = format_message(Some("%d"), &[u64_item(200)]);
        assert_eq!(result, "200");
    }

    #[test]
    fn test_multiple_mixed() {
        let items = [
            str_item("DCPAVSimpleVideoInterface"),
            str_item("setColorElement"),
            i64_item(89),
        ];
        let result = format_message(Some("%s::%s width = %u"), &items);
        assert_eq!(
            result,
            "DCPAVSimpleVideoInterface::setColorElement width = 89"
        );
    }

    /// Upstream #151 `test_format_firehose_log_message_tricky`: `%p` renders as
    /// uppercase hex with no `0x`, and the trailing bare `%.f` is a specifier
    /// with precision 0 rather than a literal.
    #[test]
    fn test_format_message_tricky() {
        let fmt = "<%{public}@:%p> creating new multiplexing view controller controller \
                   <%{public}@:%p> for %{public}@ at level: %.f";
        let items = [
            str_item("SBHMultiplexingManager"),
            u64_item(936_749_223_363_120_960),
            str_item("SBHMultiplexingViewController"),
            u64_item(1_008_806_817_370_365_440),
            str_item("D8F2438E-AACF-4ED9-AD47-F5A1598215C7"),
            u64_item(0),
        ];
        assert_eq!(
            format_message(Some(fmt), &items),
            "<SBHMultiplexingManager:D0000749E2E8F40> creating new multiplexing view controller \
             controller <SBHMultiplexingViewController:E0000749C5A5E00> for \
             D8F2438E-AACF-4ED9-AD47-F5A1598215C7 at level: 0"
        );
    }

    /// Upstream #153 `test_format_firehose_log_message_tricky_precision`: a bare
    /// `%.f` renders the natural float (240), not a literal.
    #[test]
    fn test_format_message_tricky_precision() {
        let fmt = "%p - ProcessThrottlerTimedActivity::activityTimedOut: %{public}s \
                   (timeout: %.f sec)";
        let items = [
            i64_item(4_833_657_296),
            str_item("View was recently visible"),
            i64_item(4_642_648_265_865_560_064),
        ];
        assert_eq!(
            format_message(Some(fmt), &items),
            "1201BC1D0 - ProcessThrottlerTimedActivity::activityTimedOut: \
             View was recently visible (timeout: 240 sec)"
        );
    }

    /// What the annotation's decoder writes for the item, `None` when no decoder applies.
    fn decoded(annotation: &str, item: &RawFirehoseItem<'_>) -> Option<String> {
        find_decoder(annotation).map(|decoder| {
            let mut out = String::new();
            decoder.write(&mut out, &item.value);
            out
        })
    }

    /// Pins what the decoders write for each annotation and raw value.
    ///
    /// Each decoder gets its real value type first (from the test logarchives), then values
    /// of unexpected types: the old pipeline turned every value into a string before
    /// decoding, so these show what that produced. `None`: no decoder, the value is
    /// formatted normally.
    // Annotation matching
    #[test_case("BOOL, bool", I64(0), Some("NO"); "first token selects ObjC BOOL")] // the first token with a decoder selects it
    #[test_case("bool, BOOL", I64(0), Some("false"); "first token selects bool")]
    #[test_case("public, bool, name=state", I64(1), Some("true"); "decoder token among others")]
    #[test_case("public, errno", I64(2), Some("No such file or directory"); "decoder token after privacy")] // any token can select a decoder
    #[test_case("public, boolean", I64(1), None; "token matches exactly")] // a token must match exactly, not a part of it
    // Empty-like values
    #[test_case("network:sockaddr", Pending, Some("Missing data: the log entry is truncated"); "network:sockaddr pending")]
    #[test_case("network:sockaddr", Null, Some("<NULL>"); "network:sockaddr null")]
    #[test_case("bool", Pending, Some("true"); "bool pending")]
    #[test_case("bool", Null, Some("true"); "bool null")]
    // No decoder
    #[test_case("public", Str("x"), None; "no decoder public")]
    #[test_case("private, sensitive", I64(1), None; "no decoder private sensitive")]
    #[test_case("public, location:escape_only", Str("x"), None; "no decoder location escape only")]
    #[test_case("signpost.description:begin_time", I64(1), None; "no decoder signpost")]
    // BOOL
    #[test_case("BOOL", I64(0), Some("NO"); "BOOL (ObjC) i64")]
    #[test_case("BOOL", U64(0), Some("NO"); "BOOL (ObjC) u64")]
    #[test_case("BOOL", Bytes(&[1, 0, 0, 0]), Some("YES"); "BOOL (ObjC) bytes")]
    #[test_case("BOOL", Str("2"), Some("YES"); "BOOL (ObjC) int string")]
    #[test_case("BOOL", Str("abc"), Some("YES"); "BOOL (ObjC) string")]
    #[test_case("BOOL", Empty, Some("YES"); "BOOL (ObjC) empty")]
    // bool
    #[test_case("bool", I64(1), Some("true"); "bool i64")]
    #[test_case("bool", U64(1), Some("true"); "bool u64")]
    #[test_case("bool", Bytes(&[1, 0, 0, 0]), Some("true"); "bool bytes")]
    #[test_case("bool", Str("2"), Some("true"); "bool int string")]
    #[test_case("bool", Str("abc"), Some("true"); "bool string")]
    #[test_case("bool", Empty, Some("true"); "bool empty")]
    // darwin.errno
    #[test_case("darwin.errno", I64(1), Some("Operation not permitted"); "darwin.errno i64")]
    #[test_case("darwin.errno", U64(1), Some("Operation not permitted"); "darwin.errno u64")]
    #[test_case("darwin.errno", U64(u64::MAX), Some("Restart syscall"); "darwin.errno u64 max")] // a logged -1, as `%d` prints it
    #[test_case("darwin.errno", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "darwin.errno bytes")]
    #[test_case("darwin.errno", Str("2"), Some("No such file or directory"); "darwin.errno int string")]
    #[test_case("darwin.errno", Str("abc"), Some("Unexpected value type: expected an integer"); "darwin.errno string")]
    #[test_case("darwin.errno", Empty, Some("Unexpected value type: expected an integer"); "darwin.errno empty")]
    // mach.errno
    #[test_case("mach.errno", I64(268435459), Some("(ipc/send) invalid destination port"); "mach.errno i64")]
    #[test_case("mach.errno", U64(268435459), Some("(ipc/send) invalid destination port"); "mach.errno u64")]
    #[test_case("mach.errno", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mach.errno bytes")]
    #[test_case("mach.errno", Str("2"), Some("Unknown mach errno: 2"); "mach.errno int string")]
    #[test_case("mach.errno", Str("abc"), Some("Unexpected value type: expected an integer"); "mach.errno string")]
    #[test_case("mach.errno", Empty, Some("Unexpected value type: expected an integer"); "mach.errno empty")]
    // errno
    #[test_case("errno", I64(2), Some("No such file or directory"); "errno i64")]
    #[test_case("errno", U64(2), Some("No such file or directory"); "errno u64")]
    #[test_case("errno", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "errno bytes")]
    #[test_case("errno", Str("2"), Some("No such file or directory"); "errno int string")]
    #[test_case("errno", Str("abc"), Some("Unexpected value type: expected an integer"); "errno string")]
    #[test_case("errno", Empty, Some("Unexpected value type: expected an integer"); "errno empty")]
    // darwin.mode
    #[test_case("darwin.mode", I64(448), Some("-rwx------"); "darwin.mode i64")]
    #[test_case("darwin.mode", U64(448), Some("-rwx------"); "darwin.mode u64")]
    #[test_case("darwin.mode", Bytes(&[1, 0, 0, 0]), Some("----------"); "darwin.mode bytes")]
    #[test_case("darwin.mode", Str("2"), Some("--------w-"); "darwin.mode int string")]
    #[test_case("darwin.mode", Str("abc"), Some("----------"); "darwin.mode string")]
    #[test_case("darwin.mode", Empty, Some("----------"); "darwin.mode empty")]
    // odtypes:ODError
    #[test_case("odtypes:ODError", I64(2), Some("Not Found"); "odtypes:ODError i64")]
    #[test_case("odtypes:ODError", U64(2), Some("Not Found"); "odtypes:ODError u64")]
    #[test_case("odtypes:ODError", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "odtypes:ODError bytes")]
    #[test_case("odtypes:ODError", Str("2"), Some("Not Found"); "odtypes:ODError int string")]
    #[test_case("odtypes:ODError", Str("abc"), Some("Unexpected value type: expected an integer"); "odtypes:ODError string")]
    #[test_case("odtypes:ODError", Empty, Some("Unexpected value type: expected an integer"); "odtypes:ODError empty")]
    // odtypes:mbridtype
    #[test_case("odtypes:mbridtype", I64(6), Some("UUID"); "odtypes:mbridtype i64")]
    #[test_case("odtypes:mbridtype", U64(6), Some("UUID"); "odtypes:mbridtype u64")]
    #[test_case("odtypes:mbridtype", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "odtypes:mbridtype bytes")]
    #[test_case("odtypes:mbridtype", Str("2"), Some("2"); "odtypes:mbridtype int string")]
    #[test_case("odtypes:mbridtype", Str("abc"), Some("Unexpected value type: expected an integer"); "odtypes:mbridtype string")]
    #[test_case("odtypes:mbridtype", Empty, Some("Unexpected value type: expected an integer"); "odtypes:mbridtype empty")]
    // location:CLClientAuthorizationStatus
    #[test_case("location:CLClientAuthorizationStatus", I64(2), Some("Denied"); "location:CLClientAuthorizationStatus i64")]
    #[test_case("location:CLClientAuthorizationStatus", U64(2), Some("Denied"); "location:CLClientAuthorizationStatus u64")]
    #[test_case("location:CLClientAuthorizationStatus", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "location:CLClientAuthorizationStatus bytes")]
    #[test_case("location:CLClientAuthorizationStatus", Str("2"), Some("Denied"); "location:CLClientAuthorizationStatus int string")]
    #[test_case("location:CLClientAuthorizationStatus", Str("abc"), Some("Unexpected value type: expected an integer"); "location:CLClientAuthorizationStatus string")]
    #[test_case("location:CLClientAuthorizationStatus", Empty, Some("Unexpected value type: expected an integer"); "location:CLClientAuthorizationStatus empty")]
    // location:CLDaemonStatus_Type::Reachability
    #[test_case("location:CLDaemonStatus_Type::Reachability", I64(2), Some("Reachability Large"); "location:CLDaemonStatus_Type::Reachability i64")]
    #[test_case("location:CLDaemonStatus_Type::Reachability", U64(2), Some("Reachability Large"); "location:CLDaemonStatus_Type::Reachability u64")]
    #[test_case("location:CLDaemonStatus_Type::Reachability", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "location:CLDaemonStatus_Type::Reachability bytes")]
    #[test_case("location:CLDaemonStatus_Type::Reachability", Str("2"), Some("Reachability Large"); "location:CLDaemonStatus_Type::Reachability int string")]
    #[test_case("location:CLDaemonStatus_Type::Reachability", Str("abc"), Some("Unexpected value type: expected an integer"); "location:CLDaemonStatus_Type::Reachability string")]
    #[test_case("location:CLDaemonStatus_Type::Reachability", Empty, Some("Unexpected value type: expected an integer"); "location:CLDaemonStatus_Type::Reachability empty")]
    // location:CLSubHarvesterIdentifier
    #[test_case("location:CLSubHarvesterIdentifier", I64(11), Some("\"Avenger\""); "location:CLSubHarvesterIdentifier i64")]
    #[test_case("location:CLSubHarvesterIdentifier", U64(11), Some("\"Avenger\""); "location:CLSubHarvesterIdentifier u64")]
    #[test_case("location:CLSubHarvesterIdentifier", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "location:CLSubHarvesterIdentifier bytes")]
    #[test_case("location:CLSubHarvesterIdentifier", Str("2"), Some("\"Wifi\""); "location:CLSubHarvesterIdentifier int string")]
    #[test_case("location:CLSubHarvesterIdentifier", Str("abc"), Some("Unexpected value type: expected an integer"); "location:CLSubHarvesterIdentifier string")]
    #[test_case("location:CLSubHarvesterIdentifier", Empty, Some("Unexpected value type: expected an integer"); "location:CLSubHarvesterIdentifier empty")]
    // location:IOMessage
    #[test_case("location:IOMessage", I64(3758097008), Some("CanSystemSleep"); "location:IOMessage i64")]
    #[test_case("location:IOMessage", U64(3758097008), Some("CanSystemSleep"); "location:IOMessage u64")]
    #[test_case("location:IOMessage", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "location:IOMessage bytes")]
    #[test_case("location:IOMessage", Str("2"), Some("Unknown IO Message"); "location:IOMessage int string")]
    #[test_case("location:IOMessage", Str("abc"), Some("Unexpected value type: expected an integer"); "location:IOMessage string")]
    #[test_case("location:IOMessage", Empty, Some("Unexpected value type: expected an integer"); "location:IOMessage empty")]
    // time_t
    #[test_case("time_t", I64(1787468400), Some("2026-08-23T07:00:00Z"); "time_t i64")]
    #[test_case("time_t", U64(1787468400), Some("2026-08-23T07:00:00Z"); "time_t u64")]
    #[test_case("time_t", U64(u64::MAX), Some("1969-12-31T23:59:59Z"); "time_t u64 negative")]
    #[test_case("time_t", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "time_t bytes")]
    #[test_case("time_t", Str("2"), Some("1970-01-01T00:00:02Z"); "time_t int string")]
    #[test_case("time_t", Str("abc"), Some("Failed to parse timestamp"); "time_t string")]
    #[test_case("time_t", Empty, Some("Unexpected value type: expected an integer"); "time_t empty")]
    // mdns:dns.idflags
    #[test_case("mdns:dns.idflags", I64(3199009024), Some("id: 0xBEAD, flags: 0x100 Opcode: QUERY, \n    Query Type: 0,\n    Authoritative Answer Flag: 0, \n    Truncation Flag: 0, \n    Recursion Desired: 1, \n    Recursion Available: 0, \n    Response Code: No Error"); "mdns:dns.idflags i64")]
    #[test_case("mdns:dns.idflags", U64(3199009024), Some("id: 0xBEAD, flags: 0x100 Opcode: QUERY, \n    Query Type: 0,\n    Authoritative Answer Flag: 0, \n    Truncation Flag: 0, \n    Recursion Desired: 1, \n    Recursion Available: 0, \n    Response Code: No Error"); "mdns:dns.idflags u64")]
    #[test_case("mdns:dns.idflags", I64(-1095958272), Some("id: 0xBEAD, flags: 0x100 Opcode: QUERY, \n    Query Type: 0,\n    Authoritative Answer Flag: 0, \n    Truncation Flag: 0, \n    Recursion Desired: 1, \n    Recursion Available: 0, \n    Response Code: No Error"); "mdns:dns.idflags i64 sign-extended")]
    #[test_case("mdns:dns.idflags", I64(1 << 32), Some("Failed to convert ID Flags to int"); "mdns:dns.idflags wider than 32 bits")]
    #[test_case("mdns:dns.idflags", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:dns.idflags bytes")]
    #[test_case("mdns:dns.idflags", Str("2"), Some("id: 0x0, flags: 0x2 Opcode: QUERY, \n    Query Type: 0,\n    Authoritative Answer Flag: 0, \n    Truncation Flag: 0, \n    Recursion Desired: 0, \n    Recursion Available: 0, \n    Response Code: Server Failure"); "mdns:dns.idflags int string")]
    #[test_case("mdns:dns.idflags", Str("abc"), Some("Failed to convert ID Flags to int"); "mdns:dns.idflags string")]
    #[test_case("mdns:dns.idflags", Empty, Some("Unexpected value type: expected an integer"); "mdns:dns.idflags empty")]
    // mdns:rrtype
    #[test_case("mdns:rrtype", I64(1), Some("A"); "mdns:rrtype i64")]
    #[test_case("mdns:rrtype", U64(1), Some("A"); "mdns:rrtype u64")]
    #[test_case("mdns:rrtype", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:rrtype bytes")]
    #[test_case("mdns:rrtype", Str("2"), Some("NS"); "mdns:rrtype int string")]
    #[test_case("mdns:rrtype", Str("abc"), Some("Unexpected value type: expected an integer"); "mdns:rrtype string")]
    #[test_case("mdns:rrtype", Empty, Some("Unexpected value type: expected an integer"); "mdns:rrtype empty")]
    // mdns:nreason
    #[test_case("mdns:nreason", I64(1), Some("no-data"); "mdns:nreason i64")]
    #[test_case("mdns:nreason", U64(1), Some("no-data"); "mdns:nreason u64")]
    #[test_case("mdns:nreason", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:nreason bytes")]
    #[test_case("mdns:nreason", Str("2"), Some("nxdomain"); "mdns:nreason int string")]
    #[test_case("mdns:nreason", Str("abc"), Some("Unexpected value type: expected an integer"); "mdns:nreason string")]
    #[test_case("mdns:nreason", Empty, Some("Unexpected value type: expected an integer"); "mdns:nreason empty")]
    // mdns:protocol
    #[test_case("mdns:protocol", I64(1), Some("UDP"); "mdns:protocol i64")]
    #[test_case("mdns:protocol", U64(1), Some("UDP"); "mdns:protocol u64")]
    #[test_case("mdns:protocol", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:protocol bytes")]
    #[test_case("mdns:protocol", Str("2"), Some("TCP"); "mdns:protocol int string")]
    #[test_case("mdns:protocol", Str("abc"), Some("Unexpected value type: expected an integer"); "mdns:protocol string")]
    #[test_case("mdns:protocol", Empty, Some("Unexpected value type: expected an integer"); "mdns:protocol empty")]
    // mdns:dns.counts
    #[test_case("mdns:dns.counts", I64(281474976710656), Some("Question Count: 1, Answer Record Count: 0, Authority Record Count: 0, Additional Record Count: 0"); "mdns:dns.counts i64")]
    #[test_case("mdns:dns.counts", U64(281474976710656), Some("Question Count: 1, Answer Record Count: 0, Authority Record Count: 0, Additional Record Count: 0"); "mdns:dns.counts u64")]
    #[test_case("mdns:dns.counts", I64(-1), Some("Question Count: 65535, Answer Record Count: 65535, Authority Record Count: 65535, Additional Record Count: 65535"); "mdns:dns.counts i64 negative")]
    #[test_case("mdns:dns.counts", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:dns.counts bytes")]
    #[test_case("mdns:dns.counts", Str("2"), Some("Question Count: 0, Answer Record Count: 0, Authority Record Count: 0, Additional Record Count: 2"); "mdns:dns.counts int string")]
    #[test_case("mdns:dns.counts", Str("abc"), Some("Failed to convert counts to int"); "mdns:dns.counts string")]
    #[test_case("mdns:dns.counts", Empty, Some("Unexpected value type: expected an integer"); "mdns:dns.counts empty")]
    // mdns:addrmv
    #[test_case("mdns:addrmv", I64(1), Some("add"); "mdns:addrmv i64")]
    #[test_case("mdns:addrmv", U64(1), Some("add"); "mdns:addrmv u64")]
    #[test_case("mdns:addrmv", Bytes(&[1, 0, 0, 0]), Some("rmv"); "mdns:addrmv bytes")]
    #[test_case("mdns:addrmv", Str("2"), Some("add"); "mdns:addrmv int string")]
    #[test_case("mdns:addrmv", Str("abc"), Some("rmv"); "mdns:addrmv string")]
    #[test_case("mdns:addrmv", Empty, Some("rmv"); "mdns:addrmv empty")]
    // mdns:addrmv_upper
    #[test_case("mdns:addrmv_upper", I64(1), Some("ADD"); "mdns:addrmv_upper i64")]
    #[test_case("mdns:addrmv_upper", U64(1), Some("ADD"); "mdns:addrmv_upper u64")]
    #[test_case("mdns:addrmv_upper", Bytes(&[1, 0, 0, 0]), Some("RMV"); "mdns:addrmv_upper bytes")]
    #[test_case("mdns:addrmv_upper", Str("2"), Some("ADD"); "mdns:addrmv_upper int string")]
    #[test_case("mdns:addrmv_upper", Str("abc"), Some("RMV"); "mdns:addrmv_upper string")]
    #[test_case("mdns:addrmv_upper", Empty, Some("RMV"); "mdns:addrmv_upper empty")]
    // mdns:yesno
    #[test_case("mdns:yesno", I64(0), Some("no"); "mdns:yesno i64")]
    #[test_case("mdns:yesno", U64(0), Some("no"); "mdns:yesno u64")]
    #[test_case("mdns:yesno", Bytes(&[1, 0, 0, 0]), Some("yes"); "mdns:yesno bytes")]
    #[test_case("mdns:yesno", Str("2"), Some("yes"); "mdns:yesno int string")]
    #[test_case("mdns:yesno", Str("abc"), Some("yes"); "mdns:yesno string")]
    #[test_case("mdns:yesno", Empty, Some("yes"); "mdns:yesno empty")]
    // mdns:acceptable
    #[test_case("mdns:acceptable", I64(1), Some("acceptable"); "mdns:acceptable i64")]
    #[test_case("mdns:acceptable", U64(1), Some("acceptable"); "mdns:acceptable u64")]
    #[test_case("mdns:acceptable", Bytes(&[1, 0, 0, 0]), Some("acceptable"); "mdns:acceptable bytes")]
    #[test_case("mdns:acceptable", Str("2"), Some("acceptable"); "mdns:acceptable int string")]
    #[test_case("mdns:acceptable", Str("abc"), Some("acceptable"); "mdns:acceptable string")]
    #[test_case("mdns:acceptable", Empty, Some("acceptable"); "mdns:acceptable empty")]
    // mdns:gaiopts
    #[test_case("mdns:gaiopts", I64(8), Some("0x8 {use-failover}"); "mdns:gaiopts i64")]
    #[test_case("mdns:gaiopts", U64(8), Some("0x8 {use-failover}"); "mdns:gaiopts u64")]
    #[test_case("mdns:gaiopts", Bytes(&[1, 0, 0, 0]), Some("Unexpected value type: expected an integer"); "mdns:gaiopts bytes")]
    #[test_case("mdns:gaiopts", Str("2"), Some("Unknown DNS getaddrinfo options"); "mdns:gaiopts int string")]
    #[test_case("mdns:gaiopts", Str("abc"), Some("Unexpected value type: expected an integer"); "mdns:gaiopts string")]
    #[test_case("mdns:gaiopts", Empty, Some("Unexpected value type: expected an integer"); "mdns:gaiopts empty")]
    // uuid_t
    #[test_case("uuid_t", Bytes(&[156, 93, 34, 50, 145, 83, 79, 180, 173, 145, 222, 119, 243, 59, 208, 47]), Some("9C5D223291534FB4AD91DE77F33BD02F"); "uuid_t bytes")]
    #[test_case("uuid_t", I64(2), Some("Unexpected value type: expected bytes"); "uuid_t i64")]
    #[test_case("uuid_t", Str("abc"), Some("Unexpected value type: expected bytes"); "uuid_t string")]
    #[test_case("uuid_t", Empty, Some("Failed to parse uuid from decoded data"); "uuid_t empty")]
    // odtypes:mbr_details
    #[test_case("odtypes:mbr_details", Bytes(&[35, 254, 255, 255, 255, 47, 76, 111, 99, 97, 108, 47, 68, 101, 102, 97, 117, 108, 116, 0]), Some("user: -2@/Local/Default"); "odtypes:mbr_details bytes")]
    #[test_case("odtypes:mbr_details", I64(2), Some("Unexpected value type: expected bytes"); "odtypes:mbr_details i64")]
    #[test_case("odtypes:mbr_details", Str("abc"), Some("Unexpected value type: expected bytes"); "odtypes:mbr_details string")]
    #[test_case("odtypes:mbr_details", Empty, Some("Failed to get open directory member details"); "odtypes:mbr_details empty")]
    // odtypes:nt_sid_t
    #[test_case("odtypes:nt_sid_t", Bytes(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 24, 89, 208, 111, 94, 184, 158, 169, 5, 67, 132, 29, 252, 5, 0, 0]), Some("S-1-5-21-1875925272-2845751390-495207173-1532"); "odtypes:nt_sid_t bytes")]
    #[test_case("odtypes:nt_sid_t", I64(2), Some("Unexpected value type: expected bytes"); "odtypes:nt_sid_t i64")]
    #[test_case("odtypes:nt_sid_t", Str("abc"), Some("Unexpected value type: expected bytes"); "odtypes:nt_sid_t string")]
    #[test_case("odtypes:nt_sid_t", Empty, Some("Failed to get open directory sid details"); "odtypes:nt_sid_t empty")]
    // location:SqliteResult
    #[test_case("location:SqliteResult", Bytes(&[0, 0, 0, 0]), Some("SQLITE OK"); "location:SqliteResult bytes")]
    #[test_case("location:SqliteResult", I64(2), Some("Unexpected value type: expected bytes"); "location:SqliteResult i64")]
    #[test_case("location:SqliteResult", Str("abc"), Some("Unexpected value type: expected bytes"); "location:SqliteResult string")]
    #[test_case("location:SqliteResult", Empty, Some("Failed to get sqlite error"); "location:SqliteResult empty")]
    // location:_CLClientManagerStateTrackerState
    #[test_case("location:_CLClientManagerStateTrackerState", Bytes(&[0, 0, 0, 0, 0, 0, 0, 0]), Some("{\"locationRestricted\":false, \"locationServicesEnabledStatus\":0}"); "location:_CLClientManagerStateTrackerState bytes")]
    #[test_case("location:_CLClientManagerStateTrackerState", I64(2), Some("Unexpected value type: expected bytes"); "location:_CLClientManagerStateTrackerState i64")]
    #[test_case("location:_CLClientManagerStateTrackerState", Str("abc"), Some("Unexpected value type: expected bytes"); "location:_CLClientManagerStateTrackerState string")]
    #[test_case("location:_CLClientManagerStateTrackerState", Empty, Some("Failed to get client tracker data"); "location:_CLClientManagerStateTrackerState empty")]
    // location:_CLLocationManagerStateTrackerState
    #[test_case("location:_CLLocationManagerStateTrackerState", Bytes(&[0, 0, 0, 0, 0, 0, 240, 191, 0, 0, 0, 0, 0, 0, 89, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 240, 63, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Some("{\n            \"distanceFilter\":-1, \n            \"desiredAccuracy\":100, \n            \"updatingLocation\":false, \n            \"requestingLocation\":false, \n            \"requestingRanging\":false, \n            \"updatingRanging\":false,\n            \"updatingHeading\":false,\n            \"headingFilter\":1,\n            \"allowsLocationPrompts\":true,\n            \"allowsAlteredAccessoryLocations\":false,\n            \"dynamicAccuracyReductionEnabled\":false,\n            \"previousAuthorizationStatusValid\":false,\n            \"previousAuthorizationStatus\":0,\n            \"limitsPrecision\":false,\n            \"activityType\":0,\n            \"pausesLocationUpdatesAutomatically\":1,\n            \"paused\":false,\n            \"allowsBackgroundLocationUpdates\":false,\n            \"showsBackgroundLocationIndicator\":false,\n            \"allowsMapCorrection\":true,\n            \"batchingLocation\":false,\n            \"updatingVehicleSpeed\":false,\n            \"updatingVehicleHeading\":false,\n            \"matchInfoEnabled\":false,\n            \"groundAltitudeEnabled\":false,\n            \"fusionInfoEnabled\":false,\n            \"courtesyPromptNeeded\":false,\n            \"isAuthorizedForWidgetUpdates\":false,\n        }"); "location:_CLLocationManagerStateTrackerState bytes")]
    #[test_case("location:_CLLocationManagerStateTrackerState", I64(2), Some("Unexpected value type: expected bytes"); "location:_CLLocationManagerStateTrackerState i64")]
    #[test_case("location:_CLLocationManagerStateTrackerState", Str("abc"), Some("Unexpected value type: expected bytes"); "location:_CLLocationManagerStateTrackerState string")]
    #[test_case("location:_CLLocationManagerStateTrackerState", Empty, Some("Failed to get logon manager tracker data"); "location:_CLLocationManagerStateTrackerState empty")]
    // network:in6_addr
    #[test_case("network:in6_addr", Bytes(&[255, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 251]), Some("ff02::fb"); "network:in6_addr bytes")]
    #[test_case("network:in6_addr", I64(2), Some("Unexpected value type: expected bytes"); "network:in6_addr i64")]
    #[test_case("network:in6_addr", Str("abc"), Some("Unexpected value type: expected bytes"); "network:in6_addr string")]
    #[test_case("network:in6_addr", Empty, Some("Failed to get ipv6"); "network:in6_addr empty")]
    // network:in_addr
    #[test_case("network:in_addr", Bytes(&[224, 0, 0, 251]), Some("224.0.0.251"); "network:in_addr bytes")]
    #[test_case("network:in_addr", I64(16777343), Some("127.0.0.1"); "network:in_addr i64")] // `%{network:in_addr}d`
    #[test_case("network:in_addr", U64(16777343), Some("127.0.0.1"); "network:in_addr u64")]
    #[test_case("network:in_addr", Str("abc"), Some("Unexpected value type: expected bytes"); "network:in_addr string")]
    #[test_case("network:in_addr", Empty, Some("Failed to get ipv4"); "network:in_addr empty")]
    // network:sockaddr
    #[test_case("network:sockaddr", Bytes(&[16, 2, 0, 0, 184, 28, 137, 103, 0, 0, 0, 0, 0, 0, 0, 0]), Some("184.28.137.103"); "network:sockaddr bytes")]
    #[test_case("network:sockaddr", I64(2), Some("Unexpected value type: expected bytes"); "network:sockaddr i64")]
    #[test_case("network:sockaddr", Str("abc"), Some("Unexpected value type: expected bytes"); "network:sockaddr string")]
    #[test_case("network:sockaddr", Empty, Some("<NULL>"); "network:sockaddr empty")]
    // mdns:dnshdr
    #[test_case("mdns:dnshdr", Bytes(&[0, 0, 129, 128, 0, 1, 0, 1, 0, 0, 0, 0]), Some("Query ID: 0x0, Flags: 0x8180 Opcode: QUERY, \n    Query Type: 1,\n    Authoritative Answer Flag: 0, \n    Truncation Flag: 0, \n    Recursion Desired: 1, \n    Recursion Available: 1, \n    Response Code: No Error, Question Count: 1, Answer Record Count: 1, Authority Record Count: 0, Additional Record Count: 0"); "mdns:dnshdr bytes")]
    #[test_case("mdns:dnshdr", I64(2), Some("Unexpected value type: expected bytes"); "mdns:dnshdr i64")]
    #[test_case("mdns:dnshdr", Str("abc"), Some("Unexpected value type: expected bytes"); "mdns:dnshdr string")]
    #[test_case("mdns:dnshdr", Empty, Some("Failed to parse DNS header details"); "mdns:dnshdr empty")]
    // mdnsresponder:domain_name
    #[test_case("mdnsresponder:domain_name", Bytes(&[7, 103, 97, 116, 101, 119, 97, 121, 6, 105, 99, 108, 111, 117, 100, 3, 99, 111, 109, 0]), Some(".gateway.icloud.com"); "mdnsresponder:domain_name bytes")]
    #[test_case("mdnsresponder:domain_name", I64(2), Some("Unexpected value type: expected bytes"); "mdnsresponder:domain_name i64")]
    #[test_case("mdnsresponder:domain_name", Str("abc"), Some("Unexpected value type: expected bytes"); "mdnsresponder:domain_name string")]
    #[test_case("mdnsresponder:domain_name", Empty, Some("Cannot extract string. Empty input."); "mdnsresponder:domain_name empty")]
    // mdnsresponder:mac_addr
    #[test_case("mdnsresponder:mac_addr", Bytes(&[0, 0, 0, 0, 0, 0]), Some("00:00:00:00:00:00"); "mdnsresponder:mac_addr bytes")]
    #[test_case("mdnsresponder:mac_addr", I64(2), Some("Unexpected value type: expected bytes"); "mdnsresponder:mac_addr i64")]
    #[test_case("mdnsresponder:mac_addr", Str("abc"), Some("Unexpected value type: expected bytes"); "mdnsresponder:mac_addr string")]
    #[test_case("mdnsresponder:mac_addr", Empty, Some(""); "mdnsresponder:mac_addr empty")]
    // mdnsresponder:ip_addr
    #[test_case("mdnsresponder:ip_addr", Bytes(&[4, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Some("127.0.0.1"); "mdnsresponder:ip_addr bytes")]
    #[test_case("mdnsresponder:ip_addr", I64(2), Some("Unexpected value type: expected bytes"); "mdnsresponder:ip_addr i64")]
    #[test_case("mdnsresponder:ip_addr", Str("abc"), Some("Unexpected value type: expected bytes"); "mdnsresponder:ip_addr string")]
    #[test_case("mdnsresponder:ip_addr", Empty, Some("Failed to parse DNS ip address data"); "mdnsresponder:ip_addr empty")]
    // mdns:rd.svcb
    #[test_case("mdns:rd.svcb", Bytes(&[0, 1, 0, 128, 0, 0, 35, 104, 116, 116, 112, 115, 58, 47, 47, 100, 111, 104, 46, 100, 110, 115, 46, 97, 112, 112, 108, 101, 46, 99, 111, 109, 47, 100, 110, 115, 45, 113, 117, 101, 114, 121]), Some("https://doh.dns.apple.com/dns-query"); "mdns:rd.svcb bytes")]
    #[test_case("mdns:rd.svcb", I64(2), Some("Unexpected value type: expected bytes"); "mdns:rd.svcb i64")]
    #[test_case("mdns:rd.svcb", Str("abc"), Some("Unexpected value type: expected bytes"); "mdns:rd.svcb string")]
    #[test_case("mdns:rd.svcb", Empty, Some("Failed to parse DNS Service Binding data"); "mdns:rd.svcb empty")]
    fn test_decode_annotation(
        annotation: &str,
        value: RawItemValue<'static>,
        expected: Option<&str>,
    ) {
        let item_type = match value {
            I64(_) | U64(_) => RawItemKind::Number,
            Bytes(_) => RawItemKind::Arbitrary,
            Str(_) => RawItemKind::String,
            _ => RawItemKind::Object,
        };
        let item = RawFirehoseItem {
            item_type,
            item_size: 0,
            value,
        };
        assert_eq!(decoded(annotation, &item).as_deref(), expected);
    }

    /// A `BaseRaw` item (a masked hash) is shown as base64, before any decoder.
    #[test_case("private, mask.hash", RawItemKind::BaseRaw, Bytes(&[1, 2, 3]), "AQID"; "base raw")]
    #[test_case("private, mask.hash, mdnsresponder:domain_name", RawItemKind::BaseRaw, Bytes(&[7, 103, 97, 116, 101, 119, 97, 121, 6, 105, 99, 108, 111, 117, 100, 3, 99, 111, 109, 0]), "B2dhdGV3YXkGaWNsb3VkA2NvbQA="; "base raw with decoder")]
    #[test_case("private, mask.hash, mdnsresponder:domain_name", RawItemKind::Arbitrary, Bytes(&[7, 103, 97, 116, 101, 119, 97, 121, 6, 105, 99, 108, 111, 117, 100, 3, 99, 111, 109, 0]), ".gateway.icloud.com"; "arbitrary with decoder")]
    #[test_case("private, mask.hash", RawItemKind::BaseRaw, Empty, ""; "base raw empty")]
    fn test_format_masked_hash(
        annotation: &str,
        item_type: RawItemKind,
        value: RawItemValue<'static>,
        expected: &str,
    ) {
        let item = RawFirehoseItem {
            item_type,
            item_size: 0,
            value,
        };
        let format_string = format!("%{{{annotation}}}s");
        assert_eq!(format_message(Some(&format_string), &[item]), expected);
    }
}
