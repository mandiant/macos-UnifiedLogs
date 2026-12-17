// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use nom::{
    bytes::complete::take,
    number::complete::{
        be_u8, be_u16, be_u32, be_u64, le_i8, le_i16, le_i32, le_i64, le_u8, le_u16,
    },
};
use serde::Serialize;
use tracing::warn;

use super::super::super::helpers::{extract_string_size, padding_size, utf8_str_sized};
use super::flags::FirehoseFlags;

/// Classification of the `item_type` byte into parsing categories.
///
/// Multiple raw byte values map to the same logical kind (e.g. 0x20 and 0x22 are
/// both `String`). Uses `num_enum::FromPrimitive` with `alternatives` to handle this.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, num_enum::IntoPrimitive, num_enum::FromPrimitive, Serialize,
)]
#[repr(u8)]
pub enum RawItemKind {
    #[num_enum(alternatives = [0x02])]
    Number = 0x00,
    PrivateNumber = 0x01,
    #[num_enum(alternatives = [0x45, 0x85])]
    Sensitive = 0x05,
    #[num_enum(alternatives = [0x12])]
    Precision = 0x10,
    #[num_enum(alternatives = [0x22])]
    String = 0x20,
    #[num_enum(alternatives = [0x25, 0x35, 0x81, 0xf1])]
    PrivateString = 0x21,
    #[num_enum(alternatives = [0x32])]
    Arbitrary = 0x30,
    PrivateArbitrary = 0x31,
    #[num_enum(alternatives = [0x42])]
    Object = 0x40,
    PrivateObject = 0x41,
    BaseRaw = 0xf2,
    #[num_enum(default)]
    Unknown,
}

/// Zero-copy item value — borrows strings directly from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum RawItemValue<'a> {
    /// Precision items, unknowns.
    Empty,
    /// String or bytes item whose data has not been read: set by pass 1 of
    /// [`parse_items_data`], filled by pass 2. Remains if the data section is truncated.
    Pending,
    /// 1/2/4/8-byte signed LE numbers (standard items).
    I64(i64),
    /// 8-byte unsigned (trace items only, BE).
    U64(u64),
    /// Borrowed UTF-8 string from the input, null-trimmed.
    Str(&'a str),
    /// Arbitrary/base64 data, raw bytes (not yet encoded).
    Bytes(&'a [u8]),
    /// Private/sensitive marker — value is redacted.
    /// Stores the raw `item_type` byte for `fill_private_data()` to distinguish
    /// base64 types (0x35, 0x31) from string types.
    Private { raw_item_type: u8 },
    /// Object with `string_size == 0`.
    Null,
}

/// A single parsed firehose item.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RawFirehoseItem<'a> {
    pub item_type: RawItemKind,
    /// For string-like items: the `string_size` from the header.
    /// For number items: the raw `item_size` (1/2/4/8).
    pub item_size: u16,
    pub value: RawItemValue<'a>,
}

/// Result of parsing `items_data`.
#[derive(Debug)]
pub struct RawFirehoseItemData<'a> {
    pub unknown_item: u8,
    pub items: Vec<RawFirehoseItem<'a>>,
    /// Raw backtrace bytes (unparsed). `None` if no backtrace present.
    pub backtrace_data: Option<&'a [u8]>,
}

// --- Standard items parsing (Activity / NonActivity / Signpost) ---

/// Parse standard items data from Activity, `NonActivity`, or Signpost entries.
///
/// Two-pass algorithm:
/// 1. Parse item headers — numbers are resolved inline, string metadata is deferred.
/// 2. After optional backtrace skip, read string data sequentially.
pub fn parse_items_data<'a>(
    data: &'a [u8],
    flags: FirehoseFlags,
) -> nom::IResult<&'a [u8], RawFirehoseItemData<'a>> {
    if data.len() < 2 {
        return Ok((
            data,
            RawFirehoseItemData {
                unknown_item: 0,
                items: Vec::new(),
                backtrace_data: None,
            },
        ));
    }

    let (input, unknown_item) = le_u8(data)?;
    let (input, number_items) = le_u8(input)?;

    let mut items: Vec<RawFirehoseItem<'_>> = Vec::with_capacity(number_items as usize);
    let mut input = input;

    // --- Pass 1: headers ---
    for _ in 0..number_items {
        let (rest, item_type) = le_u8(input)?;
        let (rest, item_size) = le_u8(rest)?;
        let kind = RawItemKind::from(item_type);

        match kind {
            RawItemKind::Number => {
                let (rest, value) = parse_item_number(rest, u16::from(item_size))?;
                items.push(RawFirehoseItem {
                    item_type: kind,
                    item_size: u16::from(item_size),
                    value,
                });
                input = rest;
            }
            RawItemKind::PrivateNumber => {
                // Has offset+str_size metadata like strings, but value is private.
                let (rest, _offset) = le_u16(rest)?;
                let (rest, str_size) = le_u16(rest)?;
                items.push(RawFirehoseItem {
                    item_type: kind,
                    item_size: str_size,
                    value: RawItemValue::Private {
                        raw_item_type: item_type,
                    },
                });
                input = rest;
            }
            RawItemKind::Precision => {
                // Skip item_size bytes (precision data for the next item, e.g. %*s).
                let (rest, _) = take(item_size as usize)(rest)?;
                items.push(RawFirehoseItem {
                    item_type: kind,
                    item_size: u16::from(item_size),
                    value: RawItemValue::Empty,
                });
                input = rest;
            }
            RawItemKind::Sensitive
            | RawItemKind::PrivateString
            | RawItemKind::PrivateArbitrary
            | RawItemKind::PrivateObject => {
                // Has offset+str_size metadata, but value is private/sensitive.
                let (rest, _offset) = le_u16(rest)?;
                let (rest, str_size) = le_u16(rest)?;
                items.push(RawFirehoseItem {
                    item_type: kind,
                    item_size: str_size,
                    value: RawItemValue::Private {
                        raw_item_type: item_type,
                    },
                });
                input = rest;
            }
            RawItemKind::String | RawItemKind::Object => {
                // Read offset+str_size metadata, defer string extraction to pass 2.
                let (rest, _offset) = le_u16(rest)?;
                let (rest, str_size) = le_u16(rest)?;
                if str_size == 0 && kind == RawItemKind::Object {
                    items.push(RawFirehoseItem {
                        item_type: kind,
                        item_size: str_size,
                        value: RawItemValue::Null,
                    });
                } else {
                    items.push(RawFirehoseItem {
                        item_type: kind,
                        item_size: str_size,
                        value: RawItemValue::Pending,
                    });
                }
                input = rest;
            }
            RawItemKind::Arbitrary | RawItemKind::BaseRaw => {
                // Read offset+str_size metadata, defer byte extraction to pass 2.
                let (rest, _offset) = le_u16(rest)?;
                let (rest, str_size) = le_u16(rest)?;
                items.push(RawFirehoseItem {
                    item_type: kind,
                    item_size: str_size,
                    value: RawItemValue::Pending,
                });
                input = rest;
            }
            RawItemKind::Unknown => {
                warn!(
                    "Unknown item_type '{item_type:#04x}' with size {item_size}. Remaining bytes: {}",
                    rest.len()
                );
                // Best-effort: treat like a number (inline data).
                if item_size > 0 {
                    let take_size = (item_size as usize).min(rest.len());
                    let (rest, _) = take(take_size)(rest)?;
                    items.push(RawFirehoseItem {
                        item_type: kind,
                        item_size: u16::from(item_size),
                        value: RawItemValue::Empty,
                    });
                    input = rest;
                } else {
                    items.push(RawFirehoseItem {
                        item_type: kind,
                        item_size: 0,
                        value: RawItemValue::Empty,
                    });
                    input = rest;
                }
            }
        }
    }

    // --- Backtrace skip ---
    let has_backtrace = flags.contains(FirehoseFlags::HAS_CONTEXT_DATA)
        || (input.len() > 3 && input.starts_with(&[1, 0, 18]));
    let backtrace_data = if has_backtrace {
        let (rest, bt) = skip_backtrace(input)?;
        input = rest;
        Some(bt)
    } else {
        None
    };

    // --- Pass 2: strings/bytes ---
    for item in items
        .iter_mut()
        .filter(|item| item.value == RawItemValue::Pending)
    {
        let str_size = item.item_size as usize;
        let kind = item.item_type;

        // A zero-size item needs no data: only a missing payload leaves items pending, and the
        // zero-size items after it still get their empty value.
        if input.is_empty() && str_size > 0 {
            continue;
        }

        // Clamp to available data.
        let actual_size = str_size.min(input.len());
        let (rest, raw_bytes) = take(actual_size)(input)?;
        input = rest;

        let value = match kind {
            RawItemKind::String | RawItemKind::Object => {
                RawItemValue::Str(utf8_str_sized(raw_bytes))
            }
            RawItemKind::Arbitrary | RawItemKind::BaseRaw => RawItemValue::Bytes(raw_bytes),
            _ => RawItemValue::Empty,
        };

        item.value = value;
    }

    Ok((
        input,
        RawFirehoseItemData {
            unknown_item,
            items,
            backtrace_data,
        },
    ))
}

// --- Trace items parsing ---

/// Parse trace `items_data` (reversed byte order, big-endian, numeric only).
///
/// The trace data is stored reversed in the log. This function takes the raw
/// `items_data` bytes, reverses them, then parses: count, sizes[], values[].
/// The resulting items are reversed again to restore the original order.
///
/// Returns `Vec` with `'static` lifetime since all values are numeric (no borrows).
pub fn parse_trace_items(data: &[u8]) -> Vec<RawFirehoseItem<'static>> {
    let minimum_size = 4;
    if data.len() < minimum_size {
        return Vec::new();
    }

    let mut reversed = data.to_vec();
    reversed.reverse();

    parse_trace_items_inner(&reversed)
        .map(|(_, items)| items)
        .unwrap_or_default()
}

/// Inner parser for trace items — uses `IResult` so nom's type inference works.
fn parse_trace_items_inner(data: &[u8]) -> nom::IResult<&[u8], Vec<RawFirehoseItem<'static>>> {
    let (mut input, count) = le_u8(data)?;

    let mut sizes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (rest, size) = le_u8(input)?;
        sizes.push(size);
        input = rest;
    }

    let mut items = Vec::with_capacity(count as usize);
    for entry_size in sizes {
        let (rest, msg_data) = take(entry_size as usize)(input)?;
        let value = match entry_size {
            1 => {
                let (_, v) = be_u8(msg_data)?;
                RawItemValue::I64(i64::from(v))
            }
            2 => {
                let (_, v) = be_u16(msg_data)?;
                RawItemValue::I64(i64::from(v))
            }
            4 => {
                let (_, v) = be_u32(msg_data)?;
                RawItemValue::I64(i64::from(v))
            }
            8 => {
                let (_, v) = be_u64(msg_data)?;
                RawItemValue::U64(v)
            }
            _ => {
                warn!("Unhandled trace item size: {entry_size}. Defaulting to size 1.");
                let (_, v) = le_u8(msg_data)?;
                RawItemValue::I64(i64::from(v))
            }
        };
        items.push(RawFirehoseItem {
            item_type: RawItemKind::Number,
            item_size: 0,
            value,
        });
        input = rest;
    }

    items.reverse();
    Ok((input, items))
}

// --- Helpers ---

/// Parse a little-endian number value from item data.
fn parse_item_number(data: &[u8], item_size: u16) -> nom::IResult<&[u8], RawItemValue<'static>> {
    match item_size {
        1 => {
            let (rest, v) = le_i8(data)?;
            Ok((rest, RawItemValue::I64(i64::from(v))))
        }
        2 => {
            let (rest, v) = le_i16(data)?;
            Ok((rest, RawItemValue::I64(i64::from(v))))
        }
        4 => {
            let (rest, v) = le_i32(data)?;
            Ok((rest, RawItemValue::I64(i64::from(v))))
        }
        8 => {
            let (rest, v) = le_i64(data)?;
            Ok((rest, RawItemValue::I64(v)))
        }
        _ => {
            warn!("Unknown number item size: {item_size}");
            Ok((data, RawItemValue::I64(-9999)))
        }
    }
}

/// Skip backtrace data, returning `(remaining, raw_backtrace_bytes)`.
///
/// Layout: 3 unknown bytes, `uuid_count` (u8), `offset_count` (u16 LE),
/// UUIDs (`uuid_count` × 16), offsets (`offset_count` × 4), indexes (`offset_count` × 1),
/// then padding to align `offset_count` to 4 bytes.
fn skip_backtrace(data: &[u8]) -> nom::IResult<&[u8], &[u8]> {
    let start = data;
    let (input, _unknown) = take(3_usize)(data)?;
    let (input, uuid_count) = le_u8(input)?;
    let (input, offset_count) = le_u16(input)?;

    // UUIDs: uuid_count × 16 bytes
    let uuid_bytes = uuid_count as usize * 16;
    let (input, _) = take(uuid_bytes)(input)?;

    // Offsets: offset_count × 4 bytes
    let offset_bytes = offset_count as usize * 4;
    let (input, _) = take(offset_bytes)(input)?;

    // Indexes: offset_count × 1 byte
    let (input, _) = take(offset_count as usize)(input)?;

    // Padding to align offset_count to 4 bytes
    let pad = padding_size(u64::from(offset_count), 4) as usize;
    let (input, _) = take(pad)(input)?;

    let consumed = start.len() - input.len();
    let (_, backtrace_slice) = take(consumed)(start)?;

    Ok((input, backtrace_slice))
}

// ---------------------------------------------------------------------------
// Private data fill
// ---------------------------------------------------------------------------

/// Fill private item values from the firehose private data section.
///
/// Items marked `Private` are placeholders — the actual values live in a
/// separate private data region within the firehose chunk. This function
/// reads those values sequentially (matching the old pipeline's
/// `FirehosePreamble::parse_private_data()` logic):
///
/// - 0x35, 0x31 → raw bytes (base64-encoded during formatting)
/// - 0x01 with size == 0x8000 → stays `<private>`
/// - 0x01 otherwise → parse LE number from private data
/// - Other private types with size == 0 → stays `<private>`
/// - Other private types with size > 0 → UTF-8 string, or
///   "[macos-unifiedlogs Could not extract string" when the bytes are not UTF-8
///
/// Every filled value borrows from `private_data`; nothing is allocated.
pub fn fill_private_data<'a>(
    items: &mut [RawFirehoseItem<'a>],
    private_data: &'a [u8],
    private_strings_offset: u16,
    private_data_virtual_offset: u16,
) {
    // Old pipeline uses plain u16 subtraction which wraps on underflow in release mode.
    // When private_strings_offset < private_data_virtual_offset, this produces a huge offset,
    // causing the nom take() to fail → items stay as <private>. We replicate that here.
    let string_offset = private_strings_offset.wrapping_sub(private_data_virtual_offset) as usize;
    let Some(mut cursor) = private_data.get(string_offset..) else {
        return;
    };

    // Private string type bytes (from old pipeline constants)
    const PRIVATE_STRING_TYPES: [u8; 7] = [0x21, 0x25, 0x41, 0x35, 0x31, 0x81, 0xf1];
    const BASE64_TYPES: [u8; 2] = [0x35, 0x31];
    const PRIVATE_NUMBER_TYPE: u8 = 0x01;
    const SENSITIVE_NUMBER_TYPE: u8 = 0x05;
    /// Most significant bit of `item_size`; also the "no value" marker for numbers.
    const PRIVATE_NUMBER_SIZE: u16 = 0x8000;

    for item in items.iter_mut() {
        let raw_type = match item.value {
            RawItemValue::Private { raw_item_type } => raw_item_type,
            _ => continue,
        };

        if PRIVATE_STRING_TYPES.contains(&raw_type) {
            let size = item.item_size as usize;
            if size == 0 {
                // Keep as <private>
                continue;
            }
            if BASE64_TYPES.contains(&raw_type) {
                // Base64: take item_size bytes (clamp to available)
                let available = size.min(cursor.len());
                if available == 0 {
                    continue;
                }
                let (bytes, rest) = cursor.split_at(available);
                cursor = rest;
                item.value = RawItemValue::Bytes(bytes);
            } else {
                // If most significant bit is set (0x8000)
                // We need to clear it to get the real size
                // Ex: 0x83f8 is really 0x3f8
                let size = if item.item_size & PRIVATE_NUMBER_SIZE != 0 {
                    usize::from(item.item_size & 0x7fff)
                } else {
                    size
                };
                // Regular private string. On error the old pipeline bailed out of the
                // whole fill (`?`), leaving the remaining items as <private>.
                let Ok((rest, s)) = extract_string_size(cursor, size) else {
                    return;
                };
                cursor = rest;
                item.value = RawItemValue::Str(s);
            }
        } else if raw_type == PRIVATE_NUMBER_TYPE || raw_type == SENSITIVE_NUMBER_TYPE {
            if item.item_size == PRIVATE_NUMBER_SIZE || item.item_size == 0 {
                // Keep as <private>
                continue;
            }
            let size = item.item_size;
            if let Ok((rest, value)) = parse_item_number(cursor, size) {
                cursor = rest;
                item.value = value;
            }
        }
        // Sensitive strings (0x45, 0x85) and others: skip, keep as Private
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raw_item_kind_from() {
        // Number variants
        assert_eq!(RawItemKind::from(0x00), RawItemKind::Number);
        assert_eq!(RawItemKind::from(0x02), RawItemKind::Number);

        // Private number
        assert_eq!(RawItemKind::from(0x01), RawItemKind::PrivateNumber);

        // Sensitive variants
        assert_eq!(RawItemKind::from(0x05), RawItemKind::Sensitive);
        assert_eq!(RawItemKind::from(0x45), RawItemKind::Sensitive);
        assert_eq!(RawItemKind::from(0x85), RawItemKind::Sensitive);

        // Precision variants
        assert_eq!(RawItemKind::from(0x10), RawItemKind::Precision);
        assert_eq!(RawItemKind::from(0x12), RawItemKind::Precision);

        // String variants
        assert_eq!(RawItemKind::from(0x20), RawItemKind::String);
        assert_eq!(RawItemKind::from(0x22), RawItemKind::String);

        // Private string variants
        assert_eq!(RawItemKind::from(0x21), RawItemKind::PrivateString);
        assert_eq!(RawItemKind::from(0x25), RawItemKind::PrivateString);
        assert_eq!(RawItemKind::from(0x35), RawItemKind::PrivateString);
        assert_eq!(RawItemKind::from(0x81), RawItemKind::PrivateString);
        assert_eq!(RawItemKind::from(0xf1), RawItemKind::PrivateString);

        // Arbitrary variants
        assert_eq!(RawItemKind::from(0x30), RawItemKind::Arbitrary);
        assert_eq!(RawItemKind::from(0x32), RawItemKind::Arbitrary);

        // Private arbitrary
        assert_eq!(RawItemKind::from(0x31), RawItemKind::PrivateArbitrary);

        // Object variants
        assert_eq!(RawItemKind::from(0x40), RawItemKind::Object);
        assert_eq!(RawItemKind::from(0x42), RawItemKind::Object);

        // Private object
        assert_eq!(RawItemKind::from(0x41), RawItemKind::PrivateObject);

        // BaseRaw
        assert_eq!(RawItemKind::from(0xf2), RawItemKind::BaseRaw);

        // Unknown
        assert_eq!(RawItemKind::from(0xFF), RawItemKind::Unknown);
    }

    #[test]
    fn test_parse_nonactivity_items() -> anyhow::Result<()> {
        // Exact items_data from the NonActivity test (test_data[10..], 84 bytes).
        // 3 string items + 6 number items, then 16 bytes of string data.
        let items_data: &[u8] = &[
            34, 9, // unknown_item=34, number_items=9
            32, 4, 0, 0, 1, 0, // item 0: type=0x20(String), size=4, offset=0, str_size=1
            32, 4, 1, 0, 1, 0, // item 1: type=0x20(String), size=4, offset=1, str_size=1
            32, 4, 2, 0, 14, 0, // item 2: type=0x20(String), size=4, offset=2, str_size=14
            0, 8, 2, 0, 0, 0, 0, 0, 0, 0, // item 3: Number(2)
            0, 8, 0, 0, 0, 0, 0, 0, 0, 0, // item 4: Number(0)
            0, 8, 2, 0, 0, 0, 0, 0, 0, 0, // item 5: Number(2)
            0, 4, 0, 0, 0, 0, // item 6: Number(0)
            0, 4, 1, 0, 0, 0, // item 7: Number(1)
            0, 4, 1, 0, 0, 0, // item 8: Number(1)
            // String data: 2 null bytes (items 0 & 1), then "dispatchEvent\0" (item 2)
            0, 0, 100, 105, 115, 112, 97, 116, 99, 104, 69, 118, 101, 110, 116, 0,
        ];

        let (remaining, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();
        assert_eq!(result.unknown_item, 34);
        assert_eq!(result.items.len(), 9);
        assert_eq!(result.backtrace_data, None);

        // Items 0,1: strings (1 byte each → empty after null trim)
        assert_eq!(result.items[0].value, RawItemValue::Str(""));
        assert_eq!(result.items[1].value, RawItemValue::Str(""));

        // Item 2: string "dispatchEvent"
        assert_eq!(result.items[2].value, RawItemValue::Str("dispatchEvent"));

        // Items 3-8: numbers
        assert_eq!(result.items[3].value, RawItemValue::I64(2));
        assert_eq!(result.items[4].value, RawItemValue::I64(0));
        assert_eq!(result.items[5].value, RawItemValue::I64(2));
        assert_eq!(result.items[6].value, RawItemValue::I64(0));
        assert_eq!(result.items[7].value, RawItemValue::I64(1));
        assert_eq!(result.items[8].value, RawItemValue::I64(1));

        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_parse_sized_string_trims_only_trailing_nulls() -> anyhow::Result<()> {
        let items_data: &[u8] = &[
            0, 1, // unknown_item=0, number_items=1
            32, 4, 0, 0, 6, 0, // item 0: type=0x20(String), size=4, offset=0, str_size=6
            b'a', 0, b'b', 0, 0, 0, // string data: embedded NUL, then trailing NULs
        ];

        let (remaining, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();

        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].value, RawItemValue::Str("a\0b"));
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_parse_truncated_data_keeps_pending() -> anyhow::Result<()> {
        let items_data: &[u8] = &[
            0, 2, // unknown_item=0, number_items=2
            32, 4, 0, 0, 3, 0, // item 0: type=0x20(String), size=4, offset=0, str_size=3
            32, 4, 3, 0, 2, 0, // item 1: type=0x20(String), size=4, offset=3, str_size=2
            b'a', b'b', 0, // string data for item 0 only: data section ends here
        ];

        let (remaining, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();

        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].value, RawItemValue::Str("ab"));
        assert_eq!(result.items[1].value, RawItemValue::Pending);
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_parse_zero_size_items_after_data_end() -> anyhow::Result<()> {
        let items_data: &[u8] = &[
            0, 3, // unknown_item=0, number_items=3
            32, 4, 0, 0, 2, 0, // item 0: type=0x20(String), size=4, offset=0, str_size=2
            32, 4, 2, 0, 0, 0, // item 1: type=0x20(String), size=4, offset=2, str_size=0
            0x32, 4, 2, 0, 0, 0, // item 2: type=0x32(Arbitrary), size=4, offset=2, str_size=0
            b'a', 0, // string data for item 0: items 1 and 2 have none
        ];

        let (remaining, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();

        assert_eq!(result.items.len(), 3);
        assert_eq!(result.items[0].value, RawItemValue::Str("a"));
        assert_eq!(result.items[1].value, RawItemValue::Str(""));
        assert_eq!(result.items[2].value, RawItemValue::Bytes(&[]));
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_parse_zero_size_items_after_missing_data() -> anyhow::Result<()> {
        // No string data follows the descriptors: item 0's payload is missing.
        let items_data: &[u8] = &[
            0, 2, // unknown_item=0, number_items=2
            32, 4, 0, 0, 2, 0, // item 0: type=0x20(String), size=4, offset=0, str_size=2
            32, 4, 2, 0, 0, 0, // item 1: type=0x20(String), size=4, offset=2, str_size=0
        ];

        let (remaining, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();

        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].value, RawItemValue::Pending);
        assert_eq!(result.items[1].value, RawItemValue::Str(""));
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_parse_activity_items_empty() -> anyhow::Result<()> {
        // Activity entries from the test data have empty items_data.
        let items_data: &[u8] = &[];
        let (_, result) = parse_items_data(items_data, FirehoseFlags::from_bits_retain(4)).unwrap();
        assert_eq!(result.items.len(), 0);
        Ok(())
    }

    #[test]
    fn test_parse_trace_items_single() {
        // From trace.rs test: [200, 0, 0, 0, 0, 0, 0, 0, 8, 1]
        // After reverse: [1, 8, 0, 0, 0, 0, 0, 0, 0, 200]
        // count=1, size=8, value=be_u64([0,0,0,0,0,0,0,200])=200
        let data: &[u8] = &[200, 0, 0, 0, 0, 0, 0, 0, 8, 1];
        let items = parse_trace_items(data);
        assert_eq!(items.len(), 1);
        // 200 fits in u64, original code uses UNumber for 8-byte trace values
        assert_eq!(items[0].value, RawItemValue::U64(200));
    }

    #[test]
    fn test_parse_trace_items_multiple() {
        // From trace.rs test_parse_trace_message_multiple:
        // The test data is already reversed in the original test.
        // Original (pre-reversal): some bytes, reversed gives:
        // [2, 8, 8, 0, 0, 0, 0, 0, 0, 0, 200, 0, 0, 127, 251, 75, 225, 96, 176]
        // count=2, sizes=[8,8]
        // value1 = be_u64([0,0,0,0,0,0,0,200]) = 200  → UNumber
        // value2 = be_u64([0,0,127,251,75,225,96,176]) = 140717286580400 → UNumber
        // After reverse: [value2, value1] → item[0]=140717286580400, item[1]=200

        // The original test data is already in reversed form:
        let reversed_data: &[u8] = &[
            2, 8, 8, 0, 0, 0, 0, 0, 0, 0, 200, 0, 0, 127, 251, 75, 225, 96, 176,
        ];
        // We need to un-reverse it (since parse_trace_items will reverse it again)
        let mut data = reversed_data.to_vec();
        data.reverse();
        let items = parse_trace_items(&data);
        assert_eq!(items.len(), 2);
        // After parsing and reversing back, item[0] should be 140717286580400
        assert_eq!(items[0].value, RawItemValue::U64(140_717_286_580_400));
        assert_eq!(items[1].value, RawItemValue::U64(200));
    }

    #[test]
    fn test_parse_trace_items_too_small() {
        let data: &[u8] = &[1, 2, 3];
        let items = parse_trace_items(data);
        assert!(items.is_empty());
    }

    #[test]
    fn test_parse_items_data_minimal() -> anyhow::Result<()> {
        // Just unknown_item + number_items=0
        let data: &[u8] = &[0, 0];
        let (remaining, result) = parse_items_data(data, FirehoseFlags::empty()).unwrap();
        assert_eq!(result.unknown_item, 0);
        assert_eq!(result.items.len(), 0);
        assert_eq!(result.backtrace_data, None);
        assert!(remaining.is_empty());
        Ok(())
    }

    #[test]
    fn test_signpost_items_small() -> anyhow::Result<()> {
        // Signpost test data has 2 bytes of items_data: [0, 0]
        // unknown_item=0, number_items=0
        let data: &[u8] = &[0, 0];
        let (_, result) = parse_items_data(data, FirehoseFlags::empty()).unwrap();
        assert_eq!(result.items.len(), 0);
        Ok(())
    }

    #[test]
    fn test_fill_private_data_private_string() {
        // Raw item_type 0x21 (PrivateString), item_size 161. Private data is a
        // UTF-8 string starting with "<SZExtractor<0x15780ee60>...".
        let test_data: &[u8] = &[
            60, 83, 90, 69, 120, 116, 114, 97, 99, 116, 111, 114, 60, 48, 120, 49, 53, 55, 56, 48,
            101, 101, 54, 48, 62, 32, 112, 114, 101, 112, 97, 114, 101, 100, 58, 89, 32, 118, 97,
            108, 105, 100, 58, 89, 32, 112, 97, 116, 104, 69, 110, 100, 105, 110, 103, 58, 99, 111,
            109, 46, 97, 112, 112, 108, 101, 46, 110, 115, 117, 114, 108, 115, 101, 115, 115, 105,
            111, 110, 100, 47, 67, 70, 78, 101, 116, 119, 111, 114, 107, 68, 111, 119, 110, 108,
            111, 97, 100, 95, 121, 87, 104, 53, 107, 56, 46, 116, 109, 112, 32, 101, 114, 114, 111,
            114, 58, 40, 110, 117, 108, 108, 41, 62, 58, 32, 83, 117, 112, 112, 108, 121, 32, 98,
            121, 116, 101, 115, 32, 119, 105, 116, 104, 32, 108, 101, 110, 103, 116, 104, 32, 54,
            53, 53, 51, 54, 32, 98, 101, 103, 97, 110, 0,
        ];

        let mut items = [RawFirehoseItem {
            item_type: RawItemKind::PrivateString,
            item_size: 161,
            value: RawItemValue::Private {
                raw_item_type: 0x21,
            },
        }];

        fill_private_data(&mut items, test_data, 0, 0);

        match &items[0].value {
            RawItemValue::Str(s) => {
                assert_eq!(
                    *s,
                    "<SZExtractor<0x15780ee60> prepared:Y valid:Y pathEnding:com.apple.nsurlsessiond/CFNetworkDownload_yWh5k8.tmp error:(null)>: Supply bytes with length 65536 began"
                );
            }
            other => panic!("expected Str, got {other:?}"),
        }
    }

    #[test]
    fn test_fill_private_data_private_string_invalid_utf8() {
        // Non-UTF-8 private bytes keep the old pipeline's placeholder text.
        let test_data: &[u8] = &[0xff, 0xfe, 0x41, 0x42];

        let mut items = [RawFirehoseItem {
            item_type: RawItemKind::PrivateString,
            item_size: 4,
            value: RawItemValue::Private {
                raw_item_type: 0x21,
            },
        }];

        fill_private_data(&mut items, test_data, 0, 0);

        assert_eq!(
            items[0].value,
            RawItemValue::Str("[macos-unifiedlogs Could not extract string")
        );
    }

    #[test]
    fn test_fill_private_data_private_number() {
        // Raw item_type 0x01 (PrivateNumber), item_size 8. Private data is 8 bytes
        // that parse as a little-endian i64.
        let test_data: &[u8] = &[60, 83, 90, 69, 120, 116, 114, 97];

        let mut items = [RawFirehoseItem {
            item_type: RawItemKind::PrivateNumber,
            item_size: 8,
            value: RawItemValue::Private {
                raw_item_type: 0x01,
            },
        }];

        fill_private_data(&mut items, test_data, 0, 0);

        match items[0].value {
            RawItemValue::I64(n) => assert_eq!(n, 7_021_802_828_932_469_564),
            other => panic!("expected I64, got {other:?}"),
        }
    }

    #[test]
    fn test_fill_private_data_mixed() {
        // 5 items with mixed private types: only the 0x81 (PrivateString, size=140)
        // should be filled with the RTErrorDomain string; the others stay Private
        // (Sensitive 0x45, PrivateNumber 0x01 with size 0x8000, PrivateObject 0x41
        // with size 0, PrivateNumber 0x01 with size 0x8000).
        let test_data: &[u8] = &[
            69, 114, 114, 111, 114, 32, 68, 111, 109, 97, 105, 110, 61, 82, 84, 69, 114, 114, 111,
            114, 68, 111, 109, 97, 105, 110, 32, 67, 111, 100, 101, 61, 50, 32, 34, 83, 101, 114,
            118, 105, 99, 101, 32, 104, 97, 115, 32, 98, 101, 101, 110, 32, 100, 105, 115, 97, 98,
            108, 101, 100, 32, 98, 121, 32, 117, 115, 101, 114, 46, 34, 32, 85, 115, 101, 114, 73,
            110, 102, 111, 61, 123, 78, 83, 76, 111, 99, 97, 108, 105, 122, 101, 100, 68, 101, 115,
            99, 114, 105, 112, 116, 105, 111, 110, 61, 83, 101, 114, 118, 105, 99, 101, 32, 104,
            97, 115, 32, 98, 101, 101, 110, 32, 100, 105, 115, 97, 98, 108, 101, 100, 32, 98, 121,
            32, 117, 115, 101, 114, 46, 125, 0,
        ];

        let mut items = [
            // 0x45 Sensitive — should stay Private
            RawFirehoseItem {
                item_type: RawItemKind::Sensitive,
                item_size: 0,
                value: RawItemValue::Private {
                    raw_item_type: 0x45,
                },
            },
            // 0x01 PrivateNumber with size 0x8000 — should stay Private
            RawFirehoseItem {
                item_type: RawItemKind::PrivateNumber,
                item_size: 0x8000,
                value: RawItemValue::Private {
                    raw_item_type: 0x01,
                },
            },
            // 0x01 PrivateNumber with size 0x8000 — should stay Private
            RawFirehoseItem {
                item_type: RawItemKind::PrivateNumber,
                item_size: 0x8000,
                value: RawItemValue::Private {
                    raw_item_type: 0x01,
                },
            },
            // 0x41 PrivateObject with size 0 — should stay Private
            RawFirehoseItem {
                item_type: RawItemKind::PrivateObject,
                item_size: 0,
                value: RawItemValue::Private {
                    raw_item_type: 0x41,
                },
            },
            // 0x81 PrivateString with size 140 — should be filled with the string
            RawFirehoseItem {
                item_type: RawItemKind::PrivateString,
                item_size: 140,
                value: RawItemValue::Private {
                    raw_item_type: 0x81,
                },
            },
        ];

        fill_private_data(&mut items, test_data, 0, 0);

        // Items 0..3 stay Private
        for (i, it) in items.iter().enumerate().take(4) {
            assert!(
                matches!(it.value, RawItemValue::Private { .. }),
                "item {i} should stay Private, got {:?}",
                it.value
            );
        }

        // Item 4 (0x81) should be filled with the RTErrorDomain string
        let expected = "Error Domain=RTErrorDomain Code=2 \"Service has been disabled by user.\" UserInfo={NSLocalizedDescription=Service has been disabled by user.}";
        match &items[4].value {
            RawItemValue::Str(s) => assert_eq!(*s, expected),
            other => panic!("expected item 4 to be Str, got {other:?}"),
        }
    }

    /// Upstream #151 `test_collect_items_sensitive_number`: item type 0x05 carries
    /// 4 bytes of offset/size metadata like the other sensitive types, and its
    /// `item_size` of 0x8000 marks it as having no value.
    #[test]
    fn test_collect_items_sensitive_number() {
        let items_data: &[u8] = &[
            34, 3, // unknown_item=34, number_items=3
            37, 4, 0, 0, 0, 0, // item 0: type=0x25 (PrivateString), size=4
            5, 4, 0, 0, 0, 128, // item 1: type=0x05 (Sensitive), size=4, item_size=0x8000
            37, 4, 0, 0, 0, 0, // item 2: type=0x25 (PrivateString), size=4
        ];

        let (_, result) = parse_items_data(items_data, FirehoseFlags::empty()).unwrap();
        assert_eq!(result.items.len(), 3);

        assert_eq!(result.items[1].item_type, RawItemKind::Sensitive);
        assert_eq!(result.items[1].item_size, 32768);
        assert_eq!(
            result.items[1].value,
            RawItemValue::Private { raw_item_type: 5 }
        );
    }

    /// Upstream #151 `test_parse_private_data_sensitive_number`: a 0x05 item with
    /// `item_size` 0x8000 stays `<private>` and, crucially, consumes nothing from
    /// the private cursor, so the private strings around it still line up.
    #[test]
    fn test_fill_private_data_sensitive_number() {
        let private = b"abc";
        let mut items = [
            RawFirehoseItem {
                item_type: RawItemKind::PrivateString,
                item_size: 2,
                value: RawItemValue::Private {
                    raw_item_type: 0x25,
                },
            },
            RawFirehoseItem {
                item_type: RawItemKind::Sensitive,
                item_size: 0x8000,
                value: RawItemValue::Private { raw_item_type: 5 },
            },
            RawFirehoseItem {
                item_type: RawItemKind::PrivateString,
                item_size: 1,
                value: RawItemValue::Private {
                    raw_item_type: 0x25,
                },
            },
        ];

        fill_private_data(&mut items, private, 0, 0);

        assert_eq!(items[0].value, RawItemValue::Str("ab"));
        assert_eq!(items[1].value, RawItemValue::Private { raw_item_type: 5 });
        assert_eq!(items[2].value, RawItemValue::Str("c"));
    }

    /// Upstream #151: when the most significant bit of `item_size` is set on a
    /// private string, it is cleared to get the real size (0x83f8 -> 0x3f8).
    #[test]
    fn test_fill_private_data_private_string_msb_size() {
        let private = b"abcdef";
        let mut items = [RawFirehoseItem {
            item_type: RawItemKind::PrivateString,
            item_size: 0x8000 | 3,
            value: RawItemValue::Private {
                raw_item_type: 0x25,
            },
        }];

        fill_private_data(&mut items, private, 0, 0);

        assert_eq!(items[0].value, RawItemValue::Str("abc"));
    }
}
