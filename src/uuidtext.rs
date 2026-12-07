// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use super::helpers::utf8_str_from_cstring;
use nom::number::complete::le_u32;
use serde::Serialize;

const UUIDTEXT_SIGNATURE: u32 = 0x6677_8899;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RawUUIDTextEntry {
    pub range_start_offset: u32,
    pub entry_size: u32,
}

/// A parsed `UUIDText` file: the format strings of one binary, and its image path.
///
/// Build it with [`Self::parse`]. The image path is resolved there, so changing `entries` or
/// `footer_data` afterwards does not update [`Self::image_path`].
#[derive(Debug, Serialize)]
pub struct RawUUIDText<'a> {
    pub major_version: u32,
    pub minor_version: u32,
    pub entries: Vec<RawUUIDTextEntry>,
    pub footer_data: &'a [u8],
    /// Image path, resolved once at parse time.
    #[serde(skip)]
    image_path: Option<&'a str>,
}

impl<'a> RawUUIDText<'a> {
    pub fn parse(data: &'a [u8]) -> nom::IResult<&'a [u8], Self> {
        let (input, signature) = le_u32(data)?;
        if signature != UUIDTEXT_SIGNATURE {
            return Err(nom::Err::Error(nom::error::Error::new(
                data,
                nom::error::ErrorKind::Tag,
            )));
        }

        let (input, major_version) = le_u32(input)?;
        let (input, minor_version) = le_u32(input)?;
        let (mut input, number_entries) = le_u32(input)?;

        // An entry takes 8 bytes: a corrupted count cannot reserve more than the input holds.
        let mut entries = Vec::with_capacity((number_entries as usize).min(input.len() / 8));
        for _ in 0..number_entries {
            let (next, range_start_offset) = le_u32(input)?;
            let (next, entry_size) = le_u32(next)?;
            entries.push(RawUUIDTextEntry {
                range_start_offset,
                entry_size,
            });
            input = next;
        }

        let footer_data = input;
        let image_path = parse_image_path(&entries, footer_data);

        Ok((
            &[],
            RawUUIDText {
                major_version,
                minor_version,
                entries,
                footer_data,
                image_path,
            },
        ))
    }

    /// Image path at the end of `footer_data`, after all format string ranges.
    pub fn image_path(&self) -> Option<&'a str> {
        self.image_path
    }

    /// Extract format string at a given virtual offset.
    ///
    /// Iterates entries to find which range contains `offset`, then extracts
    /// the null-terminated string from `footer_data` at the corresponding position.
    pub fn format_string(&self, offset: u64) -> Option<&'a str> {
        let mut footer_pos: u64 = 0;
        for entry in &self.entries {
            if u64::from(entry.range_start_offset) > offset {
                footer_pos += u64::from(entry.entry_size);
                continue;
            }

            let local_offset = offset - u64::from(entry.range_start_offset);
            let data_start =
                usize::try_from(local_offset.saturating_add(footer_pos)).unwrap_or(usize::MAX);

            // The range holds `entry_size` bytes from its start: an offset at its end is past it.
            let data = match self.footer_data.get(data_start..) {
                Some(data) if !data.is_empty() && local_offset < u64::from(entry.entry_size) => {
                    data
                }
                _ => {
                    footer_pos += u64::from(entry.entry_size);
                    continue;
                }
            };

            let (_, s) = utf8_str_from_cstring(data).ok()?;
            return Some(s);
        }
        None
    }
}

fn parse_image_path<'a>(entries: &[RawUUIDTextEntry], footer_data: &'a [u8]) -> Option<&'a str> {
    let total: u64 = entries.iter().map(|e| u64::from(e.entry_size)).sum();
    let data = footer_data
        .get(usize::try_from(total).ok()?..)
        .filter(|d| !d.is_empty())?;
    let (_, path) = utf8_str_from_cstring(data).ok()?;
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::tests::test_data_path;

    #[test]
    fn test_parse_uuidtext_big_sur() -> anyhow::Result<()> {
        let path = test_data_path().join("UUIDText/Big Sur/1FE459BBDC3E19BBF82D58415A2AE9");
        let buffer = std::fs::read(path)?;

        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        assert_eq!(result.major_version, 2);
        assert_eq!(result.minor_version, 1);
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.entries[0].entry_size, 617);
        assert_eq!(result.entries[0].range_start_offset, 32048);
        assert_eq!(result.entries[1].entry_size, 2301);
        assert_eq!(result.entries[1].range_start_offset, 29747);
        assert_eq!(result.footer_data.len(), 2987);
        Ok(())
    }

    #[test]
    fn test_parse_uuidtext_high_sierra() -> anyhow::Result<()> {
        let path = test_data_path().join("UUIDText/High Sierra/425A2E5B5531B98918411B4379EE5F");
        let buffer = std::fs::read(path)?;

        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        assert_eq!(result.major_version, 2);
        assert_eq!(result.minor_version, 1);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].entry_size, 2740);
        assert_eq!(result.entries[0].range_start_offset, 21132);
        assert_eq!(result.footer_data.len(), 2951);
        Ok(())
    }

    #[test]
    fn test_bad_signature() -> anyhow::Result<()> {
        let data = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let result = RawUUIDText::parse(&data);
        assert!(result.is_err());
        match result.unwrap_err() {
            nom::Err::Error(e) => assert_eq!(e.code, nom::error::ErrorKind::Tag),
            other => panic!("Expected Error(Tag), got: {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn test_image_path() -> anyhow::Result<()> {
        let path = test_data_path().join("UUIDText/Big Sur/1FE459BBDC3E19BBF82D58415A2AE9");
        let buffer = std::fs::read(path)?;

        let (_, result) = RawUUIDText::parse(&buffer).unwrap();
        let image_path = result.image_path();

        assert!(image_path.is_some());
        let image_path = image_path.unwrap();
        assert!(
            image_path.starts_with('/'),
            "Expected absolute path, got: {image_path}"
        );
        Ok(())
    }

    /// A `UUIDText` file with these `(range_start_offset, entry_size)` entries and footer.
    fn uuidtext(entries: &[(u32, u32)], footer: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        for n in [UUIDTEXT_SIGNATURE, 2, 1, entries.len() as u32] {
            data.extend_from_slice(&n.to_le_bytes());
        }
        for &(range_start_offset, entry_size) in entries {
            data.extend_from_slice(&range_start_offset.to_le_bytes());
            data.extend_from_slice(&entry_size.to_le_bytes());
        }
        data.extend_from_slice(footer);
        data
    }

    #[test]
    fn test_parse_corrupted_entry_count() {
        let mut buffer = uuidtext(&[], b"");
        buffer[12..16].copy_from_slice(&u32::MAX.to_le_bytes());

        assert!(RawUUIDText::parse(&buffer).is_err());
    }

    #[test]
    fn test_format_string_offset_past_u32() {
        let buffer = uuidtext(&[(0, 8)], b"fmt\0/path\0");
        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        assert_eq!(result.format_string(0), Some("fmt"));
        // 2^32 past the range start: not in the range, even if it wraps to 0 as a `u32`.
        assert_eq!(result.format_string(1 << 32), None);
    }

    #[test]
    fn test_format_string_offset_at_range_end() {
        let buffer = uuidtext(&[(0, 4)], b"fmt\0/path\0");
        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        assert_eq!(result.format_string(0), Some("fmt"));
        // Just past the range: the image path follows it, and is not a format string.
        assert_eq!(result.format_string(4), None);
        assert_eq!(result.image_path(), Some("/path"));
    }

    #[test]
    fn test_format_string_footer_position_past_u32() {
        let buffer = uuidtext(&[(100, u32::MAX), (0, 8)], b"fmt\0/path\0");
        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        // The second entry's data starts at `u32::MAX`, past the footer: no string, even if
        // its position wraps around to 0 as a `u32`.
        assert_eq!(result.format_string(1), None);
        assert_eq!(result.image_path(), None);
    }

    #[test]
    fn test_format_string() -> anyhow::Result<()> {
        let path = test_data_path().join("UUIDText/Big Sur/1FE459BBDC3E19BBF82D58415A2AE9");
        let buffer = std::fs::read(path)?;

        let (_, result) = RawUUIDText::parse(&buffer).unwrap();

        // Use the first entry's range_start_offset as a valid offset
        let offset = u64::from(result.entries[0].range_start_offset);
        let s = result.format_string(offset);
        assert!(s.is_some(), "Expected a format string at offset {offset}");
        let s = s.unwrap();
        assert!(!s.is_empty());
        Ok(())
    }
}
