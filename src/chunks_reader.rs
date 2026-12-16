// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use super::{chunks::*, *};
use nom::bytes::complete::take;

/// A parsed top-level chunk reference: preamble + borrowed payload.
#[derive(Debug)]
pub struct RawChunk<'a> {
    pub preamble: ChunkPreamble,
    pub data: &'a [u8],
    /// Everything from the start of this chunk's data to the end of the containing buffer.
    ///
    /// This is still a borrowed view over the original input. Normal parsers should prefer
    /// `data`; consumers that need chunkset context can opt into the wider slice explicitly.
    pub data_and_tail: &'a [u8],
}

#[derive(Debug)]
pub struct RawChunksReader<'a> {
    input: &'a [u8],
    padding: usize,
}

impl<'a> RawChunksReader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, padding: 8 }
    }
}

impl<'a> Iterator for RawChunksReader<'a> {
    type Item = Result<RawChunk<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        // Taken out of `self`, so every error return below leaves the reader
        // empty and ends the iteration instead of retrying the same bytes.
        let chunk_start = std::mem::take(&mut self.input);
        if chunk_start.is_empty() {
            return None;
        }

        let (input, preamble) = match ChunkPreamble::parse(chunk_start) {
            Ok(ok) => ok,
            Err(e) => return Some(Err(e.to_parse_error())),
        };

        // Capture data_and_tail before scoping: everything from data start to end of buffer.
        let data_and_tail = input;

        let (input, data) = match take(preamble.data_size)(input) {
            Ok(ok) => ok,
            Err(e) => return Some(Err(e.to_parse_error())),
        };

        let consumed = chunk_start.len() - input.len();
        let missing_to_pad = (self.padding - (consumed % self.padding)) % self.padding;
        let (input, _pad) = match take(missing_to_pad)(input) {
            Ok(ok) => ok,
            Err(e) => return Some(Err(e.to_parse_error())),
        };

        self.input = input;
        Some(Ok(RawChunk {
            preamble,
            data,
            data_and_tail,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::helpers::tests::test_data_path;
    use super::*;

    fn header_chunk(data_size: u64) -> Vec<u8> {
        let mut bytes = 0x1000_u32.to_le_bytes().to_vec();
        bytes.extend(0x11_u32.to_le_bytes());
        bytes.extend(data_size.to_le_bytes());
        bytes.extend([0; 8]);
        bytes
    }

    // Callers that skip errors must still reach the end of the iterator.
    #[test_case::test_case(header_chunk(0xFFFF_FFFF_FFFF_FFF0); "size f0")]
    #[test_case::test_case(header_chunk(0xFFFF_FFFF_FFFF_FFF1); "size f1")]
    #[test_case::test_case(header_chunk(0xFFFF_FFFF_FFFF_FFFF); "size ff")]
    #[test_case::test_case(header_chunk(8)[..10].to_vec(); "truncated preamble")]
    #[test_case::test_case([&header_chunk(9)[..], &[0]].concat(); "missing padding")]
    fn stops_after_an_error(data: Vec<u8>) {
        let mut reader = RawChunksReader::new(&data);
        assert!(matches!(reader.next(), Some(Err(_))));
        assert!(reader.next().is_none());
    }

    #[test]
    fn read_big_sur_catalog() -> anyhow::Result<()> {
        let test_data = test_data_path();
        let data = std::fs::read(test_data.join("Catalog Tests/big_sur_catalog.raw"))?;
        let reader = RawChunksReader::new(&data);

        let chunks = reader.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(chunks.len(), 1);
        let chunk = &chunks[0];
        assert_eq!(chunk.preamble.tag, ChunkTag::Catalog);
        Ok(())
    }

    #[test]
    fn read_big_sur_chunkset() -> anyhow::Result<()> {
        let test_data = test_data_path();
        let data = std::fs::read(test_data.join("Chunkset Tests/big_sur_chunkset.raw"))?;
        let reader = RawChunksReader::new(&data);

        let chunks = reader.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(chunks.len(), 26);

        for chunk in &chunks {
            assert_ne!(chunk.preamble.tag, ChunkTag::Unknown);
        }

        Ok(())
    }

    #[test]
    fn read_not_a_tracev3() -> anyhow::Result<()> {
        let test_data = test_data_path();
        let data = std::fs::read(test_data.join("Bad Data/TraceV3/00.tracev3"))?;
        let reader = RawChunksReader::new(&data);
        let result = reader.collect::<Result<Vec<_>, _>>();
        assert!(matches!(
            result,
            Err(ParseError::NomError { input, code: nom::error::ErrorKind::Eof }) if input == vec![108, 101]
        ));
        Ok(())
    }

    #[test]
    fn read_bad_header() -> anyhow::Result<()> {
        let test_data = test_data_path();
        let data =
            std::fs::read(test_data.join("Bad Data/TraceV3/Bad_header_0000000000000005.tracev3"))?;

        let reader = RawChunksReader::new(&data);
        let chunks = reader.collect::<Result<Vec<_>, _>>()?;

        assert_eq!(chunks[0].preamble.tag, ChunkTag::Unknown); // <- bad header, don't prevent the rest of the chunks from being read

        assert_eq!(chunks[1].preamble.tag, ChunkTag::Catalog);
        assert_eq!(chunks[2].preamble.tag, ChunkTag::Chunkset);
        assert_eq!(chunks[3].preamble.tag, ChunkTag::Chunkset);
        assert_eq!(chunks[4].preamble.tag, ChunkTag::Chunkset);
        assert_eq!(chunks[5].preamble.tag, ChunkTag::Chunkset);
        assert_eq!(chunks[6].preamble.tag, ChunkTag::Catalog);
        assert_eq!(chunks.len(), 251);

        Ok(())
    }
}
