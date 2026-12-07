// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use super::DecoderError;
use uuid::Uuid;

/// Get UUID string from log object
pub(crate) fn parse_uuid(input: &[u8]) -> Result<Uuid, DecoderError<'_>> {
    let uuid = Uuid::from_slice(input).map_err(|_| DecoderError::Parse {
        input,
        parser_name: "parse uuid",
        message: "Failed to parse uuid from decoded data",
    })?;
    Ok(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_uuid() {
        let test_data = &[
            0x85, 0x95, 0x7e, 0x1d, 0x36, 0xc4, 0x4e, 0xd2, 0x86, 0xa8, 0x06, 0x57, 0xbc, 0xdd,
            0xe2, 0x93,
        ];
        let results = parse_uuid(test_data).unwrap();
        assert_eq!(
            results,
            Uuid::parse_str("85957E1D36C44ED286A80657BCDDE293").unwrap()
        );
    }
}
