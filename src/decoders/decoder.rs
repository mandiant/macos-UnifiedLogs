// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use std::fmt;
use std::net::IpAddr;

use super::{
    DecoderError,
    darwin::{Errno, FileMode, MachErrno, errno_codes, mach_codes},
    dns::{
        DnsAcceptable, DnsAddRmv, DnsCounts, DnsDomainName, DnsHeader, DnsIdFlags, DnsMacAddr,
        DnsProtocol, DnsReason, DnsRecordType, DnsSvcbRecord, DnsYesNo, dns_acceptable, dns_addrmv,
        dns_counts, dns_getaddrinfo_opts, dns_idflags, dns_ip_addr, dns_protocol, dns_reason,
        dns_records, dns_yes_no, get_dns_mac_addr, get_domain_name, get_service_binding,
        parse_dns_header,
    },
    location::{
        ClientAuthorizationStatus, DaemonStatusType, LocationStateTrackerData,
        LocationTrackerState, SqliteError, SubharvesterIdentifier, client_authorization_status,
        client_manager_state_tracker_state, daemon_status_type, io_message,
        location_manager_state_tracker_state, sqlite_location, subharvester_identifier,
    },
    network::{SockaddrData, in_addr, ipv_four, ipv_six, sockaddr},
    opendirectory::{
        MemberDetails, MemberIdType, OdError, SidDetails, errors, member_details, member_id_type,
        sid_details,
    },
    time::{LocalDateTime, parse_time},
    uuid::parse_uuid,
};
use crate::chunks::firehose::item::RawItemValue;
use crate::helpers::format_uuid;
use std::fmt::Write;
use uuid::Uuid;

pub enum Decoded {
    UpBool(bool),
    LoBool(bool),
    Uuid(Uuid),
    Errno(Errno),
    MachErrno(MachErrno),
    OdError(OdError),
    MemberIdType(MemberIdType),
    MemberDetails(MemberDetails),
    SidDetails(SidDetails),
    ClientAuthorizationStatus(ClientAuthorizationStatus),
    DaemonStatusType(DaemonStatusType),
    SubharvesterIdentifier(SubharvesterIdentifier),
    SqliteError(SqliteError),
    LocationStateTrackerData(LocationStateTrackerData),
    LocationTrackerState(LocationTrackerState),
    IpAddr(IpAddr),
    SockaddrData(SockaddrData),
    LocalDateTime(LocalDateTime),
    DnsIdFlags(DnsIdFlags),
    DnsHeader(DnsHeader),
    DnsRecordType(DnsRecordType),
    DnsReason(DnsReason),
    DnsProtocol(DnsProtocol),
    DnsCounts(DnsCounts),
    DnsAddRmv(DnsAddRmv),
    DnsAddRmvUpper(DnsAddRmv),
    DnsYesNo(DnsYesNo),
    DnsAcceptable(DnsAcceptable),
    IoMessage(&'static str),
    DnsGetAddrInfoOpts(&'static str),
    DnsDomainName(DnsDomainName),
    DnsMacAddr(DnsMacAddr),
    DnsSvcbRecord(DnsSvcbRecord),
    Permission(FileMode),
}

impl fmt::Display for Decoded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpBool(value) => f.write_str(if *value { "NO" } else { "YES" }),
            Self::LoBool(value) => f.write_str(if *value { "false" } else { "true" }),
            Self::Uuid(value) => f.write_str(&format_uuid(*value)),
            Self::Errno(value) => write!(f, "{value}"),
            Self::MachErrno(value) => write!(f, "{value}"),
            Self::OdError(value) => write!(f, "{value}"),
            Self::MemberIdType(value) => write!(f, "{value}"),
            Self::MemberDetails(value) => write!(f, "{value}"),
            Self::SidDetails(value) => write!(f, "{value}"),
            Self::ClientAuthorizationStatus(value) => write!(f, "{value}"),
            Self::DaemonStatusType(value) => write!(f, "{value}"),
            Self::SubharvesterIdentifier(value) => write!(f, "\"{value}\""),
            Self::SqliteError(value) => write!(f, "{value}"),
            Self::LocationStateTrackerData(value) => write!(f, "{value}"),
            Self::LocationTrackerState(value) => write!(f, "{value}"),
            Self::IpAddr(value) => write!(f, "{value}"),
            Self::SockaddrData(value) => write!(f, "{value}"),
            Self::LocalDateTime(value) => write!(f, "{value}"),
            Self::DnsIdFlags(value) => write!(f, "{value}"),
            Self::DnsHeader(value) => write!(f, "{value}"),
            Self::DnsRecordType(value) => write!(f, "{value}"),
            Self::DnsReason(value) => write!(f, "{value}"),
            Self::DnsProtocol(value) => write!(f, "{value}"),
            Self::DnsCounts(value) => write!(f, "{value}"),
            Self::DnsAddRmv(value) => write!(f, "{value}"),
            Self::DnsAddRmvUpper(value) => f.write_str(value.upper()),
            Self::DnsYesNo(value) => write!(f, "{value}"),
            Self::DnsAcceptable(value) => write!(f, "{value}"),
            Self::IoMessage(value) | Self::DnsGetAddrInfoOpts(value) => f.write_str(value),
            Self::DnsDomainName(value) => write!(f, "{value}"),
            Self::DnsMacAddr(value) => write!(f, "{value}"),
            Self::DnsSvcbRecord(value) => write!(f, "{value}"),
            Self::Permission(mode) => write!(f, "{mode}"),
        }
    }
}

/// A decoder for annotated values, selected by [`find_decoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decoder {
    UpBool,
    LoBool,
    Uuid,
    Errno,
    MachErrno,
    Permission,
    OdError,
    MemberIdType,
    MemberDetails,
    SidDetails,
    ClientAuthorizationStatus,
    DaemonStatusType,
    SubharvesterIdentifier,
    SqliteError,
    ClientManagerStateTrackerState,
    LocationManagerStateTrackerState,
    Ipv6,
    Ipv4,
    Sockaddr,
    Time,
    DnsIdFlags,
    DnsHeader,
    DnsRecordType,
    DnsReason,
    DnsProtocol,
    DnsCounts,
    DnsAddRmv,
    DnsAddRmvUpper,
    DnsYesNo,
    DnsAcceptable,
    IoMessage,
    DnsGetAddrInfoOpts,
    DnsDomainName,
    DnsMacAddr,
    DnsIpAddr,
    DnsSvcbRecord,
}

/// The decoder selected by `annotation`, if any: the decoder of its first token that has
/// one. Tokens are comma-separated (`public, uuid_t` has the tokens `public` and `uuid_t`).
pub(crate) fn find_decoder(annotation: &str) -> Option<Decoder> {
    annotation
        .split(',')
        .find_map(|token| decoder_for(token.trim()))
}

/// The decoder selected by an annotation token, if any.
fn decoder_for(token: &str) -> Option<Decoder> {
    Some(match token {
        // Privacy keywords: they select no decoder, the value is formatted as usual.
        "public" | "private" | "sensitive" => return None,
        "BOOL" => Decoder::UpBool,
        "bool" => Decoder::LoBool,
        "uuid_t" => Decoder::Uuid,
        "darwin.errno" | "errno" => Decoder::Errno,
        "mach.errno" => Decoder::MachErrno,
        "darwin.mode" => Decoder::Permission,
        "odtypes:ODError" => Decoder::OdError,
        "odtypes:mbridtype" => Decoder::MemberIdType,
        "odtypes:mbr_details" => Decoder::MemberDetails,
        "odtypes:nt_sid_t" => Decoder::SidDetails,
        "location:CLClientAuthorizationStatus" => Decoder::ClientAuthorizationStatus,
        "location:CLDaemonStatus_Type::Reachability" => Decoder::DaemonStatusType,
        "location:CLSubHarvesterIdentifier" => Decoder::SubharvesterIdentifier,
        "location:SqliteResult" => Decoder::SqliteError,
        "location:_CLClientManagerStateTrackerState" => Decoder::ClientManagerStateTrackerState,
        "location:_CLLocationManagerStateTrackerState" => Decoder::LocationManagerStateTrackerState,
        "network:in6_addr" => Decoder::Ipv6,
        "network:in_addr" => Decoder::Ipv4,
        "network:sockaddr" => Decoder::Sockaddr,
        "time_t" => Decoder::Time,
        "mdns:dns.idflags" => Decoder::DnsIdFlags,
        "mdns:dnshdr" => Decoder::DnsHeader,
        "mdns:rrtype" => Decoder::DnsRecordType,
        "mdns:nreason" => Decoder::DnsReason,
        "mdns:protocol" => Decoder::DnsProtocol,
        "mdns:dns.counts" => Decoder::DnsCounts,
        "mdns:addrmv_upper" => Decoder::DnsAddRmvUpper,
        "mdns:addrmv" => Decoder::DnsAddRmv,
        "mdns:yesno" => Decoder::DnsYesNo,
        "mdns:acceptable" => Decoder::DnsAcceptable,
        "location:IOMessage" => Decoder::IoMessage,
        "mdns:gaiopts" => Decoder::DnsGetAddrInfoOpts,
        "mdnsresponder:domain_name" => Decoder::DnsDomainName,
        "mdnsresponder:mac_addr" => Decoder::DnsMacAddr,
        "mdnsresponder:ip_addr" => Decoder::DnsIpAddr,
        "mdns:rd.svcb" => Decoder::DnsSvcbRecord,
        _ => return None,
    })
}

impl Decoder {
    /// Write the decoded `value` (or the decoder's error) to `out`.
    pub(crate) fn write(self, out: &mut String, value: &RawItemValue<'_>) {
        let result = match self {
            Self::UpBool => Ok(Decoded::UpBool(is_zero(value))),
            Self::LoBool => Ok(Decoded::LoBool(is_zero(value))),
            Self::Errno => expect_integer(value, "errno")
                .map(errno_codes)
                .map(Decoded::Errno),
            Self::MachErrno => expect_integer(value, "mach errno")
                .map(mach_codes)
                .map(Decoded::MachErrno),
            // Not an integer: no bits set.
            Self::Permission => Ok(Decoded::Permission(FileMode(integer(value).unwrap_or(0)))),
            Self::Uuid => bytes(value, "parse uuid")
                .and_then(parse_uuid)
                .map(Decoded::Uuid),
            Self::Ipv6 => bytes(value, "ipv six")
                .and_then(ipv_six)
                .map(|ip| Decoded::IpAddr(ip.into())),
            Self::Ipv4 => match value {
                // `%{network:in_addr}d`: an `in_addr_t` integer.
                RawItemValue::I64(n) => Ok(Decoded::IpAddr(in_addr(*n).into())),
                RawItemValue::U64(n) => Ok(Decoded::IpAddr(in_addr(n.cast_signed()).into())),
                RawItemValue::Bytes(_)
                | RawItemValue::Str(_)
                | RawItemValue::Empty
                | RawItemValue::Pending
                | RawItemValue::Null
                | RawItemValue::Private { .. } => bytes(value, "ipv four")
                    .and_then(ipv_four)
                    .map(|ip| Decoded::IpAddr(ip.into())),
            },
            Self::Sockaddr => bytes(value, "sock addr")
                .and_then(sockaddr)
                .map(Decoded::SockaddrData),
            Self::Time => bits(value, "parse time", "Failed to parse timestamp")
                .map(u64::cast_signed)
                .and_then(parse_time)
                .map(Decoded::LocalDateTime),
            Self::OdError => expect_integer(value, "open directory error")
                .map(errors)
                .map(Decoded::OdError),
            Self::MemberIdType => expect_integer(value, "member id type")
                .map(member_id_type)
                .map(Decoded::MemberIdType),
            Self::MemberDetails => bytes(value, "member details")
                .and_then(member_details)
                .map(Decoded::MemberDetails),
            Self::SidDetails => bytes(value, "sid details")
                .and_then(sid_details)
                .map(Decoded::SidDetails),
            Self::ClientAuthorizationStatus => expect_integer(value, "client authorization status")
                .and_then(client_authorization_status)
                .map(Decoded::ClientAuthorizationStatus),
            Self::DaemonStatusType => expect_integer(value, "daemon status type")
                .and_then(daemon_status_type)
                .map(Decoded::DaemonStatusType),
            Self::SubharvesterIdentifier => expect_integer(value, "subharvester identifier")
                .and_then(subharvester_identifier)
                .map(Decoded::SubharvesterIdentifier),
            Self::IoMessage => expect_integer(value, "io message")
                .and_then(io_message)
                .map(Decoded::IoMessage),
            Self::SqliteError => bytes(value, "sqlite location")
                .and_then(sqlite_location)
                .map(Decoded::SqliteError),
            Self::ClientManagerStateTrackerState => {
                bytes(value, "client manager state tracker state")
                    .and_then(client_manager_state_tracker_state)
                    .map(Decoded::LocationStateTrackerData)
            }
            Self::LocationManagerStateTrackerState => {
                bytes(value, "location manager state tracker state")
                    .and_then(location_manager_state_tracker_state)
                    .map(Decoded::LocationTrackerState)
            }
            Self::DnsRecordType => expect_integer(value, "dns records")
                .and_then(dns_records)
                .map(Decoded::DnsRecordType),
            Self::DnsReason => expect_integer(value, "dns reason")
                .and_then(dns_reason)
                .map(Decoded::DnsReason),
            Self::DnsProtocol => expect_integer(value, "dns protocol")
                .and_then(dns_protocol)
                .map(Decoded::DnsProtocol),
            Self::DnsGetAddrInfoOpts => expect_integer(value, "dns getaddrinfo opts")
                .and_then(dns_getaddrinfo_opts)
                .map(Decoded::DnsGetAddrInfoOpts),
            Self::DnsIdFlags => bits32(value, "dns id flags", "Failed to convert ID Flags to int")
                .and_then(dns_idflags)
                .map(Decoded::DnsIdFlags),
            Self::DnsCounts => bits(value, "dns counts", "Failed to convert counts to int")
                .and_then(dns_counts)
                .map(Decoded::DnsCounts),
            Self::DnsAddRmv => Ok(Decoded::DnsAddRmv(
                integer(value).map_or(DnsAddRmv::Rmv, dns_addrmv),
            )),
            Self::DnsAddRmvUpper => Ok(Decoded::DnsAddRmvUpper(
                integer(value).map_or(DnsAddRmv::Rmv, dns_addrmv),
            )),
            Self::DnsYesNo => Ok(Decoded::DnsYesNo(
                integer(value).map_or(DnsYesNo::Yes, dns_yes_no),
            )),
            Self::DnsAcceptable => Ok(Decoded::DnsAcceptable(
                integer(value).map_or(DnsAcceptable::Acceptable, dns_acceptable),
            )),
            Self::DnsHeader => bytes(value, "dns header")
                .and_then(parse_dns_header)
                .map(Decoded::DnsHeader),
            Self::DnsDomainName => bytes(value, "dns domain name")
                .and_then(get_domain_name)
                .map(Decoded::DnsDomainName),
            Self::DnsMacAddr => bytes(value, "dns mac address")
                .and_then(get_dns_mac_addr)
                .map(Decoded::DnsMacAddr),
            Self::DnsIpAddr => bytes(value, "dns ip address")
                .and_then(dns_ip_addr)
                .map(Decoded::IpAddr),
            Self::DnsSvcbRecord => bytes(value, "dns service binding")
                .and_then(get_service_binding)
                .map(Decoded::DnsSvcbRecord),
        };
        write_result(out, result);
    }
}

fn write_result(out: &mut String, result: Result<Decoded, DecoderError<'_>>) {
    let _ = match result {
        Ok(decoded) => write!(out, "{decoded}"),
        Err(err) => write!(out, "{err}"),
    };
}

/// Whether the value is zero, for the boolean decoders. A string counts as zero only if
/// it is `"0"`, and bytes or an empty value never do, as when they read the value string.
fn is_zero(value: &RawItemValue<'_>) -> bool {
    match value {
        RawItemValue::I64(n) => *n == 0,
        RawItemValue::U64(n) => *n == 0,
        RawItemValue::Str(s) => *s == "0",
        RawItemValue::Bytes(_)
        | RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Private { .. } => false,
    }
}

/// The error for a value whose type the decoder does not read.
const EXPECTED_INTEGER: &str = "Unexpected value type: expected an integer";
/// The error for a value whose type the decoder does not read.
const EXPECTED_BYTES: &str = "Unexpected value type: expected bytes";
/// The error for a value whose data is missing from a truncated entry.
const MISSING_DATA: &str = "Missing data: the log entry is truncated";

/// The value as an integer, if it is one.
///
/// A string counts as an integer only if it is written exactly as one (`"2"`, not `"02"`),
/// as when these decoders matched value strings. A `U64` is reinterpreted as signed, as `%d`
/// does: trace entries store 8-byte values as `U64`, so a logged -1 arrives as `u64::MAX`.
fn integer(value: &RawItemValue<'_>) -> Option<i64> {
    match value {
        RawItemValue::I64(n) => Some(*n),
        RawItemValue::U64(n) => Some(n.cast_signed()),
        RawItemValue::Str(s) => s.parse::<i64>().ok().filter(|n| n.to_string() == *s),
        RawItemValue::Bytes(_)
        | RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Private { .. } => None,
    }
}

/// The value as an integer, for the integer decoders: see [`integer`].
fn expect_integer(
    value: &RawItemValue<'_>,
    parser_name: &'static str,
) -> Result<i64, DecoderError<'static>> {
    integer(value).ok_or(DecoderError::Parse {
        input: &[],
        parser_name,
        message: EXPECTED_INTEGER,
    })
}

/// The 64 bits of the value, for the decoders that read a bit field or a time: a value logged
/// signed or unsigned has the same bits.
///
/// A string is parsed as a signed or unsigned integer. If it is not one, returns `message` from
/// `parser_name`.
fn bits(
    value: &RawItemValue<'_>,
    parser_name: &'static str,
    message: &'static str,
) -> Result<u64, DecoderError<'static>> {
    let error = |message| DecoderError::Parse {
        input: &[],
        parser_name,
        message,
    };
    match value {
        RawItemValue::I64(n) => Ok(n.cast_unsigned()),
        RawItemValue::U64(n) => Ok(*n),
        RawItemValue::Str(s) => s
            .parse::<u64>()
            .or_else(|_| s.parse::<i64>().map(i64::cast_unsigned))
            .map_err(|_| error(message)),
        RawItemValue::Bytes(_)
        | RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Private { .. } => Err(error(EXPECTED_INTEGER)),
    }
}

/// The value as a 32-bit bit field: see [`bits`]. A 32-bit value logged signed is
/// sign-extended, so it is read back as its low 32 bits; a wider value returns `message`.
fn bits32(
    value: &RawItemValue<'_>,
    parser_name: &'static str,
    message: &'static str,
) -> Result<u32, DecoderError<'static>> {
    let bits = bits(value, parser_name, message)?;
    u32::try_from(bits)
        .or_else(|_| i32::try_from(bits.cast_signed()).map(i32::cast_unsigned))
        .map_err(|_| DecoderError::Parse {
            input: &[],
            parser_name,
            message,
        })
}

/// The value as bytes, for the bytes decoders. An empty value is zero bytes; a value
/// whose data is missing is an error.
fn bytes<'a>(
    value: &RawItemValue<'a>,
    parser_name: &'static str,
) -> Result<&'a [u8], DecoderError<'a>> {
    let error = |message| DecoderError::Parse {
        input: &[],
        parser_name,
        message,
    };
    match value {
        RawItemValue::Bytes(bytes) => Ok(bytes),
        RawItemValue::Empty | RawItemValue::Null => Ok(&[]),
        RawItemValue::Pending => Err(error(MISSING_DATA)),
        RawItemValue::I64(_)
        | RawItemValue::U64(_)
        | RawItemValue::Str(_)
        | RawItemValue::Private { .. } => Err(error(EXPECTED_BYTES)),
    }
}
