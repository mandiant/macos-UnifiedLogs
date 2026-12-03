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
    darwin::{Errno, MachErrno, errno_codes, format_permission, mach_codes, permission},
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
    network::{SockaddrData, ipv_four, ipv_six, sockaddr},
    opendirectory::{
        MemberDetails, MemberIdType, OdError, SidDetails, errors, member_details, member_id_type,
        sid_details,
    },
    time::{LocalDateTime, parse_time},
    uuid::parse_uuid,
};
use crate::chunks::firehose::item::RawItemValue;
use crate::helpers::{encode_standard, format_uuid};
use std::fmt::Write;
use std::str::FromStr;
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
    DnsYesNo(DnsYesNo),
    DnsAcceptable(DnsAcceptable),
    IoMessage(&'static str),
    DnsGetAddrInfoOpts(&'static str),
    DnsDomainName(DnsDomainName),
    DnsMacAddr(DnsMacAddr),
    DnsSvcbRecord(DnsSvcbRecord),
    Permission(u8, u8, u8),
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
            Self::DnsYesNo(value) => write!(f, "{value}"),
            Self::DnsAcceptable(value) => write!(f, "{value}"),
            Self::IoMessage(value) | Self::DnsGetAddrInfoOpts(value) => f.write_str(value),
            Self::DnsDomainName(value) => write!(f, "{value}"),
            Self::DnsMacAddr(value) => write!(f, "{value}"),
            Self::DnsSvcbRecord(value) => write!(f, "{value}"),
            Self::Permission(user, owner, group) => {
                f.write_str(&format_permission(*user, *owner, *group))
            }
        }
    }
}

/// Whether `annotation` may select a decoder in [`find_decoder`]. Returns `false`
/// for privacy-only annotations (`%{public}s`, `%{private, sensitive}s`, …), which match
/// no decoder; `true` does not guarantee a match.
///
/// Called by `format::decode_annotation` before [`find_decoder`], which is slower, to
/// skip the most common annotations.
///
/// TODO(https://github.com/mandiant/macos-UnifiedLogs/issues/177): this duplicates the
/// annotation rules of the decoder table, and decoders still take strings instead of
/// `RawItemValue`s.
pub(crate) fn should_be_decoded(annotation: &str) -> bool {
    !annotation
        .split(',')
        .all(|token| matches!(token.trim(), "public" | "private" | "sensitive"))
}

/// How an annotation selects a decoder.
#[derive(Debug, Clone, Copy)]
enum Pattern {
    /// The annotation contains this text.
    Contains(&'static str),
    /// The annotation is exactly this text.
    Exact(&'static str),
}

impl Pattern {
    fn matches(self, annotation: &str) -> bool {
        match self {
            Contains(text) => annotation.contains(text),
            Exact(text) => annotation == text,
        }
    }
}

use Pattern::{Contains, Exact};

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
    DnsYesNo,
    DnsAcceptable,
    IoMessage,
    DnsGetAddrInfoOpts,
    DnsDomainName,
    DnsMacAddr,
    DnsIpAddr,
    DnsSvcbRecord,
}

/// Annotation patterns in priority order: the first one that matches picks the decoder.
#[rustfmt::skip]
const DECODERS: &[(Pattern, Decoder)] = &[
    (Contains("BOOL"),                                         Decoder::UpBool),
    (Contains("bool"),                                         Decoder::LoBool),
    (Contains("uuid_t"),                                       Decoder::Uuid),
    (Contains("darwin.errno"),                                 Decoder::Errno),
    (Contains("mach.errno"),                                   Decoder::MachErrno),
    (Exact("errno"),                                           Decoder::Errno),
    (Contains("%{errno"),                                      Decoder::Errno),
    (Contains("darwin.mode"),                                  Decoder::Permission),
    (Contains("odtypes:ODError"),                              Decoder::OdError),
    (Contains("odtypes:mbridtype"),                            Decoder::MemberIdType),
    (Contains("odtypes:mbr_details"),                          Decoder::MemberDetails),
    (Contains("odtypes:nt_sid_t"),                             Decoder::SidDetails),
    (Contains("location:CLClientAuthorizationStatus"),         Decoder::ClientAuthorizationStatus),
    (Contains("location:CLDaemonStatus_Type::Reachability"),   Decoder::DaemonStatusType),
    (Contains("location:CLSubHarvesterIdentifier"),            Decoder::SubharvesterIdentifier),
    (Contains("location:SqliteResult"),                        Decoder::SqliteError),
    (Contains("location:_CLClientManagerStateTrackerState"),   Decoder::ClientManagerStateTrackerState),
    (Contains("location:_CLLocationManagerStateTrackerState"), Decoder::LocationManagerStateTrackerState),
    (Contains("network:in6_addr"),                             Decoder::Ipv6),
    (Contains("network:in_addr"),                              Decoder::Ipv4),
    (Contains("network:sockaddr"),                             Decoder::Sockaddr),
    (Contains("time_t"),                                       Decoder::Time),
    (Contains("mdns:dns.idflags"),                             Decoder::DnsIdFlags),
    (Contains("mdns:dnshdr"),                                  Decoder::DnsHeader),
    (Contains("mdns:rrtype"),                                  Decoder::DnsRecordType),
    (Contains("mdns:nreason"),                                 Decoder::DnsReason),
    (Contains("mdns:protocol"),                                Decoder::DnsProtocol),
    (Contains("mdns:dns.counts"),                              Decoder::DnsCounts),
    (Contains("mdns:addrmv"),                                  Decoder::DnsAddRmv),
    (Contains("mdns:yesno"),                                   Decoder::DnsYesNo),
    (Contains("mdns:acceptable"),                              Decoder::DnsAcceptable),
    (Contains("location:IOMessage"),                           Decoder::IoMessage),
    (Contains("mdns:gaiopts"),                                 Decoder::DnsGetAddrInfoOpts),
    (Contains("mdnsresponder:domain_name"),                    Decoder::DnsDomainName),
    (Contains("mdnsresponder:mac_addr"),                       Decoder::DnsMacAddr),
    (Contains("mdnsresponder:ip_addr"),                        Decoder::DnsIpAddr),
    (Contains("mdns:rd.svcb"),                                 Decoder::DnsSvcbRecord),
];

/// The decoder selected by `annotation`, if any.
pub(crate) fn find_decoder(annotation: &str) -> Option<Decoder> {
    DECODERS
        .iter()
        .find(|(pattern, _)| pattern.matches(annotation))
        .map(|&(_, decoder)| decoder)
}

impl Decoder {
    /// Write the decoded `value` (or the decoder's error) to `out`.
    pub(crate) fn write(self, out: &mut String, value: &RawItemValue<'_>) {
        let result = match self {
            Self::UpBool => Ok(Decoded::UpBool(is_zero(value))),
            Self::LoBool => Ok(Decoded::LoBool(is_zero(value))),
            Self::Errno => Ok(Decoded::Errno(
                integer(value).map_or_else(Errno::Unknown, errno_codes),
            )),
            Self::MachErrno => Ok(Decoded::MachErrno(
                integer(value).map_or_else(MachErrno::Unknown, mach_codes),
            )),
            Self::Permission => Ok(integer(value).map_or(Decoded::Permission(0, 0, 0), permission)),
            Self::Uuid => bytes(value, "parse uuid", "Failed to base64 decode uuid data")
                .and_then(parse_uuid)
                .map(Decoded::Uuid),
            Self::Ipv6 => bytes(value, "ipv vix", "Failed to base64 decode ipv6 data")
                .and_then(ipv_six)
                .map(|ip| Decoded::IpAddr(ip.into())),
            Self::Ipv4 => bytes(value, "ipv four", "Failed to base64 decode ipv4 data")
                .and_then(ipv_four)
                .map(|ip| Decoded::IpAddr(ip.into())),
            Self::Sockaddr => bytes(value, "sock addr", "Failed to bas64 decode sockaddr data")
                .and_then(sockaddr)
                .map(Decoded::SockaddrData),
            Self::Time => number(value, "parse time", "Failed to parse timestamp")
                .and_then(parse_time)
                .map(Decoded::LocalDateTime),
            Self::OdError => Ok(Decoded::OdError(
                integer(value).map_or_else(OdError::Unknown, errors),
            )),
            Self::MemberIdType => Ok(Decoded::MemberIdType(
                integer(value).map_or_else(MemberIdType::UNKNOWN, member_id_type),
            )),
            Self::MemberDetails => bytes(
                value,
                "member details",
                "Failed to base64 decode open directory member details data",
            )
            .and_then(member_details)
            .map(Decoded::MemberDetails),
            Self::SidDetails => bytes(
                value,
                "sid details",
                "Failed to base64 decode open directory SID details data",
            )
            .and_then(sid_details)
            .map(Decoded::SidDetails),
            Self::ClientAuthorizationStatus => code(
                value,
                "client authorization status",
                "Unknown Core Location client authorization status",
            )
            .and_then(client_authorization_status)
            .map(Decoded::ClientAuthorizationStatus),
            Self::DaemonStatusType => code(
                value,
                "daemon status type",
                "Unknown Core Location daemon status type",
            )
            .and_then(daemon_status_type)
            .map(Decoded::DaemonStatusType),
            Self::SubharvesterIdentifier => code(
                value,
                "subharvester identifier",
                "Unknown Core Location subhaverster identifier type",
            )
            .and_then(subharvester_identifier)
            .map(Decoded::SubharvesterIdentifier),
            Self::IoMessage => code(value, "io message", "Unknown IO Message")
                .and_then(io_message)
                .map(Decoded::IoMessage),
            Self::SqliteError => bytes(
                value,
                "sqlite location",
                "Failed to base64 decode sqlite details",
            )
            .and_then(sqlite_location)
            .map(Decoded::SqliteError),
            Self::ClientManagerStateTrackerState => bytes(
                value,
                "client manager state tracker state",
                "Failed to base64 decode client manager tracker state",
            )
            .and_then(client_manager_state_tracker_state)
            .map(Decoded::LocationStateTrackerData),
            Self::LocationManagerStateTrackerState => bytes(
                value,
                "location manager state tracker state",
                "Failed to base64 decode logon manager trackder data",
            )
            .and_then(location_manager_state_tracker_state)
            .map(Decoded::LocationTrackerState),
            Self::DnsRecordType => code(value, "dns records", "Unknown DNS Resource Record Type")
                .and_then(dns_records)
                .map(Decoded::DnsRecordType),
            Self::DnsReason => code(value, "dns reason", "Unknown DNS Reason")
                .and_then(dns_reason)
                .map(Decoded::DnsReason),
            Self::DnsProtocol => code(value, "dns protocol", "Unknown DNS Protocol")
                .and_then(dns_protocol)
                .map(Decoded::DnsProtocol),
            Self::DnsGetAddrInfoOpts => code(
                value,
                "dns getaddrinfo opts",
                "Unknown DNS getaddrinfo options",
            )
            .and_then(dns_getaddrinfo_opts)
            .map(Decoded::DnsGetAddrInfoOpts),
            Self::DnsIdFlags => number(value, "dns id flags", "Failed to convert ID Flags to int")
                .and_then(dns_idflags)
                .map(Decoded::DnsIdFlags),
            Self::DnsCounts => number(value, "dns counts", "Failed to convert counts to int")
                .and_then(dns_counts)
                .map(Decoded::DnsCounts),
            Self::DnsAddRmv => Ok(Decoded::DnsAddRmv(
                integer(value).map_or(DnsAddRmv::Rmv, dns_addrmv),
            )),
            Self::DnsYesNo => Ok(Decoded::DnsYesNo(
                integer(value).map_or(DnsYesNo::Yes, dns_yes_no),
            )),
            Self::DnsAcceptable => Ok(Decoded::DnsAcceptable(
                integer(value).map_or(DnsAcceptable::Acceptable, dns_acceptable),
            )),
            Self::DnsHeader => bytes(
                value,
                "dns header",
                "Failed to base64 decode DNS header details",
            )
            .and_then(parse_dns_header)
            .map(Decoded::DnsHeader),
            Self::DnsDomainName => bytes(
                value,
                "dns domain name",
                "Failed to base64 decode DNS name details",
            )
            .and_then(get_domain_name)
            .map(Decoded::DnsDomainName),
            Self::DnsMacAddr => bytes(
                value,
                "dns mac address",
                "Failed to base64 decode DNS mac address details",
            )
            .and_then(get_dns_mac_addr)
            .map(Decoded::DnsMacAddr),
            Self::DnsIpAddr => bytes(
                value,
                "dns ip address",
                "Failed to base64 decode DNS ip address details",
            )
            .and_then(dns_ip_addr)
            .map(Decoded::IpAddr),
            Self::DnsSvcbRecord => bytes(
                value,
                "dns service binding",
                "Failed to base64 decode DNS svcb details",
            )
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

/// The value as an integer, for the integer decoders.
///
/// A string counts as an integer only if it is written exactly as one (`"2"`, not `"02"`),
/// as when these decoders matched value strings. Otherwise, returns the value string
/// they saw instead (see [`legacy_string`]), which their "unknown" messages quote.
fn integer(value: &RawItemValue<'_>) -> Result<i64, String> {
    match value {
        RawItemValue::I64(n) => Ok(*n),
        RawItemValue::U64(n) => i64::try_from(*n).map_err(|_| n.to_string()),
        RawItemValue::Str(s) => match s.parse::<i64>() {
            Ok(n) if n.to_string() == *s => Ok(n),
            _ => Err((*s).to_string()),
        },
        RawItemValue::Bytes(_)
        | RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Private { .. } => Err(legacy_string(value)),
    }
}

/// The value as an integer code, for the decoders that reject unknown codes.
///
/// Same rule as [`integer`]; a value that is not an integer is an unknown code: returns
/// `message` from `parser_name`, as the decoder does for codes it does not know.
fn code(
    value: &RawItemValue<'_>,
    parser_name: &'static str,
    message: &'static str,
) -> Result<i64, DecoderError<'static>> {
    integer(value).map_err(|_| DecoderError::Parse {
        input: &[],
        parser_name,
        message,
    })
}

/// The value as a number of type `T`, for the decoders that parsed the value string.
///
/// A string is parsed as before. An integer converts if it fits in `T`, as its value string
/// parsed. Bytes and empty values did not parse: returns `message` from `parser_name`.
fn number<T>(
    value: &RawItemValue<'_>,
    parser_name: &'static str,
    message: &'static str,
) -> Result<T, DecoderError<'static>>
where
    T: TryFrom<i64> + TryFrom<u64> + FromStr,
{
    let number = match value {
        RawItemValue::I64(n) => T::try_from(*n).ok(),
        RawItemValue::U64(n) => T::try_from(*n).ok(),
        RawItemValue::Str(s) => s.parse().ok(),
        RawItemValue::Bytes(_)
        | RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Private { .. } => None,
    };
    number.ok_or(DecoderError::Parse {
        input: &[],
        parser_name,
        message,
    })
}

/// The value as bytes, for the bytes decoders. An empty value is zero bytes.
///
/// These decoders base64-decoded the value string: for an integer or a non-empty string,
/// returns the error they gave when that failed, `message` from `parser_name`.
fn bytes<'a>(
    value: &RawItemValue<'a>,
    parser_name: &'static str,
    message: &'static str,
) -> Result<&'a [u8], DecoderError<'a>> {
    match value {
        RawItemValue::Bytes(bytes) => Ok(bytes),
        // Decoding an empty value string gave zero bytes.
        RawItemValue::Empty
        | RawItemValue::Pending
        | RawItemValue::Null
        | RawItemValue::Str("") => Ok(&[]),
        RawItemValue::I64(_)
        | RawItemValue::U64(_)
        | RawItemValue::Str(_)
        | RawItemValue::Private { .. } => Err(DecoderError::Parse {
            input: &[],
            parser_name,
            message,
        }),
    }
}

/// The value as the string the decoders took before they read raw values: integers in
/// decimal, bytes in base64, empty values as an empty string.
fn legacy_string(value: &RawItemValue<'_>) -> String {
    match value {
        RawItemValue::I64(n) => n.to_string(),
        RawItemValue::U64(n) => n.to_string(),
        RawItemValue::Str(s) => (*s).to_string(),
        RawItemValue::Bytes(b) => encode_standard(b),
        // Never reached: `format::decode_annotation` does not decode private values.
        RawItemValue::Private { .. } => String::new(),
        RawItemValue::Empty | RawItemValue::Pending | RawItemValue::Null => String::new(),
    }
}
