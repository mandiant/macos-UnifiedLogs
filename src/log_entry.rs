// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

//! Output types of the parsing pipeline.
//!
//! `LogEntry<'a, 'b>` is the zero-copy replacement for `LogData` + `RcString`.
//! All fields borrow from source data buffers. The `message` is formatted
//! on demand via `.message()` — no heap allocation until explicitly requested.

use base64::Engine;
use jiff::Timestamp;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::path::PathBuf;
use std::rc::Rc;
use tracing::error;
use uuid::Uuid;

use super::chunks::firehose::flags::FirehoseFlags;
use super::chunks::firehose::item::fill_private_data;
use super::chunks::firehose::item::{parse_items_data, parse_trace_items};
use super::decoders::{config, location};
use super::format::format_message_into;
use super::tracev3::FormatStringError;
use std::cell::OnceCell;
use std::fmt::Write;

/// Event type classification for a log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EventType {
    Unknown,
    Log,
    Activity,
    Trace,
    Signpost,
    Simpledump,
    Statedump,
    Loss,
}

/// Log severity/subtype for a log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum LogType {
    Debug,
    Info,
    Default,
    Error,
    Fault,
    Create,
    Useraction,
    ProcessSignpostEvent,
    ProcessSignpostStart,
    ProcessSignpostEnd,
    SystemSignpostEvent,
    SystemSignpostStart,
    SystemSignpostEnd,
    ThreadSignpostEvent,
    ThreadSignpostStart,
    ThreadSignpostEnd,
    Simpledump,
    Statedump,
    Loss,
}

impl LogType {
    pub fn is_signpost(self) -> bool {
        use LogType::*;
        match self {
            ProcessSignpostEvent | ProcessSignpostStart | ProcessSignpostEnd
            | SystemSignpostEvent | SystemSignpostStart | SystemSignpostEnd
            | ThreadSignpostEvent | ThreadSignpostStart | ThreadSignpostEnd => true,
            Debug | Info | Default | Error | Fault | Create | Useraction | Simpledump
            | Statedump | Loss => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Hash)]
pub enum MessageFlags {
    SharedCache,
    MainExe,
    HasLargeOffset,
    LargeSharedCache,
    Absolute,
    UuidRelative,
    MainPlugin,
    PcStyle,
    HasUniquePid,
    HasCurrentAid,
    HasOtherAid,
    HasRules,
    HasName,
    AltIndex,
    Unknown,
    HasPrivateData,
    HasOversize,
    HasSubsystem,
    /// Added in Golden Gate/iOS 27
    HasPersona,
}

/// Context for filling private item values from the firehose private data section.
#[derive(Debug)]
pub struct PrivateDataContext<'b> {
    pub private_data: &'b [u8],
    pub private_strings_offset: u16,
    pub private_data_virtual_offset: u16,
}

/// Raw data needed to format a message on demand.
///
/// Borrows raw item bytes with lifetime `'b` from the tracev3 chunk data
/// or oversize cache — zero-copy. The `'b` lifetime is scoped to a single
/// iteration of the chunkset reader, which outlives the callback invocation.
#[derive(Debug)]
pub enum ItemsData<'b> {
    /// Activity/NonActivity/Signpost: raw item bytes.
    Regular {
        data: &'b [u8],
        flags: FirehoseFlags,
        is_oversize: bool,
        private_data_context: Option<PrivateDataContext<'b>>,
    },
    /// Trace: raw item bytes (parsed differently — reversed big-endian).
    Trace { data: &'b [u8] },
    /// Loss entry: formatted lazily from count + time range.
    Loss {
        count: u64,
        start_time: u64,
        end_time: u64,
    },
    /// `SimpleDump`: message is pre-formatted in the chunk data.
    Simpledump {
        subsystem: &'b str,
        message: &'b str,
    },
    /// `StateDump`: raw data to be decoded based on `data_type`.
    Statedump {
        title_name: &'b str,
        decoder_library: &'b str,
        decoder_type: &'b str,
        statedump_data: &'b [u8],
        data_type: u32,
    },
    /// No items (Unknown, or genuinely empty).
    None,
}

/// Zero-copy log entry — borrows strings from source data buffers.
///
/// All `&'a str` fields borrow from the tracev3 file buffer, DSC files,
/// or `UUIDText` files passed to [`super::tracev3::visit_tracev3`].
/// The `'b` lifetime covers raw item bytes borrowed from chunk data or
/// the oversize cache — scoped to a single chunkset iteration.
///
/// The log message is **not** eagerly formatted. Call `.message()` to format
/// the message string on demand. This is the only allocation point.
///
/// Visit callbacks receive entries by reference, and entries cannot be cloned: the fields of a
/// visited entry cannot change, so the message and the format string error text can be cached on
/// first use.
///
/// Note: all fields stay public, so users can build a `LogEntry` directly (in tests, for
/// instance). Start its caches empty: `RefCell::new(None)` and `OnceCell::new()`.
#[derive(Debug)]
pub struct LogEntry<'a, 'b> {
    pub subsystem: Option<&'b str>,
    pub category: Option<&'b str>,
    pub thread_id: u64,
    pub pid: u64,
    pub euid: u32,
    /// Persona ID from the firehose entry — present if `HAS_PERSONA` (0x0040).
    /// Added in Golden Gate/iOS 27.
    pub persona_id: Option<u32>,
    pub library: Option<&'a str>,
    pub library_uuid: Uuid,
    pub activity_id: u64,
    pub parent_activity_id: Option<u64>,
    pub time: f64,
    pub event_type: EventType,
    pub log_type: LogType,
    pub process: Option<&'a str>,
    pub process_uuid: Uuid,
    pub format_string: Option<&'a str>,
    pub boot_uuid: Uuid,
    pub timezone_name: &'a str,
    pub evidence: Rc<PathBuf>,
    pub message_flags: Vec<MessageFlags>,
    pub items: ItemsData<'b>,
    // Signpost fields — populated only for Signpost entries, 0 otherwise.
    pub signpost_id: u64,
    pub signpost_name: u32,

    pub resolved_message: std::cell::RefCell<Option<Rc<String>>>,

    /// Why the format string lookup failed (old pipeline parity).
    /// When `format_string` is None, its text replaces `<missing format string>`.
    pub format_string_error: Option<FormatStringError>,
    /// Text of `format_string_error`, rendered on first use.
    /// Most entries never need it, so it is not built at parse time.
    /// It is cached because [`Self::raw_message`] returns a `&str` that must live as long as the entry.
    pub format_string_error_text: OnceCell<String>,
}

impl<'a, 'b> LogEntry<'a, 'b> {
    /// Return the deferred raw item data used to format this entry's message.
    ///
    /// The returned value borrows from this `LogEntry`; callers can inspect or parse it
    /// while the visitor callback is active.
    pub fn items(&self) -> &ItemsData<'b> {
        &self.items
    }

    /// Format the log message on demand and cache it.
    ///
    /// This is the main allocation point: visiting entries mostly borrows from the parsed data.
    /// To reuse one buffer across entries, use [`Self::write_message`].
    pub fn message(&self) -> Rc<String> {
        if let Some(msg) = self.cached_message() {
            return msg;
        }

        let mut msg = String::new();
        self.write_formatted_message(&mut msg);

        let msg = Rc::new(msg);
        if let Ok(mut borrow) = self.resolved_message.try_borrow_mut() {
            *borrow = Some(msg.clone());
        }
        msg
    }

    /// Append the log message to `out`.
    ///
    /// Same text as [`Self::message`], but written into a caller-owned buffer that can
    /// be reused across entries; the result is not cached on the entry.
    pub fn write_message(&self, out: &mut String) {
        match self.cached_message() {
            Some(msg) => out.push_str(&msg),
            None => self.write_formatted_message(out),
        }
    }

    fn cached_message(&self) -> Option<Rc<String>> {
        self.resolved_message.try_borrow().ok()?.clone()
    }

    /// Effective format string — falls back to error string for parity with old pipeline.
    fn effective_format_string(&self) -> Option<&str> {
        if self.format_string.is_some() {
            return self.format_string;
        }
        let error = self.format_string_error.as_ref()?;
        Some(
            self.format_string_error_text
                .get_or_init(|| error.to_string()),
        )
    }

    /// Raw format string or old-pipeline fallback text when lookup failed.
    pub fn raw_message(&self) -> &str {
        if self.event_type == EventType::Trace {
            return "";
        }
        self.effective_format_string().unwrap_or_default()
    }

    /// Format the message from raw items and format string, appending to `out`.
    fn write_formatted_message(&self, out: &mut String) {
        let fmt_str = self.effective_format_string();
        match &self.items {
            ItemsData::Regular {
                data,
                flags,
                is_oversize,
                ..
            } => {
                let (mut items, backtrace, remaining_private_data) =
                    match parse_items_data(data, *flags) {
                        Ok((remaining, d)) => (d.items, d.backtrace_data, remaining),
                        Err(_) => (Vec::new(), None, &[][..]),
                    };
                if let ItemsData::Regular {
                    private_data_context: Some(ctx),
                    ..
                } = &self.items
                {
                    fill_private_data(
                        &mut items,
                        ctx.private_data,
                        ctx.private_strings_offset,
                        ctx.private_data_virtual_offset,
                    );
                } else if !remaining_private_data.is_empty() {
                    fill_private_data(&mut items, remaining_private_data, 0, 0);
                }
                // The item bytes bound the size of the substituted values.
                out.reserve(fmt_str.map_or(0, str::len) + data.len());
                self.write_parity_prefix(out, if *is_oversize { None } else { backtrace });
                format_message_into(out, fmt_str, &items);
            }
            ItemsData::Trace { data } => {
                let items = parse_trace_items(data);
                format_message_into(out, fmt_str, &items);
            }
            ItemsData::Loss { .. } => {}
            ItemsData::Simpledump { message, .. } => out.push_str(message),
            ItemsData::Statedump {
                title_name,
                decoder_library,
                decoder_type,
                statedump_data,
                data_type,
            } => {
                let data_string = format_statedump_data(*data_type, statedump_data, title_name);
                let _ = write!(
                    out,
                    "title: {title_name}\nObject Type: {decoder_library}\nObject Type: {decoder_type}\n{data_string}"
                );
            }
            ItemsData::None => format_message_into(out, fmt_str, &[]),
        }
    }

    /// Compute wall-clock timestamp on demand from `time` (nanoseconds since UNIX epoch).
    pub fn timestamp(&self) -> Timestamp {
        Timestamp::from_nanosecond(self.time as i128).unwrap_or(Timestamp::UNIX_EPOCH)
    }

    /// Write the backtrace and signpost prefixes (in that order) for parity with the old pipeline.
    fn write_parity_prefix(&self, out: &mut String, backtrace: Option<&[u8]>) {
        if let Some(bt_data) = backtrace {
            let bt_str = format_backtrace(bt_data);
            if !bt_str.is_empty() {
                out.push_str("Backtrace:\n");
                out.push_str(&bt_str);
                out.push('\n');
            }
        }

        if self.event_type == EventType::Signpost {
            let _ = write!(
                out,
                "Signpost ID: {:X} - Signpost Name: {:X}\n ",
                self.signpost_id, self.signpost_name,
            );
        }
    }
}

/// Format raw backtrace bytes into the old pipeline's string format.
///
/// Layout: 3 unknown bytes, `uuid_count` (u8), `offset_count` (u16 LE),
/// UUIDs (`uuid_count` x 16, big-endian u128), offsets (`offset_count` x 4, LE u32),
/// indexes (`offset_count` x 1).
///
/// Output: one line per offset: `"UUID_HEX" +0xOFFSET_DECIMAL` joined by newlines.
/// Matches old pipeline's `FirehosePreamble::get_backtrace_data()`.
fn format_backtrace(data: &[u8]) -> String {
    try_format_backtrace(data).unwrap_or_default()
}

fn try_format_backtrace(data: &[u8]) -> Option<String> {
    let ([_, _, _, uuid_count, offset_lo, offset_hi], data) = data.split_first_chunk::<6>()?;
    let uuid_count = usize::from(*uuid_count);
    let offset_count = usize::from(u16::from_le_bytes([*offset_lo, *offset_hi]));

    let (uuid_bytes, data) = data.split_at_checked(uuid_count * 16)?;
    let (offset_bytes, data) = data.split_at_checked(offset_count * 4)?;
    let indexes = data.get(..offset_count)?;

    let (uuid_chunks, _) = uuid_bytes.as_chunks::<16>();
    let uuids: Vec<u128> = uuid_chunks
        .iter()
        .copied()
        .map(u128::from_be_bytes)
        .collect();

    let (offset_chunks, _) = offset_bytes.as_chunks::<4>();
    let offsets: Vec<u32> = offset_chunks
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();

    let lines: Vec<String> = indexes
        .iter()
        .enumerate()
        .map(|(i, &idx)| {
            let uuid = uuids.get(idx as usize).copied().unwrap_or(0);
            let offset = offsets.get(i).copied().unwrap_or(0);
            // Old pipeline uses: format!("\"{:X}\" +0x{:?}", uuid, offset)
            // {:?} on u32 gives decimal, so +0x prefix is cosmetic (matches old behavior)
            format!("\"{uuid:X}\" +0x{offset:?}")
        })
        .collect();

    Some(lines.join("\n"))
}

// Statedump data type constants (matches src/constants.rs)
const STATEDUMP_DATA_PLIST: u32 = 1;
const STATEDUMP_DATA_PROTOBUF: u32 = 2;
const STATEDUMP_DATA_OBJECT: u32 = 3;

/// Format statedump data based on its type (plist, protobuf, custom object, or raw string).
fn format_statedump_data(data_type: u32, data: &[u8], title_name: &str) -> String {
    match data_type {
        STATEDUMP_DATA_PLIST => {
            if data.is_empty() {
                return String::from("Empty plist data");
            }
            match plist::from_bytes::<plist::Value>(data) {
                Ok(value) => serde_json::to_string(&value)
                    .unwrap_or_else(|_| String::from("Failed to convert plist data to json")),
                // plist could also just be plaintext
                Err(_) => match crate::helpers::utf8_str_from_cstring(data) {
                    Ok((_, string_data)) => String::from(string_data),
                    Err(err) => {
                        error!("Failed to extract plist string from statedump: {err:?}");
                        String::from("Failed to extract plist string from statedump")
                    }
                },
            }
        }
        STATEDUMP_DATA_PROTOBUF => match sunlight::light::extract_protobuf(data) {
            Ok(map) => {
                let map: std::collections::BTreeMap<_, _> = map.into_iter().collect();
                serde_json::to_string(&map)
                    .unwrap_or_else(|_| String::from("Failed to serialize Protobuf HashMap"))
            }
            Err(_) => format!(
                "Failed to parse StateDump protobuf: {}",
                base64::engine::general_purpose::STANDARD.encode(data)
            ),
        },
        STATEDUMP_DATA_OBJECT => format_statedump_object(data, title_name),
        _ => std::str::from_utf8(data)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| String::from("Failed to extract statedump data")),
    }
}

/// Decode a statedump custom object (`data_type=3`) using the appropriate decoder.
fn format_statedump_object(data: &[u8], title_name: &str) -> String {
    let result = match title_name {
        "CLDaemonStatusStateTracker" => {
            location::get_daemon_status_tracker(data).map(|(_, r)| r.to_string())
        }
        "CLClientManagerStateTracker" => {
            location::get_state_tracker_data(data).map(|(_, r)| r.to_string())
        }
        "CLLocationManagerStateTracker" => {
            location::get_location_tracker_state(data).map(|(_, r)| r.to_string())
        }
        "DNS Configuration" => config::get_dns_config(data).map(|(_, r)| r.to_string()),
        "Network information" => config::get_network_interface(data).map(|(_, r)| r.to_string()),
        _ => {
            return format!(
                "Unsupported Statedump object: {title_name}-{}",
                base64::engine::general_purpose::STANDARD.encode(data)
            );
        }
    };
    match result {
        Ok(s) => s,
        Err(_) => format!("Failed to parse statedump object: {title_name}"),
    }
}

impl Serialize for LogEntry<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // UUIDs as uppercase hex without hyphens, matching the historical
        // output format (and the CSV output)
        let mut uuid_buffer = Uuid::encode_buffer();
        let mut state = serializer.serialize_struct("LogEntry", 22)?;
        state.serialize_field("subsystem", &self.subsystem)?;
        state.serialize_field("category", &self.category)?;
        state.serialize_field("thread_id", &self.thread_id)?;
        state.serialize_field("pid", &self.pid)?;
        state.serialize_field("euid", &self.euid)?;
        state.serialize_field("persona_id", &self.persona_id)?;
        state.serialize_field("library", &self.library)?;
        state.serialize_field(
            "library_uuid",
            &*self.library_uuid.simple().encode_upper(&mut uuid_buffer),
        )?;
        state.serialize_field("activity_id", &self.activity_id)?;
        state.serialize_field("parent_activity_id", &self.parent_activity_id)?;
        state.serialize_field("time", &self.time)?;
        // RFC3339 rendering of `time`, matching the historical output format
        let timestamp = Timestamp::from_nanosecond(self.time as i128)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .to_string();
        state.serialize_field("timestamp", timestamp.as_str())?;
        state.serialize_field("event_type", &self.event_type)?;
        state.serialize_field("log_type", &self.log_type)?;
        state.serialize_field("process", &self.process)?;
        state.serialize_field(
            "process_uuid",
            &*self.process_uuid.simple().encode_upper(&mut uuid_buffer),
        )?;
        let message = self.message();
        state.serialize_field("message", message.as_str())?;
        state.serialize_field("format_string", &self.effective_format_string())?;
        state.serialize_field(
            "boot_uuid",
            &*self.boot_uuid.simple().encode_upper(&mut uuid_buffer),
        )?;
        state.serialize_field("timezone_name", self.timezone_name)?;
        let evidence = self.evidence.to_string_lossy();
        state.serialize_field("evidence", evidence.as_ref())?;
        state.serialize_field("message_flags", &self.message_flags)?;
        state.end()
    }
}
