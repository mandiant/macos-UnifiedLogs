// Copyright 2022 Mandiant, Inc. All Rights Reserved
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and limitations under the License.

use macos_unifiedlogs::cache::{StringCatalog, StringStorage};
use macos_unifiedlogs::chunks::firehose::item::{parse_items_data, parse_trace_items};
use macos_unifiedlogs::filesystem::{InMemoryProvider, LiveSystemProvider, LogarchiveProvider};
use macos_unifiedlogs::log_entry::{ItemsData, LogEntry};
use macos_unifiedlogs::logarchive::{VisitOptions, visit_provider_with_options};
use macos_unifiedlogs::timesync::TimestampResolver;
use macos_unifiedlogs::tracev3::{OversizeCache, visit_tracev3};
use macos_unifiedlogs::traits::FileProvider;
use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::level_filters::LevelFilter;
use tracing::{error, info, warn};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt::layer, layer::SubscriberExt};

use clap::{Parser, ValueEnum, builder};
use csv::Writer;

/// Global atomic flag to track SIGINT signal
static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

/// Signal handler function for SIGINT
extern "C" fn handle_sigint(_sig: libc::c_int) {
    SIGINT_RECEIVED.store(true, Ordering::SeqCst);
}

use crate::bookmark::Bookmark;

mod bookmark;

struct ParseContext<'a> {
    writer: &'a mut OutputWriter,
    resume: bool,
    // Snapshot of bookmark timestamp at start of this run.
    // Important: tracev3 files are not guaranteed to be processed in timestamp order.
    // We must not advance the filter threshold mid-run, or we can incorrectly drop
    // older entries from later-processed files.
    resume_timestamp: f64,
    max_seen_timestamp: f64,
    log_count: usize,
    skipped_count: usize,
    /// First failed write: output is incomplete from there on.
    write_failure: Option<Box<dyn Error>>,
}

impl<'a> ParseContext<'a> {
    fn new(writer: &'a mut OutputWriter, bookmark: &Arc<Mutex<Bookmark>>, resume: bool) -> Self {
        let resume_timestamp = if resume {
            bookmark.lock().map(|b| b.last_timestamp).unwrap_or(0.0)
        } else {
            0.0
        };
        Self {
            writer,
            resume,
            resume_timestamp,
            max_seen_timestamp: 0.0,
            log_count: 0,
            skipped_count: 0,
            write_failure: None,
        }
    }

    /// Handle one log entry: bookmark filter, write, track counters.
    /// When resume is false, no filtering is performed and bookmark is not updated.
    /// Returns `Break` when the output consumer closed (broken pipe) or on SIGINT.
    fn handle(&mut self, entry: &LogEntry<'_, '_>) -> ControlFlow<()> {
        if SIGINT_RECEIVED.load(Ordering::SeqCst) {
            info!("Interrupted by signal, stopping log parsing");
            return ControlFlow::Break(());
        }
        // Track max timestamp seen (including filtered) to advance bookmark even if all filtered
        if entry.time > self.max_seen_timestamp {
            self.max_seen_timestamp = entry.time;
        }
        // Filter results using the timestamp captured at the start of the run.
        if self.resume && entry.time <= self.resume_timestamp {
            self.skipped_count += 1;
            return ControlFlow::Continue(());
        }
        match self.writer.write_record(entry) {
            Ok(()) => {
                self.log_count += 1;
                ControlFlow::Continue(())
            }
            Err(e) => {
                self.write_failure = Some(e);
                ControlFlow::Break(())
            }
        }
    }

    /// Flush the output, then advance the bookmark to the max timestamp seen
    /// (not just written) to avoid re-scanning. Output that did not fully
    /// reach its destination leaves the bookmark untouched, so the next run
    /// covers that range again.
    fn finish(self, bookmark: &Arc<Mutex<Bookmark>>) -> Result<(), Box<dyn Error>> {
        let delivered = match self.write_failure {
            Some(e) => Err(e),
            None => self.writer.flush(),
        };
        if let Err(e) = delivered {
            if is_broken_pipe(e.as_ref()) {
                info!("Output closed by its consumer, stopping");
                return Ok(());
            }
            return Err(e);
        }
        if self.resume
            && self.max_seen_timestamp > 0.0
            && let Ok(mut book) = bookmark.lock()
        {
            book.update_timestamp(self.max_seen_timestamp);
        }
        info!(
            "Parsed {count} log entries (skipped {skipped} older entries)",
            count = self.log_count,
            skipped = self.skipped_count
        );
        Ok(())
    }
}

/// Walk the error chain looking for a broken pipe (output consumer closed)
fn is_broken_pipe(err: &(dyn Error + 'static)) -> bool {
    let mut source = Some(err);
    while let Some(err) = source {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            return io_err.kind() == std::io::ErrorKind::BrokenPipe;
        }
        source = err.source();
    }
    false
}

#[derive(Parser, Debug)]
#[clap(version, about, long_about = None)]
struct Args {
    /// Mode of operation
    #[clap(short, long)]
    mode: Mode,

    /// Path to logarchive formatted directory (log-archive mode) or tracev3 file (single-file
    /// mode)
    #[clap(short, long)]
    input: Option<PathBuf>,

    /// Filename to save results to
    #[clap(short, long)]
    output: Option<PathBuf>,

    /// Output format. Options: csv, jsonl
    #[clap(short, long, default_value = Format::Jsonl)]
    format: Format,

    /// Append to output file.
    /// If false, will overwrite output file
    #[clap(short, long, default_value = "false")]
    append: bool,

    /// Resume from last position using bookmark
    #[clap(long, default_value = "false")]
    resume: bool,

    /// Path to bookmark file for resuming (defaults to ~/.local/share or ~/Library/Application Support/)
    #[clap(long)]
    bookmark_path: Option<PathBuf>,
}

#[derive(Parser, Debug, Clone, ValueEnum)]
enum Mode {
    Live,
    LogArchive,
    SingleFile,
}

#[derive(Parser, Debug, Clone, ValueEnum)]
enum Format {
    Csv,
    Jsonl,
}

impl From<Format> for builder::OsStr {
    fn from(value: Format) -> Self {
        match value {
            Format::Csv => "csv".into(),
            Format::Jsonl => "jsonl".into(),
        }
    }
}

impl From<Format> for &str {
    fn from(value: Format) -> Self {
        match value {
            Format::Csv => "csv",
            Format::Jsonl => "jsonl",
        }
    }
}

fn main() {
    let log_file =
        File::create(PathBuf::from("issues.jsonl")).expect("Could not create issues.jsonl file");
    let _ = tracing_subscriber::registry()
        .with(
            layer()
                .json()
                .with_file(true)
                .with_line_number(true)
                .with_target(false)
                .flatten_event(true)
                .with_span_list(false)
                .with_writer(log_file),
        )
        .with(LevelFilter::WARN)
        .init();
    info!("Starting Unified Log parser...");

    let args = Args::parse();
    let output_format = args.format;

    // Determine source ID for bookmark
    let source_id = match (&args.mode, &args.input) {
        (Mode::Live, _) => "live".to_string(),
        (Mode::LogArchive | Mode::SingleFile, Some(path)) => path.to_string_lossy().to_string(),
        _ => "unknown".to_string(),
    };

    let mode_str = format!("{:?}", args.mode).to_lowercase();
    let bookmark_path = args
        .bookmark_path
        .clone()
        .unwrap_or_else(|| Bookmark::default_path(&mode_str));

    info!(
        "Using bookmark path: {path}",
        path = bookmark_path.display()
    );

    let mut bookmark = if args.resume {
        Bookmark::load_bookmark(&bookmark_path).unwrap_or_else(|| {
            info!(
                "Creating new bookmark at {path}",
                path = bookmark_path.display()
            );
            Bookmark::new(source_id.clone())
        })
    } else {
        Bookmark::new(source_id.clone())
    };

    // Check if source changed
    // TODO: Also check boot UUID for live mode to detect system reboots.
    // When boot UUID changes, timestamps reset, so we should start fresh.
    if args.resume && bookmark.source_id != source_id {
        warn!(
            "Bookmark source mismatch: expected '{expected}', got '{actual}'. Starting fresh.",
            expected = bookmark.source_id,
            actual = source_id
        );
        bookmark = Bookmark::new(source_id.clone());
    }

    let handle: Box<dyn Write> = if let Some(path) = args.output {
        Box::new(
            fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .unwrap(),
        )
    } else {
        Box::new(std::io::stdout())
    };

    let mut writer = OutputWriter::new(Box::new(handle), output_format.into()).unwrap();

    // Wrap bookmark in Arc<Mutex<>> for shared access
    let bookmark = Arc::new(Mutex::new(bookmark));

    // Set up signal handler using libc
    if args.resume {
        unsafe {
            libc::signal(
                libc::SIGINT,
                handle_sigint as *const () as libc::sighandler_t,
            );
        }
    }

    let resume = args.resume;
    let result = match (args.mode.clone(), args.input.clone()) {
        (Mode::Live, None) => parse_live_system(&mut writer, Arc::clone(&bookmark), resume),
        (Mode::LogArchive, Some(path)) => {
            parse_log_archive(&path, &mut writer, Arc::clone(&bookmark), resume)
        }
        (Mode::SingleFile, Some(path)) => {
            parse_single_file(&path, &mut writer, Arc::clone(&bookmark), resume)
        }
        _ => {
            error!("log-archive and single-file modes require an --input argument");
            Ok(())
        }
    };

    // Check if interrupted by signal
    if SIGINT_RECEIVED.load(Ordering::SeqCst) {
        eprintln!("\nReceived interrupt signal, saving bookmark...");
        match bookmark.lock() {
            Ok(bookmark) => {
                if let Err(e) = bookmark.save_bookmark(&bookmark_path) {
                    eprintln!("Failed to save bookmark on interrupt: {e}");
                } else {
                    eprintln!("Bookmark saved to {path}", path = bookmark_path.display());
                }
            }
            Err(_) => {
                eprintln!(
                    "Warning: Could not acquire bookmark lock (mutex poisoned). Bookmark not saved."
                );
            }
        }
        std::process::exit(0);
    }

    if let Err(e) = result {
        error!("Error during parsing: {e}");
        std::process::exit(1);
    }

    // Save bookmark on normal exit
    if args.resume {
        match bookmark.lock() {
            Ok(bookmark) => {
                if let Err(e) = bookmark.save_bookmark(&bookmark_path) {
                    error!("Failed to save bookmark: {e}");
                } else {
                    info!("Bookmark saved to {path}", path = bookmark_path.display());
                }
            }
            Err(_) => {
                error!("Could not acquire bookmark lock (mutex poisoned). Bookmark not saved.");
            }
        }
    }
}

/// Parse a bare tracev3 file without logarchive context (no timesync or string files:
/// timestamps stay unresolved and format strings come from the entries themselves).
fn parse_single_file(
    path: &Path,
    writer: &mut OutputWriter,
    bookmark: Arc<Mutex<Bookmark>>,
    resume: bool,
) -> Result<(), Box<dyn Error>> {
    let data = fs::read(path)
        .map_err(|e| format!("Failed to open source file {}: {e}", path.display()))?;

    let resolver = TimestampResolver::new(Default::default());
    let storage = StringStorage::new(InMemoryProvider::default());
    let strings = StringCatalog::new(&storage);
    let oversize_cache = OversizeCache::new();

    let mut parse_context = ParseContext::new(writer, &bookmark, resume);
    let _ = visit_tracev3(
        &data,
        &resolver,
        &strings,
        &oversize_cache,
        Rc::new(path.to_path_buf()),
        |entry| parse_context.handle(entry),
    );
    parse_context.finish(&bookmark)
}

// Parse a provided directory path. Currently, expect the path to follow macOS log collect structure
fn parse_log_archive(
    path: &Path,
    writer: &mut OutputWriter,
    bookmark: Arc<Mutex<Bookmark>>,
    resume: bool,
) -> Result<(), Box<dyn Error>> {
    let provider = LogarchiveProvider::new(path);
    parse_trace_file(&provider, writer, bookmark, resume)
}

// Parse a live macOS system
fn parse_live_system(
    writer: &mut OutputWriter,
    bookmark: Arc<Mutex<Bookmark>>,
    resume: bool,
) -> Result<(), Box<dyn Error>> {
    let provider = LiveSystemProvider::default();
    parse_trace_file(&provider, writer, bookmark, resume)
}

// Use the timesync data and lazily-loaded string files to parse the Unified Log data from the provider.
// `ParseContext::handle` returns `Break` on SIGINT or broken pipe, stopping the visit mid-file.
fn parse_trace_file(
    provider: &impl FileProvider,
    writer: &mut OutputWriter,
    bookmark: Arc<Mutex<Bookmark>>,
    resume: bool,
) -> Result<(), Box<dyn Error>> {
    let mut parse_context = ParseContext::new(writer, &bookmark, resume);
    visit_provider_with_options(provider, VisitOptions::default(), |entry| {
        parse_context.handle(entry)
    })?;
    parse_context.finish(&bookmark)?;

    info!("Finished parsing Unified Log data.");
    Ok(())
}

pub struct OutputWriter {
    writer: OutputWriterEnum,
}

enum OutputWriterEnum {
    Csv(Box<Writer<Box<dyn Write>>>),
    Json(Box<dyn Write>),
}

impl OutputWriter {
    pub fn new(writer: Box<dyn Write>, output_format: &str) -> Result<Self, Box<dyn Error>> {
        let writer_enum = match output_format {
            "csv" => {
                let mut csv_writer = Writer::from_writer(writer);
                // Write CSV headers
                csv_writer.write_record([
                    "Timestamp",
                    "Event Type",
                    "Log Type",
                    "Subsystem",
                    "Thread ID",
                    "PID",
                    "EUID",
                    "Persona ID",
                    "Library",
                    "Library UUID",
                    "Activity ID",
                    "Parent Activity ID",
                    "Category",
                    "Process",
                    "Process UUID",
                    "Message",
                    "Raw Message",
                    "Boot UUID",
                    "System Timezone Name",
                    "Items",
                ])?;
                csv_writer.flush()?;
                OutputWriterEnum::Csv(Box::new(csv_writer))
            }
            "jsonl" => OutputWriterEnum::Json(writer),
            _ => {
                error!("Unsupported output format: {output_format}");
                std::process::exit(1);
            }
        };

        Ok(OutputWriter {
            writer: writer_enum,
        })
    }

    pub fn write_record(&mut self, record: &LogEntry<'_, '_>) -> Result<(), Box<dyn Error>> {
        match &mut self.writer {
            OutputWriterEnum::Csv(csv_writer) => {
                let items = match record.items() {
                    ItemsData::Regular { data, flags, .. } => {
                        if let Ok((_, parsed)) = parse_items_data(data, *flags) {
                            parsed.items
                        } else {
                            Vec::new()
                        }
                    }
                    ItemsData::Trace { data } => parse_trace_items(data),
                    _ => Vec::new(),
                };
                csv_writer.write_record(&[
                    &record.timestamp().to_string(),
                    &format!("{:?}", record.event_type),
                    &format!("{:?}", record.log_type),
                    record.subsystem.unwrap_or_default(),
                    &record.thread_id.to_string(),
                    &record.pid.to_string(),
                    &record.euid.to_string(),
                    &record
                        .persona_id
                        .map(|id| id.to_string())
                        .unwrap_or_default(),
                    &record.library.unwrap_or_default(),
                    &format_uuid(record.library_uuid),
                    &record.activity_id.to_string(),
                    &record.parent_activity_id.unwrap_or(0).to_string(),
                    &record.category.unwrap_or_default(),
                    &record.process.unwrap_or_default(),
                    &format_uuid(record.process_uuid),
                    &record.message(),
                    record.raw_message(),
                    &format_uuid(record.boot_uuid),
                    &record.timezone_name,
                    &serde_json::to_value(items).unwrap().to_string(),
                ])?;
            }
            OutputWriterEnum::Json(json_writer) => {
                let items = match record.items() {
                    ItemsData::Regular { data, flags, .. } => {
                        if let Ok((_, parsed)) = parse_items_data(data, *flags) {
                            parsed.items
                        } else {
                            Vec::new()
                        }
                    }
                    ItemsData::Trace { data } => parse_trace_items(data),
                    _ => Vec::new(),
                };

                let mut value = serde_json::to_value(record).unwrap();

                value
                    .as_object_mut()
                    .unwrap()
                    .insert(
                        String::from("items"),
                        serde_json::to_value(&items)
                            .unwrap_or(serde_json::Value::Array(Vec::new())),
                    )
                    .unwrap_or_default();

                writeln!(json_writer, "{}", serde_json::to_string(&value)?)?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), Box<dyn Error>> {
        match &mut self.writer {
            OutputWriterEnum::Csv(csv_writer) => csv_writer.flush()?,
            OutputWriterEnum::Json(json_writer) => json_writer.flush()?,
        }
        Ok(())
    }
}

/// Uppercase hex UUID without hyphens, matching the historical output format.
fn format_uuid(uuid: uuid::Uuid) -> String {
    let mut buffer = uuid::Uuid::encode_buffer();
    uuid.simple().encode_upper(&mut buffer).to_string()
}
