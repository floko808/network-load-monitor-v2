//! Shared monitor state and controller behind the web API.
//!
//! Mirrors `nlm-gui`'s `MonitorApp` (live capture, rolling window rotation,
//! drain-and-session-total on stop, async pcap loading with progress/cancel,
//! instant protocol detail toggles, post-hoc column filters, CSV export) while
//! also supporting `nlm-cli`'s pre-count frame filters.

use nlm_core::capture::{select_backend, Capture, StatsSink};
use nlm_core::consts::{DEFAULT_LINK_MBPS, LICENSE_NAME, SOFTWARE_NAME, VERSION};
use nlm_core::filter::{self, FrameFilter};
use nlm_core::fmt::{fmt_bytes, fmt_hms};
use nlm_core::iface::{self, Interface};
use nlm_core::pcap::{self, LoadResult};
use nlm_core::report::{
    build_report, DisplayFilter, LoadLevel, Report, RowKind, COLUMNS, FILTERABLE_COLUMNS,
};
use nlm_core::stats::{Snapshot, Stats};
use nlm_core::{Protocol, PROTO_ORDER};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const HISTORY_MAX: usize = 120;

/// Pre-count filter strings (same syntax as `nlm-cli`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PreFilterInput {
    pub vlan: String,
    pub redundancy: String,
    pub appid: String,
    pub goid: String,
    pub svid: String,
}

impl PreFilterInput {
    pub fn compile(&self) -> Result<FrameFilter, String> {
        fn opt(s: &str) -> Option<&str> {
            let t = s.trim();
            (!t.is_empty()).then_some(t)
        }
        let mut svids: Option<BTreeSet<String>> = None;
        for s in [opt(&self.goid), opt(&self.svid)].into_iter().flatten() {
            svids.get_or_insert_with(BTreeSet::new).extend(filter::parse_ids(s));
        }
        Ok(FrameFilter {
            vlans: opt(&self.vlan).map(filter::parse_vlans).transpose()?,
            redundancy: opt(&self.redundancy).map(filter::parse_redundancy).transpose()?,
            appids: opt(&self.appid).map(filter::parse_appids).transpose()?,
            svids,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct IfaceDto {
    pub id: String,
    pub label: String,
    pub display: String,
    pub speed_mbps: Option<u32>,
}

impl From<&Interface> for IfaceDto {
    fn from(i: &Interface) -> Self {
        IfaceDto {
            id: i.id.clone(),
            label: i.label.clone(),
            display: i.to_string(),
            speed_mbps: i.speed_mbps,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RowDto {
    pub kind: &'static str,
    pub cells: Vec<String>,
    pub load_pct: Option<f64>,
    pub load_level: &'static str,
    pub bits_per_s: f64,
    pub sim: bool,
    pub redundant: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadProgressDto {
    pub name: String,
    pub packets: u64,
    pub bytes: u64,
    pub percent: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct HistoryPoint {
    pub t_s: f64,
    pub bits_per_s: f64,
    pub load_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StateDto {
    pub software: &'static str,
    pub version: &'static str,
    pub license: &'static str,
    pub mode: &'static str,
    pub status: String,
    pub error: Option<String>,
    pub interfaces: Vec<IfaceDto>,
    pub selected_iface: String,
    pub link_mbps: f64,
    pub duration_s: f64,
    pub refresh_s: f64,
    pub pre_filter: PreFilterInput,
    pub active_filter_summary: String,
    pub all_protocols: Vec<&'static str>,
    pub enabled_protocols: Vec<&'static str>,
    pub columns: Vec<&'static str>,
    pub filterable_columns: Vec<usize>,
    pub display_filter: BTreeMap<usize, Vec<String>>,
    pub seen_values: BTreeMap<usize, Vec<String>>,
    pub rows: Vec<RowDto>,
    pub packets: u64,
    pub bytes: u64,
    pub bytes_human: String,
    pub window_secs: f64,
    pub uptime_secs: f64,
    pub uptime_human: String,
    pub is_session_total: bool,
    pub total_bits_per_s: f64,
    pub total_load_pct: Option<f64>,
    pub load_job: Option<LoadProgressDto>,
    pub history: Vec<HistoryPoint>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct StartCaptureReq {
    pub iface: String,
    pub link_mbps: Option<f64>,
    pub duration_s: Option<f64>,
    pub refresh_s: Option<f64>,
    pub pre_filter: Option<PreFilterInput>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ConfigUpdateReq {
    pub enabled_protocols: Option<Vec<String>>,
    pub link_mbps: Option<f64>,
    pub duration_s: Option<f64>,
    pub refresh_s: Option<f64>,
    pub selected_iface: Option<String>,
    /// Map of column index -> allowed values (empty/null clears that column).
    pub display_filter: Option<HashMap<usize, Option<Vec<String>>>>,
    pub clear_display_filter: Option<bool>,
}

struct LoadJob {
    name: String,
    temp_path: PathBuf,
    progress: Arc<Mutex<(u64, u64, f64)>>,
    result: Arc<Mutex<Option<Result<LoadResult, String>>>>,
    cancel: Arc<AtomicBool>,
}

pub struct MonitorController {
    interfaces: Vec<Interface>,
    selected_iface: String,
    link_mbps: f64,
    duration_s: f64,
    refresh_s: f64,
    pre_filter: PreFilterInput,
    active_filter_summary: String,

    stats: Arc<Stats>,
    capture: Option<Capture>,
    stopping: Option<Instant>,
    started: Option<Instant>,
    last_rotate: Instant,

    snapshot: Option<Snapshot>,
    enabled: BTreeSet<Protocol>,
    display_filter: DisplayFilter,
    seen: HashMap<usize, BTreeSet<String>>,
    history: VecDeque<HistoryPoint>,

    load: Option<LoadJob>,
    status: String,
    error: Option<String>,
}

impl Default for MonitorController {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorController {
    pub fn new() -> Self {
        let interfaces = iface::list_interfaces();
        let chosen = interfaces
            .iter()
            .find(|i| i.speed_mbps.is_some())
            .or_else(|| interfaces.first());
        let selected_iface = chosen.map(|i| i.id.clone()).unwrap_or_default();
        let link_mbps = chosen
            .and_then(|i| i.speed_mbps)
            .map(f64::from)
            .unwrap_or(DEFAULT_LINK_MBPS);

        MonitorController {
            interfaces,
            selected_iface,
            link_mbps,
            duration_s: 0.0, // continuous by default for remote web operation
            refresh_s: 1.0,
            pre_filter: PreFilterInput::default(),
            active_filter_summary: String::new(),
            stats: Arc::new(Stats::new()),
            capture: None,
            stopping: None,
            started: None,
            last_rotate: Instant::now(),
            snapshot: None,
            enabled: PROTO_ORDER.into_iter().collect(),
            display_filter: DisplayFilter::default(),
            seen: HashMap::new(),
            history: VecDeque::new(),
            load: None,
            status: "Idle. Pick an interface and press Start, or upload a pcap/pcapng file.".into(),
            error: None,
        }
    }

    pub fn is_capturing(&self) -> bool {
        self.capture.is_some()
    }

    pub fn is_loading(&self) -> bool {
        self.load.is_some()
    }

    pub fn refresh_interfaces(&mut self) {
        self.interfaces = iface::list_interfaces();
        if self.selected_iface.is_empty()
            || !self.interfaces.iter().any(|i| i.id == self.selected_iface)
        {
            if let Some(chosen) = self
                .interfaces
                .iter()
                .find(|i| i.speed_mbps.is_some())
                .or_else(|| self.interfaces.first())
            {
                self.selected_iface = chosen.id.clone();
                if let Some(mbps) = chosen.speed_mbps {
                    self.link_mbps = f64::from(mbps);
                }
            }
        }
    }

    pub fn start_capture(&mut self, req: StartCaptureReq) -> Result<(), String> {
        if self.is_loading() {
            return Err("A capture file is currently loading; cancel or wait for it to finish.".into());
        }
        if self.is_capturing() {
            return Err("A capture is already running. Stop it first.".into());
        }

        self.refresh_interfaces();
        let wanted = if req.iface.trim().is_empty() {
            self.selected_iface.clone()
        } else {
            req.iface.trim().to_string()
        };
        let target = iface::resolve(&wanted, &self.interfaces)
            .cloned()
            .ok_or_else(|| format!("Network interface not found: {wanted}"))?;

        let pre_input = req.pre_filter.unwrap_or_else(|| self.pre_filter.clone());
        let frame_filter = pre_input.compile()?;

        if let Some(mbps) = req.link_mbps {
            if mbps.is_finite() && (1.0..=400_000.0).contains(&mbps) {
                self.link_mbps = mbps;
            }
        } else if let Some(mbps) = target.speed_mbps {
            self.link_mbps = f64::from(mbps);
        }
        if let Some(d) = req.duration_s {
            if d.is_finite() && (0.0..=86_400.0).contains(&d) {
                self.duration_s = d;
            }
        }
        if let Some(r) = req.refresh_s {
            if r.is_finite() && (0.25..=60.0).contains(&r) {
                self.refresh_s = r;
            }
        }

        let backend = select_backend().map_err(|e| e.to_string())?;
        let stats = Arc::new(Stats::new());
        let sink = StatsSink::new(stats.clone(), frame_filter.clone());
        let capture = Capture::start(backend.clone(), &target.id, sink).map_err(|e| e.to_string())?;

        self.selected_iface = target.id.clone();
        self.pre_filter = pre_input;
        self.active_filter_summary = if frame_filter.is_empty() {
            String::new()
        } else {
            frame_filter.summary()
        };
        self.stats = stats;
        self.snapshot = None;
        self.seen.clear();
        self.history.clear();
        self.error = None;
        self.capture = Some(capture);
        self.stopping = None;
        self.started = Some(Instant::now());
        self.last_rotate = Instant::now();
        self.status = format!("Capturing on {target} via {backend}");
        Ok(())
    }

    pub fn request_stop(&mut self) {
        if let Some(c) = &self.capture {
            c.stop();
            self.stopping = Some(Instant::now());
            self.status = "Stopping...".into();
        }
    }

    pub fn stop_immediately(&mut self) {
        if let Some(mut c) = self.capture.take() {
            c.stop();
            c.shutdown();
        }
        self.stopping = None;
        if let Some(job) = self.load.take() {
            job.cancel.store(true, Ordering::Relaxed);
            let _ = std::fs::remove_file(&job.temp_path);
        }
    }

    fn finish_stop(&mut self) {
        if let Some(mut c) = self.capture.take() {
            c.shutdown();
            if let Some(err) = c.take_error() {
                self.error = Some(err);
            }
        }
        self.stopping = None;
        let snap = self.stats.session_snapshot();
        let elapsed = snap.uptime_secs;
        self.status = format!(
            "Stopped. {} packets, {} over {}",
            snap.packets,
            fmt_bytes(snap.bytes as f64),
            fmt_hms(elapsed)
        );
        self.snapshot = Some(snap);
    }

    pub fn update_config(&mut self, req: ConfigUpdateReq) -> Result<(), String> {
        if let Some(protos) = req.enabled_protocols {
            let mut next = BTreeSet::new();
            for name in protos {
                let p = protocol_from_name(&name)
                    .ok_or_else(|| format!("Unknown protocol: {name}"))?;
                next.insert(p);
            }
            self.enabled = next;
        }
        if let Some(mbps) = req.link_mbps {
            if !(mbps.is_finite() && (1.0..=400_000.0).contains(&mbps)) {
                return Err("Link speed must be between 1 and 400000 Mb/s".into());
            }
            self.link_mbps = mbps;
        }
        if let Some(d) = req.duration_s {
            if !(d.is_finite() && (0.0..=86_400.0).contains(&d)) {
                return Err("Duration must be between 0 and 86400 seconds".into());
            }
            self.duration_s = d;
        }
        if let Some(r) = req.refresh_s {
            if !(r.is_finite() && (0.25..=60.0).contains(&r)) {
                return Err("Refresh window must be between 0.25 and 60 seconds".into());
            }
            self.refresh_s = r;
        }
        if let Some(iface_id) = req.selected_iface {
            if !self.is_capturing() {
                if let Some(i) = iface::resolve(&iface_id, &self.interfaces) {
                    self.selected_iface = i.id.clone();
                    if req.link_mbps.is_none() {
                        if let Some(mbps) = i.speed_mbps {
                            self.link_mbps = f64::from(mbps);
                        }
                    }
                }
            }
        }
        if req.clear_display_filter == Some(true) {
            self.display_filter.clear();
        }
        if let Some(df) = req.display_filter {
            for (col, vals) in df {
                if !FILTERABLE_COLUMNS.contains(&col) {
                    continue;
                }
                let set = vals.and_then(|v| {
                    let s: BTreeSet<String> = v.into_iter().collect();
                    (!s.is_empty()).then_some(s)
                });
                self.display_filter.set(col, set);
            }
        }
        Ok(())
    }

    pub fn start_pcap_load(
        &mut self,
        name: String,
        temp_path: PathBuf,
        pre_filter: Option<PreFilterInput>,
    ) -> Result<(), String> {
        if self.is_loading() {
            let _ = std::fs::remove_file(&temp_path);
            return Err("Another capture file is already loading.".into());
        }
        let pre_input = pre_filter.unwrap_or_else(|| self.pre_filter.clone());
        let frame_filter = match pre_input.compile() {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(e);
            }
        };

        if self.is_capturing() {
            self.request_stop();
            self.finish_stop();
        }

        let progress = Arc::new(Mutex::new((0u64, 0u64, 0.0f64)));
        let result = Arc::new(Mutex::new(None));
        let cancel = Arc::new(AtomicBool::new(false));
        let job = LoadJob {
            name: name.clone(),
            temp_path: temp_path.clone(),
            progress: progress.clone(),
            result: result.clone(),
            cancel: cancel.clone(),
        };

        let filter_for_thread = frame_filter.clone();
        std::thread::spawn(move || {
            let outcome = pcap::load_file(&temp_path, &filter_for_thread, &mut |p, b, pct| {
                if let Ok(mut g) = progress.lock() {
                    *g = (p, b, pct);
                }
                !cancel.load(Ordering::Relaxed)
            })
            .map_err(|e| e.to_string());
            let _ = std::fs::remove_file(&temp_path);
            if let Ok(mut slot) = result.lock() {
                *slot = Some(outcome);
            }
        });

        self.pre_filter = pre_input;
        self.active_filter_summary = if frame_filter.is_empty() {
            String::new()
        } else {
            frame_filter.summary()
        };
        self.error = None;
        self.status = format!("Loading {name}...");
        self.load = Some(job);
        Ok(())
    }

    pub fn cancel_pcap_load(&mut self) {
        if let Some(job) = &self.load {
            job.cancel.store(true, Ordering::Relaxed);
            self.status = format!("Cancelling load of {}...", job.name);
        }
    }

    pub fn clear_error(&mut self) {
        self.error = None;
    }

    /// Periodic tick (every ~200 ms). Returns `true` if clients should be
    /// notified of updated state.
    pub fn tick(&mut self) -> bool {
        let mut changed = false;

        if let Some(job) = &self.load {
            changed = true;
            let finished = job.result.lock().ok().and_then(|mut r| r.take());
            if let Some(outcome) = finished {
                let name = job.name.clone();
                let cancelled = job.cancel.load(Ordering::Relaxed);
                self.load = None;
                match outcome {
                    Ok(res) if !cancelled => {
                        self.status = format!(
                            "Loaded {name}: {} packets, {} spanning {:.3} s",
                            res.packets,
                            fmt_bytes(res.bytes as f64),
                            res.duration_s
                        );
                        self.seen.clear();
                        self.history.clear();
                        self.stats = Arc::new(Stats::new());
                        self.snapshot = Some(Snapshot::offline(
                            res.stats,
                            res.duration_s,
                            res.packets,
                            res.bytes,
                        ));
                    }
                    Ok(_) => {
                        self.status = format!("Cancelled loading {name}.");
                    }
                    Err(e) => {
                        self.error = Some(format!("Could not read {name}: {e}"));
                        self.status = format!("Failed to load {name}.");
                    }
                }
            }
        }

        if self.is_capturing() {
            changed = true;
            if let Some(since) = self.stopping {
                let drained = self.capture.as_ref().is_none_or(|c| !c.is_running());
                if drained || since.elapsed() > DRAIN_TIMEOUT {
                    self.finish_stop();
                }
                return true;
            }

            if self.duration_s > 0.0 {
                if let Some(started) = self.started {
                    if started.elapsed().as_secs_f64() >= self.duration_s {
                        self.request_stop();
                        return true;
                    }
                }
            }

            if self.capture.as_ref().is_some_and(|c| !c.is_running()) {
                self.finish_stop();
                return true;
            }

            let rotated = self.last_rotate.elapsed().as_secs_f64() >= self.refresh_s;
            if rotated {
                self.stats.rotate();
                self.last_rotate = Instant::now();
            }

            let snap = self.stats.snapshot();
            self.status = format!(
                "Capturing - {} packets, {}, uptime {}",
                snap.packets,
                fmt_bytes(snap.bytes as f64),
                fmt_hms(snap.uptime_secs)
            );

            if rotated {
                let report = build_report(&snap, &self.enabled, self.link_mbps, &DisplayFilter::default());
                let (bps, pct) = total_rate(&report);
                if self.history.len() == HISTORY_MAX {
                    self.history.pop_front();
                }
                self.history.push_back(HistoryPoint {
                    t_s: snap.uptime_secs,
                    bits_per_s: bps,
                    load_pct: pct.unwrap_or(0.0),
                });
            }

            self.snapshot = Some(snap);
        }

        changed
    }

    pub fn current_report(&mut self) -> Report {
        let report = match &self.snapshot {
            Some(snap) => build_report(snap, &self.enabled, self.link_mbps, &self.display_filter),
            None => build_report(
                &Snapshot::offline(Default::default(), 1.0, 0, 0),
                &self.enabled,
                self.link_mbps,
                &self.display_filter,
            ),
        };
        for (col, values) in &report.seen_values {
            self.seen.entry(*col).or_default().extend(values.iter().cloned());
        }
        report
    }

    pub fn export_csv(&mut self) -> String {
        let report = self.current_report();
        let mut out = String::new();
        out.push_str(&COLUMNS.join(","));
        out.push('\n');
        for row in &report.rows {
            let cells: Vec<String> = row.cells.iter().map(|c| csv_escape(c)).collect();
            out.push_str(&cells.join(","));
            out.push('\n');
        }
        out
    }

    pub fn state_dto(&mut self) -> StateDto {
        let report = self.current_report();
        let (total_bits_per_s, total_load_pct) = total_rate(&report);

        let mode = if self.load.is_some() {
            "loading"
        } else if self.stopping.is_some() {
            "stopping"
        } else if self.capture.is_some() {
            "capturing"
        } else if self.snapshot.is_some() {
            "stopped"
        } else {
            "idle"
        };

        let rows = report
            .rows
            .iter()
            .map(|r| RowDto {
                kind: match r.kind {
                    RowKind::Detail => "detail",
                    RowKind::Idle => "idle",
                    RowKind::Subtotal => "subtotal",
                    RowKind::Other => "other",
                    RowKind::Total => "total",
                },
                cells: r.cells.to_vec(),
                load_pct: r.load_pct,
                load_level: match r.load_level() {
                    LoadLevel::Normal => "normal",
                    LoadLevel::Warn => "warn",
                    LoadLevel::Critical => "critical",
                },
                bits_per_s: r.bits_per_s,
                sim: r.sim,
                redundant: r.redundant,
            })
            .collect();

        let mut display_filter = BTreeMap::new();
        for &col in &FILTERABLE_COLUMNS {
            if let Some(allowed) = self.display_filter.allowed(col) {
                display_filter.insert(col, allowed.iter().cloned().collect());
            }
        }

        let mut seen_values = BTreeMap::new();
        for &col in &FILTERABLE_COLUMNS {
            let vals: Vec<String> = self
                .seen
                .get(&col)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            seen_values.insert(col, vals);
        }

        let load_job = self.load.as_ref().map(|j| {
            let (packets, bytes, percent) = j.progress.lock().map(|g| *g).unwrap_or((0, 0, 0.0));
            LoadProgressDto { name: j.name.clone(), packets, bytes, percent }
        });

        StateDto {
            software: SOFTWARE_NAME,
            version: VERSION,
            license: LICENSE_NAME,
            mode,
            status: self.status.clone(),
            error: self.error.clone(),
            interfaces: self.interfaces.iter().map(IfaceDto::from).collect(),
            selected_iface: self.selected_iface.clone(),
            link_mbps: self.link_mbps,
            duration_s: self.duration_s,
            refresh_s: self.refresh_s,
            pre_filter: self.pre_filter.clone(),
            active_filter_summary: self.active_filter_summary.clone(),
            all_protocols: PROTO_ORDER.iter().map(|p| p.name()).collect(),
            enabled_protocols: PROTO_ORDER
                .iter()
                .filter(|p| self.enabled.contains(p))
                .map(|p| p.name())
                .collect(),
            columns: COLUMNS.to_vec(),
            filterable_columns: FILTERABLE_COLUMNS.to_vec(),
            display_filter,
            seen_values,
            rows,
            packets: report.packets,
            bytes: report.bytes,
            bytes_human: fmt_bytes(report.bytes as f64),
            window_secs: report.window_secs,
            uptime_secs: report.uptime_secs,
            uptime_human: fmt_hms(report.uptime_secs),
            is_session_total: report.is_session_total,
            total_bits_per_s,
            total_load_pct,
            load_job,
            history: self.history.iter().cloned().collect(),
        }
    }
}

impl Drop for MonitorController {
    fn drop(&mut self) {
        self.stop_immediately();
    }
}

fn total_rate(report: &Report) -> (f64, Option<f64>) {
    report
        .rows
        .iter()
        .find(|r| r.kind == RowKind::Total)
        .map(|r| (r.bits_per_s, r.load_pct))
        .unwrap_or((0.0, Some(0.0)))
}

fn protocol_from_name(s: &str) -> Option<Protocol> {
    PROTO_ORDER
        .into_iter()
        .find(|p| p.name().eq_ignore_ascii_case(s.trim()))
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
