//! Bounded, redacted, atomic evidence-ledger export for the interactive TUI.
//!
//! Exports explain the classification and evidence for the specific scan and
//! selection the user reviewed without executing any cleanup action. All file
//! I/O runs outside the UI loop using private tempfiles and non-clobbering
//! publication so interrupted or failed writes never leave a partial final file
//! or overwrite unrelated data.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::Utc;
use pt_redact::{ExportProfile, FieldClass, RedactionEngine, RedactionPolicy};
use serde::{Deserialize, Serialize};

/// Schema version for exported TUI evidence ledgers.
pub const EVIDENCE_LEDGER_SCHEMA_VERSION: &str = "1.0.0";

const WRITE_CHUNK_BYTES: usize = 8192;

/// Scope of processes included in a captured TUI evidence snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerSelectionScope {
    /// User checked one or more process rows.
    Selected,
    /// No checkboxes were checked; exported the highlighted process row.
    Focused,
}

impl LedgerSelectionScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::Focused => "focused",
        }
    }
}

/// Retained per-process evidence bound to a specific scan generation and stable
/// process identity (`pid`, `start_id`, `uid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedEvidenceRecord {
    pub pid: u32,
    pub start_id: String,
    pub uid: u32,
    pub comm: String,
    pub command: String,
    pub classification: String,
    pub recommended_action: String,
    pub score: u32,
    pub confidence: Option<String>,
    pub why_summary: Option<String>,
    pub top_evidence: Vec<String>,
    pub plan_preview: Vec<String>,
    pub provenance_headline: Option<String>,
    pub provenance_caveats: Vec<String>,
    pub blast_radius_risk: Option<String>,
    pub galaxy_brain: Option<String>,
    pub blocked_reasons: Vec<String>,
}

impl RetainedEvidenceRecord {
    /// Count distinct structured evidence/explanation entries retained for this process.
    pub fn evidence_count(&self) -> usize {
        self.top_evidence.len()
            + self.plan_preview.len()
            + self.provenance_caveats.len()
            + self.blocked_reasons.len()
            + usize::from(
                self.why_summary
                    .as_ref()
                    .is_some_and(|s| !s.trim().is_empty()),
            )
            + usize::from(
                self.provenance_headline
                    .as_ref()
                    .is_some_and(|s| !s.trim().is_empty()),
            )
    }

    pub fn has_evidence(&self) -> bool {
        self.evidence_count() > 0
            || self
                .galaxy_brain
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

/// Immutable snapshot captured on the UI thread at the exact moment export is triggered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceLedgerSnapshot {
    pub session_id: String,
    pub scan_generation: u64,
    pub selection_scope: LedgerSelectionScope,
    pub entries: Vec<RetainedEvidenceRecord>,
}

impl EvidenceLedgerSnapshot {
    pub fn total_evidence_count(&self) -> usize {
        self.entries
            .iter()
            .map(RetainedEvidenceRecord::evidence_count)
            .sum()
    }
}

/// Published metadata returned ONLY after atomic file persistence completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerExportOutcome {
    pub path: PathBuf,
    pub session_id: String,
    pub scan_generation: u64,
    pub process_count: usize,
    pub evidence_count: usize,
    pub redacted_fields: usize,
}

/// Explicit failure / abort reasons for evidence-ledger export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerExportError {
    /// No processes or evidence items existed in the selected snapshot.
    Empty(String),
    /// The underlying scan or process identity changed before export could run.
    StaleSelection(String),
    /// Export was cancelled before publication; no final file was created.
    Cancelled,
    /// Filesystem, permission, serialization, or destination safety failure.
    Failed(String),
}

impl std::fmt::Display for LedgerExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty(msg) => write!(f, "{msg}"),
            Self::StaleSelection(msg) => write!(f, "stale selection: {msg}"),
            Self::Cancelled => write!(f, "export cancelled before publication"),
            Self::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LedgerExportError {}

/// Serialized per-process entry inside the exported evidence ledger document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedProcessEvidence {
    pub pid: u32,
    pub start_id: String,
    pub uid: u32,
    pub comm: String,
    pub command: String,
    pub classification: String,
    pub decision: String,
    pub recommended_action: String,
    pub score: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why_summary: Option<String>,
    pub top_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plan_preview: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance_headline: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance_caveats: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blast_radius_risk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub galaxy_brain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_reasons: Vec<String>,
    pub evidence_count: usize,
}

/// Serialized top-level JSON document produced by evidence-ledger export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedEvidenceLedger {
    pub schema_version: String,
    pub export_type: String,
    pub exported_at: String,
    pub session_id: String,
    pub scan_generation: u64,
    pub selection_scope: String,
    pub read_only: bool,
    pub actions_executed: bool,
    pub redaction_profile: String,
    pub process_count: usize,
    pub total_evidence_count: usize,
    pub redacted_fields: usize,
    pub processes: Vec<ExportedProcessEvidence>,
}

/// Build a redacted ledger document from a frozen snapshot using `pt-redact`
/// safe-export rules. Never mutates session state or executes actions.
pub fn build_redacted_ledger(
    snapshot: &EvidenceLedgerSnapshot,
    profile: ExportProfile,
) -> Result<ExportedEvidenceLedger, LedgerExportError> {
    if snapshot.entries.is_empty() {
        return Err(LedgerExportError::Empty(
            "no processes in current scan selection".to_string(),
        ));
    }
    if !snapshot
        .entries
        .iter()
        .any(RetainedEvidenceRecord::has_evidence)
    {
        return Err(LedgerExportError::Empty(
            "selected processes have no retained evidence to export".to_string(),
        ));
    }

    let engine = RedactionEngine::new(RedactionPolicy::default())
        .map_err(|err| LedgerExportError::Failed(format!("redaction engine unavailable: {err}")))?;
    let mut redacted_fields = 0usize;

    let mut redact_text = |value: &str, class: FieldClass| -> String {
        let res = engine.redact_with_profile(value, class, profile);
        if res.was_modified {
            redacted_fields += 1;
        }
        res.output
    };

    let mut processes = Vec::with_capacity(snapshot.entries.len());
    let mut total_evidence_count = 0usize;

    for entry in &snapshot.entries {
        let evidence_count = entry.evidence_count();
        total_evidence_count += evidence_count;
        let comm = redact_text(&entry.comm, FieldClass::Cmd);
        let command = redact_text(&entry.command, FieldClass::Cmdline);
        let why_summary = entry
            .why_summary
            .as_deref()
            .map(|s| redact_text(s, FieldClass::FreeText));
        let top_evidence = entry
            .top_evidence
            .iter()
            .map(|line| redact_text(line, FieldClass::FreeText))
            .collect();
        let plan_preview = entry
            .plan_preview
            .iter()
            .map(|line| redact_text(line, FieldClass::FreeText))
            .collect();
        let provenance_headline = entry
            .provenance_headline
            .as_deref()
            .map(|s| redact_text(s, FieldClass::FreeText));
        let provenance_caveats = entry
            .provenance_caveats
            .iter()
            .map(|line| redact_text(line, FieldClass::FreeText))
            .collect();
        let galaxy_brain = entry
            .galaxy_brain
            .as_deref()
            .map(|s| redact_text(s, FieldClass::FreeText));
        let blocked_reasons = entry
            .blocked_reasons
            .iter()
            .map(|line| redact_text(line, FieldClass::FreeText))
            .collect();

        processes.push(ExportedProcessEvidence {
            pid: entry.pid,
            start_id: entry.start_id.clone(),
            uid: entry.uid,
            comm,
            command,
            classification: entry.classification.clone(),
            decision: entry.recommended_action.clone(),
            recommended_action: entry.recommended_action.clone(),
            score: entry.score,
            confidence: entry.confidence.clone(),
            why_summary,
            top_evidence,
            plan_preview,
            provenance_headline,
            provenance_caveats,
            blast_radius_risk: entry.blast_radius_risk.clone(),
            galaxy_brain,
            blocked_reasons,
            evidence_count,
        });
    }

    Ok(ExportedEvidenceLedger {
        schema_version: EVIDENCE_LEDGER_SCHEMA_VERSION.to_string(),
        export_type: "evidence_ledger".to_string(),
        exported_at: Utc::now().to_rfc3339(),
        session_id: snapshot.session_id.clone(),
        scan_generation: snapshot.scan_generation,
        selection_scope: snapshot.selection_scope.as_str().to_string(),
        read_only: true,
        actions_executed: false,
        redaction_profile: match profile {
            ExportProfile::Minimal => "minimal",
            ExportProfile::Safe => "safe",
            ExportProfile::Forensic => "forensic",
        }
        .to_string(),
        process_count: processes.len(),
        total_evidence_count,
        redacted_fields,
        processes,
    })
}

/// Export a frozen evidence snapshot into a new unique file inside `exports_dir`.
///
/// Refuses symlinked directories, never overwrites existing files, writes via
/// a private tempfile synced before non-clobbering publication, and honors
/// cooperative cancellation before and during I/O.
pub fn export_evidence_ledger_to_dir(
    exports_dir: &Path,
    snapshot: &EvidenceLedgerSnapshot,
    cancel: &AtomicBool,
) -> Result<LedgerExportOutcome, LedgerExportError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(LedgerExportError::Cancelled);
    }
    if snapshot.entries.is_empty() {
        return Err(LedgerExportError::Empty(
            "no processes in current scan selection".to_string(),
        ));
    }
    if !snapshot
        .entries
        .iter()
        .any(RetainedEvidenceRecord::has_evidence)
    {
        return Err(LedgerExportError::Empty(
            "selected processes have no retained evidence to export".to_string(),
        ));
    }

    ensure_safe_exports_dir(exports_dir)?;

    let safe_session: String = snapshot
        .session_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    for attempt in 0u32..1000 {
        let filename = if attempt == 0 {
            format!(
                "evidence-ledger-{safe_session}-scan{}-{stamp}.json",
                snapshot.scan_generation
            )
        } else {
            format!(
                "evidence-ledger-{safe_session}-scan{}-{stamp}-{attempt}.json",
                snapshot.scan_generation
            )
        };
        let destination = exports_dir.join(filename);
        match fs::symlink_metadata(&destination) {
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return export_evidence_ledger_to_path(&destination, snapshot, cancel);
            }
            Err(err) => {
                return Err(LedgerExportError::Failed(format!(
                    "cannot inspect destination {}: {err}",
                    destination.display()
                )));
            }
        }
    }

    Err(LedgerExportError::Failed(format!(
        "could not allocate unique export filename in {}",
        exports_dir.display()
    )))
}

/// Export a frozen evidence snapshot atomically to an exact new file path.
///
/// Existing paths (files, directories, symlinks) are never overwritten.
/// Cancellation or write failure drops the temporary file without publishing.
pub fn export_evidence_ledger_to_path(
    destination: &Path,
    snapshot: &EvidenceLedgerSnapshot,
    cancel: &AtomicBool,
) -> Result<LedgerExportOutcome, LedgerExportError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(LedgerExportError::Cancelled);
    }

    let ledger = build_redacted_ledger(snapshot, ExportProfile::Safe)?;

    if cancel.load(Ordering::SeqCst) {
        return Err(LedgerExportError::Cancelled);
    }

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            LedgerExportError::Failed("export destination must have a parent directory".to_string())
        })?;
    ensure_safe_exports_dir(parent)?;

    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(LedgerExportError::Failed(format!(
                "destination already exists and will not be overwritten: {}",
                destination.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(LedgerExportError::Failed(format!(
                "cannot access destination {}: {err}",
                destination.display()
            )));
        }
    }

    let payload = serde_json::to_vec_pretty(&ledger).map_err(|err| {
        LedgerExportError::Failed(format!("failed to serialize evidence ledger: {err}"))
    })?;

    let mut temp = StagedExportFile::create_private(parent)?;

    for chunk in payload.chunks(WRITE_CHUNK_BYTES) {
        if cancel.load(Ordering::SeqCst) {
            return Err(LedgerExportError::Cancelled);
        }
        temp.file_mut().write_all(chunk).map_err(|err| {
            LedgerExportError::Failed(format!("failed writing temporary export file: {err}"))
        })?;
    }

    if cancel.load(Ordering::SeqCst) {
        return Err(LedgerExportError::Cancelled);
    }

    temp.file().sync_all().map_err(|err| {
        LedgerExportError::Failed(format!("failed syncing temporary export file: {err}"))
    })?;

    if cancel.load(Ordering::SeqCst) {
        return Err(LedgerExportError::Cancelled);
    }

    temp.publish_noclobber(destination)?;

    Ok(LedgerExportOutcome {
        path: destination.to_path_buf(),
        session_id: ledger.session_id,
        scan_generation: ledger.scan_generation,
        process_count: ledger.process_count,
        evidence_count: ledger.total_evidence_count,
        redacted_fields: ledger.redacted_fields,
    })
}

static STAGED_EXPORT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Private RAII staging file that never follows symlinks, never overwrites
/// existing destinations on publish, and removes itself automatically on drop
/// if cancelled or aborted before publication.
struct StagedExportFile {
    path: PathBuf,
    file: Option<File>,
    cleaned: bool,
}

impl StagedExportFile {
    fn create_private(parent: &Path) -> Result<Self, LedgerExportError> {
        let pid = std::process::id();
        for _ in 0..128 {
            let seq = STAGED_EXPORT_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".pt-ledger-export-{pid}-{seq}.tmp"));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    return Ok(Self {
                        path: candidate,
                        file: Some(file),
                        cleaned: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(LedgerExportError::Failed(format!(
                        "cannot create temporary export file in {}: {err}",
                        parent.display()
                    )));
                }
            }
        }
        Err(LedgerExportError::Failed(format!(
            "exhausted temporary export filenames in {}",
            parent.display()
        )))
    }

    fn file(&self) -> &File {
        self.file.as_ref().expect("staged file still open")
    }

    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("staged file still open")
    }

    fn publish_noclobber(mut self, destination: &Path) -> Result<(), LedgerExportError> {
        // Close the file handle before publishing to ensure flush/portability.
        let _ = self.file.take();
        fs::hard_link(&self.path, destination).map_err(|err| {
            LedgerExportError::Failed(format!(
                "failed publishing evidence ledger to {}: {err}",
                destination.display()
            ))
        })?;
        // Remove the temporary link now that `destination` holds the published inode.
        let _ = fs::remove_file(&self.path);
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for StagedExportFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        if !self.cleaned {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn ensure_safe_exports_dir(dir: &Path) -> Result<(), LedgerExportError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LedgerExportError::Failed(format!(
                    "refusing symlinked export directory: {}",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(LedgerExportError::Failed(format!(
                    "export parent is not a directory: {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|create_err| {
                LedgerExportError::Failed(format!(
                    "cannot create export directory {}: {create_err}",
                    dir.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            Ok(())
        }
        Err(err) => Err(LedgerExportError::Failed(format!(
            "cannot inspect export directory {}: {err}",
            dir.display()
        ))),
    }
}
