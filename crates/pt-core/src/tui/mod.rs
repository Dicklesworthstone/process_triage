//! Premium TUI for Process Triage using ftui.
//!
//! This module provides an interactive terminal user interface for process
//! triage operations using ftui's Elm-style architecture.
//!
//! # Architecture (Elm-Style)
//!
//! The core mental model is:
//!
//! - `Event` (terminal input/resize/tick) is mapped into a domain `Msg` (`msg.rs`)
//! - `App::update(msg)` mutates state and optionally returns a `Cmd`
//! - `Cmd` executes async work (scan/refresh/execute/export) and sends a follow-up `Msg`
//! - `App::view(frame)` renders the current state into an ftui frame
//! - `subscriptions()` registers tick/event streams (e.g. periodic `Tick`)
//!
//! This keeps state transitions explicit and makes the UI testable via message-driven
//! integration tests and deterministic snapshot rendering.
//!
//! # Features
//!
//! - Interactive process list with sorting and filtering
//! - Search input with live filtering
//! - Configuration editing via TUI forms
//! - Evidence ledger visualization
//! - Action confirmation dialogs
//!
//! # Module Structure
//!
//! - `app`: Main application state and event loop
//! - `widgets`: Custom widgets for the TUI
//! - `theme`: Color schemes and styling
//! - `events`: Event handling and key bindings

mod app;
mod events;
pub mod layout;
pub mod ledger_export;
mod msg;
mod theme;
pub mod widgets;

pub use app::{run_ftui, App, AppState};
pub use events::{handle_event, AppAction, KeyBindings};
pub use layout::{
    Breakpoint, DetailAreas, GalaxyBrainAreas, LayoutState, MainAreas, ResponsiveLayout,
};
pub use ledger_export::{
    build_redacted_ledger, export_evidence_ledger_to_dir, export_evidence_ledger_to_path,
    EvidenceLedgerSnapshot, ExportedEvidenceLedger, ExportedProcessEvidence, LedgerExportError,
    LedgerExportOutcome, LedgerSelectionScope, RetainedEvidenceRecord,
    EVIDENCE_LEDGER_SCHEMA_VERSION,
};
pub use msg::{
    ExecutionOutcome, Msg, PressureOverview, PressureUnit, RefreshOutcome, UndoBatch, UndoOverview,
    UndoRestoreOutcome,
};
pub use theme::{Theme, ThemeMode};

use thiserror::Error;

/// Errors that can occur in the TUI module.
#[derive(Error, Debug)]
pub enum TuiError {
    /// Failed to initialize terminal.
    #[error("terminal initialization failed: {0}")]
    TerminalInit(String),

    /// Failed to restore terminal state.
    #[error("terminal restoration failed: {0}")]
    TerminalRestore(String),

    /// Widget rendering error.
    #[error("widget render error: {0}")]
    WidgetRender(String),

    /// IO error during TUI operation.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result type for TUI operations.
pub type TuiResult<T> = Result<T, TuiError>;
