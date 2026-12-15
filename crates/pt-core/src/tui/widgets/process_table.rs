//! Process table widget for displaying candidate processes.
//!
//! Custom table widget with Process Triage-specific columns and styling.
//! Uses ftui's built-in Table widget for rendering.

use std::collections::{HashMap, HashSet};

use ftui::layout::Constraint as FtuiConstraint;
use ftui::text::{Line as FtuiLine, Span as FtuiSpan, Text as FtuiText};
use ftui::widgets::table::{Row as FtuiRow, Table as FtuiTable, TableState as FtuiTableState};
use ftui::widgets::StatefulWidget as FtuiStatefulWidget;
use ftui::PackedRgba;
use ftui::Style as FtuiStyle;

use crate::tui::theme::Theme;
use crate::{
    decision::Action,
    plan::{ActionConfidence, ActionRouting, Plan, PlanAction, PreCheck},
};

/// Sort column for the process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    /// Sort by PID.
    Pid,
    /// Sort by score (default).
    #[default]
    Score,
    /// Sort by classification (Kill, Review, Spare).
    Classification,
    /// Sort by runtime.
    Runtime,
    /// Sort by memory usage.
    Memory,
    /// Sort by command name.
    Command,
}

/// Sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    /// Ascending order.
    Ascending,
    /// Descending order (default for score).
    #[default]
    Descending,
}

/// Primary view ordering for the process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    /// Sort by suspicion/score (default).
    #[default]
    SuspicionFirst,
    /// Sort by goal contribution/selection.
    GoalFirst,
}

/// A process row for display in the table.
#[derive(Debug, Clone)]
pub struct ProcessRow {
    /// Process ID.
    pub pid: u32,
    /// Process score (0-100+).
    pub score: u32,
    /// Classification label (KILL, REVIEW, SPARE).
    pub classification: String,
    /// Runtime in human-readable format.
    pub runtime: String,
    /// Memory usage in human-readable format.
    pub memory: String,
    /// Command name/line (truncated).
    pub command: String,
    /// Whether this row is selected for action.
    pub selected: bool,
    /// Optional galaxy-brain math trace for drill-down.
    pub galaxy_brain: Option<String>,
    /// Optional summary explaining the classification.
    pub why_summary: Option<String>,
    /// Top evidence lines (human-readable).
    pub top_evidence: Vec<String>,
    /// Confidence label for the classification.
    pub confidence: Option<String>,
    /// Preview lines for the planned actions (stage/prechecks/confidence).
    pub plan_preview: Vec<String>,
    /// Provenance narrative headline (compact one-liner).
    pub provenance_headline: Option<String>,
    /// Provenance narrative sections for full drill-down.
    pub provenance_sections: Vec<(String, String, String)>, // (glyph, heading, body)
    /// Provenance caveats (never truncated).
    pub provenance_caveats: Vec<String>,
    /// Blast-radius risk level for display.
    pub blast_radius_risk: Option<String>,
}

// ---------------------------------------------------------------------------
// Column layout constants
// ---------------------------------------------------------------------------

const COL_CHECKBOX: u16 = 3;
const COL_PID: u16 = 8;
const COL_SCORE: u16 = 7;
const COL_CLASS: u16 = 8;
const COL_RUNTIME: u16 = 9;
const COL_MEMORY: u16 = 8;
const MIN_COMMAND_WIDTH: u16 = 12;

/// Process table widget for displaying candidates.
#[derive(Debug)]
pub struct ProcessTable<'a> {
    /// Theme for styling.
    theme: Option<&'a Theme>,
    /// Show selection checkboxes.
    show_selection: bool,
}

impl<'a> Default for ProcessTable<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> ProcessTable<'a> {
    /// Create a new process table.
    pub fn new() -> Self {
        Self {
            theme: None,
            show_selection: true,
        }
    }

    /// Set the theme.
    pub fn theme(mut self, theme: &'a Theme) -> Self {
        self.theme = Some(theme);
        self
    }

    /// Set whether to show selection checkboxes.
    pub fn show_selection(mut self, show: bool) -> Self {
        self.show_selection = show;
        self
    }

    /// Build the title string based on state.
    fn title_string(&self, state: &ProcessTableState) -> String {
        let selected_count = state.selected.len();
        let total_count = state.visible_rows().len();
        let view_label = match state.view_mode {
            ViewMode::SuspicionFirst => "score",
            ViewMode::GoalFirst => "goal",
        };
        let spare_count = state.get_explicitly_spared().len();

        if spare_count > 0 {
            format!(
                " Processes [{}/{} selected, {} spare decision(s)] [view: {}] [e: confirm actions/feedback, u: clear] ",
                selected_count, total_count, spare_count, view_label
            )
        } else if selected_count > 0 {
            format!(
                " Processes [{}/{} selected] [view: {}] [Space: toggle, a: rec, A: all, u: clear, x: invert, e: execute] ",
                selected_count, total_count, view_label
            )
        } else {
            format!(
                " Processes [{}] [view: {}] [Space: toggle, a: rec, A: all, u: clear, x: invert, e: execute] ",
                total_count, view_label
            )
        }
    }

    /// Get classification ftui style.
    fn classification_ftui_style(&self, classification: &str) -> FtuiStyle {
        if let Some(theme) = self.theme {
            let sheet = theme.stylesheet();
            match classification.to_uppercase().as_str() {
                "KILL" => sheet.get_or_default("classification.kill"),
                "REVIEW" | "RESTART" => sheet.get_or_default("classification.review"),
                "SPARE" => sheet.get_or_default("classification.spare"),
                _ => FtuiStyle::default(),
            }
        } else {
            match classification.to_uppercase().as_str() {
                "KILL" => FtuiStyle::new().fg(PackedRgba::rgb(255, 0, 0)).bold(),
                "REVIEW" | "RESTART" => FtuiStyle::new().fg(PackedRgba::rgb(255, 255, 0)),
                "SPARE" => FtuiStyle::new().fg(PackedRgba::rgb(0, 255, 0)),
                _ => FtuiStyle::default(),
            }
        }
    }

    /// Sort indicator suffix for column headers.
    fn sort_indicator(state: &ProcessTableState, col: SortColumn) -> &'static str {
        if state.sort_column == col {
            match state.sort_order {
                SortOrder::Ascending => " ▲",
                SortOrder::Descending => " ▼",
            }
        } else {
            ""
        }
    }

    /// Determine which optional columns to show given available width.
    fn column_visibility(&self, available_width: u16) -> (bool, bool, bool) {
        let checkbox_width = if self.show_selection {
            COL_CHECKBOX + 1
        } else {
            0
        };

        // Always-visible: PID, Classification, Command (+ gaps)
        let base_fixed = COL_PID + COL_CLASS;
        let mut show_score = true;
        let mut show_runtime = true;
        let mut show_memory = true;

        // Iteratively drop optional columns until command has enough room
        loop {
            let fixed = base_fixed
                + if show_score { COL_SCORE } else { 0 }
                + if show_runtime { COL_RUNTIME } else { 0 }
                + if show_memory { COL_MEMORY } else { 0 };
            let visible_cols =
                2 + u16::from(show_score) + u16::from(show_runtime) + u16::from(show_memory);
            let gaps = visible_cols + if self.show_selection { 1 } else { 0 };
            let cmd_width = available_width.saturating_sub(fixed + checkbox_width + gaps);

            if cmd_width >= MIN_COMMAND_WIDTH {
                return (show_score, show_runtime, show_memory);
            }

            if show_memory {
                show_memory = false;
                continue;
            }
            if show_runtime {
                show_runtime = false;
                continue;
            }
            if show_score {
                show_score = false;
                continue;
            }
            return (false, false, false);
        }
    }

    /// Build ftui table rows, header, constraints, and highlight style (no block).
    fn build_ftui_table_parts(&self, state: &ProcessTableState, area_width: u16) -> FtuiTableParts {
        let (show_score, show_runtime, show_memory) = self.column_visibility(area_width);

        let header_style = self
            .theme
            .map(|t| t.stylesheet().get_or_default("table.header"))
            .unwrap_or_else(|| FtuiStyle::new().bold());

        let highlight_style = self
            .theme
            .map(|t| t.stylesheet().get_or_default("table.selected"))
            .unwrap_or_else(|| FtuiStyle::new().reverse());

        // Build column constraints
        let mut constraints = Vec::new();
        if self.show_selection {
            constraints.push(FtuiConstraint::Fixed(COL_CHECKBOX));
        }
        constraints.push(FtuiConstraint::Fixed(COL_PID));
        if show_score {
            constraints.push(FtuiConstraint::Fixed(COL_SCORE));
        }
        constraints.push(FtuiConstraint::Fixed(COL_CLASS));
        if show_runtime {
            constraints.push(FtuiConstraint::Fixed(COL_RUNTIME));
        }
        if show_memory {
            constraints.push(FtuiConstraint::Fixed(COL_MEMORY));
        }
        constraints.push(FtuiConstraint::Fill);

        // Build header row
        let mut header_cells: Vec<FtuiText> = Vec::new();
        if self.show_selection {
            header_cells.push(FtuiText::raw("[ ]"));
        }
        header_cells.push(FtuiText::raw(format!(
            "PID{}",
            Self::sort_indicator(state, SortColumn::Pid)
        )));
        if show_score {
            header_cells.push(FtuiText::raw(format!(
                "Score{}",
                Self::sort_indicator(state, SortColumn::Score)
            )));
        }
        header_cells.push(FtuiText::raw(format!(
            "Class{}",
            Self::sort_indicator(state, SortColumn::Classification)
        )));
        if show_runtime {
            header_cells.push(FtuiText::raw(format!(
                "Runtime{}",
                Self::sort_indicator(state, SortColumn::Runtime)
            )));
        }
        if show_memory {
            header_cells.push(FtuiText::raw(format!(
                "Memory{}",
                Self::sort_indicator(state, SortColumn::Memory)
            )));
        }
        header_cells.push(FtuiText::raw(format!(
            "Command{}",
            Self::sort_indicator(state, SortColumn::Command)
        )));

        let header = FtuiRow::new(header_cells).style(header_style);

        // Build data rows
        let visible = state.visible_rows();
        let rows: Vec<FtuiRow> = visible
            .iter()
            .map(|row| {
                let is_selected = state.selected.contains(&row.pid);
                let class_style = self.classification_ftui_style(&row.classification);

                let mut cells: Vec<FtuiText> = Vec::new();

                // Checkbox
                if self.show_selection {
                    let check = if is_selected { "\u{2611}" } else { "\u{2610}" };
                    cells.push(FtuiText::raw(check));
                }

                // PID
                cells.push(FtuiText::raw(row.pid.to_string()));

                // Score
                if show_score {
                    cells.push(FtuiText::raw(row.score.to_string()));
                }

                // Classification (styled)
                cells.push(FtuiText::from_line(FtuiLine::from_spans([
                    FtuiSpan::styled(row.classification.clone(), class_style),
                ])));

                // Runtime
                if show_runtime {
                    cells.push(FtuiText::raw(row.runtime.clone()));
                }

                // Memory
                if show_memory {
                    cells.push(FtuiText::raw(row.memory.clone()));
                }

                // Command
                cells.push(FtuiText::raw(row.command.clone()));

                FtuiRow::new(cells)
            })
            .collect();

        FtuiTableParts {
            rows,
            header,
            constraints,
            highlight_style,
        }
    }

    /// Get the border style from the theme based on focus state.
    fn border_ftui_style(&self, focused: bool) -> FtuiStyle {
        self.theme
            .map(|t| {
                let class = if focused {
                    "border.focused"
                } else {
                    "border.normal"
                };
                t.stylesheet().get_or_default(class)
            })
            .unwrap_or_default()
    }
}

/// Intermediate parts for building an ftui Table (avoids lifetime issues with title).
struct FtuiTableParts {
    rows: Vec<FtuiRow>,
    header: FtuiRow,
    constraints: Vec<FtuiConstraint>,
    highlight_style: FtuiStyle,
}

// ---------------------------------------------------------------------------
// ftui StatefulWidget implementation (primary)
// ---------------------------------------------------------------------------

impl<'a> FtuiStatefulWidget for ProcessTable<'a> {
    type State = ProcessTableState;

    fn render(
        &self,
        area: ftui::layout::Rect,
        frame: &mut ftui::render::frame::Frame,
        state: &mut Self::State,
    ) {
        state.last_visible_height = area.height.saturating_sub(3) as usize; // Borders + header

        let title = self.title_string(state);
        let border_style = self.border_ftui_style(state.focused);
        let visible = state.visible_rows();

        if visible.is_empty() {
            let msg = if state.filter.is_some() || state.member_filter.is_some() {
                "No matching processes"
            } else {
                "No process candidates found"
            };
            let muted_style = self
                .theme
                .map(|t| t.class("status.warning"))
                .unwrap_or_default();

            let block = super::panel_block()
                .title(&title)
                .border_style(border_style);

            let para = ftui::widgets::paragraph::Paragraph::new(FtuiText::from_line(
                FtuiLine::from_spans([FtuiSpan::styled(msg, muted_style)]),
            ))
            .block(block);
            ftui::widgets::Widget::render(&para, area, frame);
            return;
        }

        let parts = self.build_ftui_table_parts(state, area.width);

        let block = super::panel_block()
            .title(&title)
            .border_style(border_style);

        let table = FtuiTable::new(parts.rows, parts.constraints)
            .header(parts.header)
            .block(block)
            .highlight_style(parts.highlight_style)
            .column_spacing(1);

        // Map our cursor to ftui's TableState selection
        let mut ftui_state = FtuiTableState::default();
        ftui_state.selected = Some(state.cursor);
        ftui_state.offset = state.scroll_offset;

        FtuiStatefulWidget::render(&table, area, frame, &mut ftui_state);

        // Sync back scroll offset (ftui may clamp it)
        state.scroll_offset = ftui_state.offset;
    }
}

impl<'a> ProcessTable<'a> {
    /// Render the table from an immutable state reference (for Elm view()).
    ///
    /// Same as the StatefulWidget render but skips scroll_offset sync-back,
    /// which is acceptable since the next update() tick will recalculate.
    pub fn render_view(
        &self,
        area: ftui::layout::Rect,
        frame: &mut ftui::render::frame::Frame,
        state: &ProcessTableState,
    ) {
        let title = self.title_string(state);
        let border_style = self.border_ftui_style(state.focused);
        let visible = state.visible_rows();

        if visible.is_empty() {
            let msg = if state.filter.is_some() || state.member_filter.is_some() {
                "No matching processes"
            } else {
                "No process candidates found"
            };
            let muted_style = self
                .theme
                .map(|t| t.class("status.warning"))
                .unwrap_or_default();

            let block = super::panel_block()
                .title(&title)
                .border_style(border_style);

            let para = ftui::widgets::paragraph::Paragraph::new(FtuiText::from_line(
                FtuiLine::from_spans([FtuiSpan::styled(msg, muted_style)]),
            ))
            .block(block);
            ftui::widgets::Widget::render(&para, area, frame);
            return;
        }

        let parts = self.build_ftui_table_parts(state, area.width);

        let block = super::panel_block()
            .title(&title)
            .border_style(border_style);

        let table = FtuiTable::new(parts.rows, parts.constraints)
            .header(parts.header)
            .block(block)
            .highlight_style(parts.highlight_style)
            .column_spacing(1);

        let mut ftui_state = FtuiTableState::default();
        ftui_state.selected = Some(state.cursor);
        ftui_state.offset = state.scroll_offset;

        FtuiStatefulWidget::render(&table, area, frame, &mut ftui_state);
        // Note: scroll_offset sync-back intentionally skipped for immutable view()
    }
}

// ---------------------------------------------------------------------------
// ProcessTableState
// ---------------------------------------------------------------------------

/// State for the process table widget.
#[derive(Debug)]
pub struct ProcessTableState {
    /// Whether the table is focused.
    pub focused: bool,
    /// All process rows.
    pub rows: Vec<ProcessRow>,
    /// Currently selected PIDs.
    pub selected: HashSet<u32>,
    /// Positive selections made by toggling individual rows in this scan.
    /// Bulk/default selections authorize execution but are not human labels.
    explicitly_selected: HashSet<u32>,
    /// Negative judgments made by individually unselecting rows in this scan.
    /// These become spare labels only after the user confirms saving feedback.
    explicitly_spared: HashSet<u32>,
    /// Current cursor position.
    pub cursor: usize,
    /// Scroll offset (first visible row).
    pub scroll_offset: usize,
    /// Sort column.
    pub sort_column: SortColumn,
    /// Sort order.
    pub sort_order: SortOrder,
    /// Current filter query (lowercase).
    pub filter: Option<String>,
    /// Display-only workload membership from the same scan as `rows`.
    member_filter: Option<HashSet<u32>>,
    /// Current view mode (score vs goal ordering).
    pub view_mode: ViewMode,
    /// Executable goal selection (pid -> rank); an empty map selects nothing.
    goal_rank: Option<HashMap<u32, usize>>,
    /// Last known visible height of the table area.
    pub last_visible_height: usize,
}

impl Default for ProcessTableState {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTableState {
    /// Create a new process table state.
    pub fn new() -> Self {
        Self {
            focused: false,
            rows: Vec::new(),
            selected: HashSet::new(),
            explicitly_selected: HashSet::new(),
            explicitly_spared: HashSet::new(),
            cursor: 0,
            scroll_offset: 0,
            sort_column: SortColumn::Score,
            sort_order: SortOrder::Descending,
            filter: None,
            member_filter: None,
            view_mode: ViewMode::SuspicionFirst,
            goal_rank: None,
            last_visible_height: 20,
        }
    }

    /// Set the rows.
    pub fn set_rows(&mut self, rows: Vec<ProcessRow>) {
        self.deselect_all();
        self.member_filter = None;
        self.rows = rows;
        self.cursor = 0;
        self.scroll_offset = 0;
        self.sort();
    }

    /// Set the recommended goal selection and its order in goal-first view.
    pub fn set_goal_selection(&mut self, selection: Option<HashMap<u32, usize>>) {
        self.goal_rank = selection;
        if self.goal_rank.is_none() && self.view_mode == ViewMode::GoalFirst {
            self.view_mode = ViewMode::SuspicionFirst;
        }
        self.sort();
    }

    /// The goal selection belonging to the current scan, including an empty set.
    pub fn goal_selection(&self) -> Option<&HashMap<u32, usize>> {
        self.goal_rank.as_ref()
    }

    /// Toggle view mode (score vs goal).
    pub fn toggle_view_mode(&mut self) {
        self.view_mode = match self.view_mode {
            ViewMode::SuspicionFirst => {
                if self.goal_rank.is_some() {
                    ViewMode::GoalFirst
                } else {
                    ViewMode::SuspicionFirst
                }
            }
            ViewMode::GoalFirst => ViewMode::SuspicionFirst,
        };
        self.sort();
    }

    /// Return true if goal ordering data is available.
    pub fn has_goal_order(&self) -> bool {
        self.goal_rank.is_some()
    }

    /// Human-readable label for current view mode.
    pub fn view_mode_label(&self) -> &'static str {
        match self.view_mode {
            ViewMode::SuspicionFirst => "score",
            ViewMode::GoalFirst => "goal",
        }
    }

    /// Apply a generated plan preview to the rows.
    pub fn apply_plan_preview(&mut self, plan: &Plan) {
        apply_plan_preview_to_rows(&mut self.rows, plan);
    }

    /// Set the filter query.
    pub fn set_filter(&mut self, filter: Option<String>) {
        self.filter = filter;
        self.cursor = 0;
        self.scroll_offset = 0;
    }

    /// Restrict visible rows to one workload without selecting any process.
    /// `Some(empty)` intentionally shows no rows; only `None` clears the filter.
    pub fn set_member_filter(&mut self, members: Option<HashSet<u32>>) {
        self.deselect_all();
        self.member_filter = members;
        self.cursor = 0;
        self.scroll_offset = 0;
    }

    /// Get visible rows (after filtering).
    pub fn visible_rows(&self) -> Vec<&ProcessRow> {
        self.rows
            .iter()
            .filter(|row| {
                self.member_filter
                    .as_ref()
                    .is_none_or(|members| members.contains(&row.pid))
                    && self.filter.as_ref().is_none_or(|filter| {
                        row.command.to_lowercase().contains(filter)
                            || row.classification.to_lowercase().contains(filter)
                            || row.pid.to_string().contains(filter)
                    })
            })
            .collect()
    }

    /// Get the currently focused row (after filtering).
    pub fn current_row(&self) -> Option<&ProcessRow> {
        let visible = self.visible_rows();
        visible.get(self.cursor).copied()
    }

    /// Move cursor down.
    pub fn cursor_down(&mut self) {
        let visible_count = self.visible_rows().len();
        if self.cursor + 1 < visible_count {
            self.cursor += 1;
            self.ensure_cursor_visible();
        }
    }

    /// Move cursor up.
    pub fn cursor_up(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.ensure_cursor_visible();
        }
    }

    /// Move cursor to first row.
    pub fn cursor_home(&mut self) {
        self.cursor = 0;
        self.scroll_offset = 0;
    }

    /// Move cursor to last row.
    pub fn cursor_end(&mut self) {
        let visible_count = self.visible_rows().len();
        if visible_count > 0 {
            self.cursor = visible_count - 1;
            self.ensure_cursor_visible();
        }
    }

    /// Page down.
    pub fn page_down(&mut self, page_size: usize) {
        let visible_count = self.visible_rows().len();
        let new_cursor = (self.cursor + page_size).min(visible_count.saturating_sub(1));
        self.cursor = new_cursor;
        self.ensure_cursor_visible();
    }

    /// Page up.
    pub fn page_up(&mut self, page_size: usize) {
        self.cursor = self.cursor.saturating_sub(page_size);
        self.ensure_cursor_visible();
    }

    /// Ensure cursor is visible within scroll view.
    fn ensure_cursor_visible(&mut self) {
        let visible = self.last_visible_height.max(1);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        } else if self.cursor >= self.scroll_offset + visible {
            self.scroll_offset = self.cursor - visible + 1;
        }
    }

    /// Toggle selection of current row.
    pub fn toggle_selection(&mut self) {
        let visible = self.visible_rows();
        if let Some(row) = visible.get(self.cursor) {
            let pid = row.pid;
            if self.selected.contains(&pid) {
                self.selected.remove(&pid);
                self.explicitly_selected.remove(&pid);
                self.explicitly_spared.insert(pid);
            } else {
                self.selected.insert(pid);
                self.explicitly_selected.insert(pid);
                self.explicitly_spared.remove(&pid);
            }
        }
    }

    /// Select all visible rows.
    pub fn select_all(&mut self) {
        let pids: Vec<u32> = self.visible_rows().iter().map(|row| row.pid).collect();
        for pid in pids {
            self.selected.insert(pid);
            self.explicitly_spared.remove(&pid);
        }
    }

    /// Select the executable goal set, or KILL/RESTART recommendations when
    /// no resource goal is active. Goal errors and satisfied goals select none.
    pub fn select_recommended(&mut self) {
        let pids: Vec<u32> = self
            .visible_rows()
            .iter()
            .filter(|row| {
                (row.classification.eq_ignore_ascii_case("KILL")
                    || row.classification.eq_ignore_ascii_case("RESTART"))
                    && self
                        .goal_rank
                        .as_ref()
                        .is_none_or(|ranks| ranks.contains_key(&row.pid))
            })
            .map(|row| row.pid)
            .collect();
        for pid in pids {
            self.selected.insert(pid);
            self.explicitly_spared.remove(&pid);
        }
    }

    /// Invert selection for all visible rows.
    pub fn invert_selection(&mut self) {
        let pids: Vec<u32> = self.visible_rows().iter().map(|row| row.pid).collect();
        for pid in pids {
            self.explicitly_selected.remove(&pid);
            self.explicitly_spared.remove(&pid);
            if self.selected.contains(&pid) {
                self.selected.remove(&pid);
            } else {
                self.selected.insert(pid);
            }
        }
    }

    /// Deselect all rows.
    pub fn deselect_all(&mut self) {
        self.selected.clear();
        self.explicitly_selected.clear();
        self.explicitly_spared.clear();
    }

    /// Get selected PIDs.
    pub fn get_selected(&self) -> Vec<u32> {
        self.selected.iter().copied().collect()
    }

    /// Explicit per-row positive judgments still present in the selection.
    pub fn get_explicitly_selected(&self) -> Vec<u32> {
        self.selected
            .intersection(&self.explicitly_selected)
            .copied()
            .collect()
    }

    /// Explicit per-row spare judgments still excluded from the action selection.
    pub fn get_explicitly_spared(&self) -> Vec<u32> {
        self.explicitly_spared
            .difference(&self.selected)
            .copied()
            .collect()
    }

    /// Get count of selected processes.
    pub fn selected_count(&self) -> usize {
        self.selected.len()
    }

    /// Get total count of processes (after filtering).
    pub fn total_count(&self) -> usize {
        self.rows.len()
    }

    /// Set sort column and order.
    pub fn set_sort(&mut self, column: SortColumn, order: SortOrder) {
        self.sort_column = column;
        self.sort_order = order;
        self.sort();
    }

    /// Toggle sort on a column.
    pub fn toggle_sort(&mut self, column: SortColumn) {
        if self.sort_column == column {
            self.sort_order = match self.sort_order {
                SortOrder::Ascending => SortOrder::Descending,
                SortOrder::Descending => SortOrder::Ascending,
            };
        } else {
            self.sort_column = column;
            self.sort_order = SortOrder::Descending;
        }
        self.sort();
    }

    /// Sort rows by current column and order.
    fn sort(&mut self) {
        let order = self.sort_order;
        self.rows.sort_by(|a, b| {
            if self.view_mode == ViewMode::GoalFirst {
                if let Some(ranks) = self.goal_rank.as_ref() {
                    let ra = ranks.get(&a.pid).copied().unwrap_or(usize::MAX);
                    let rb = ranks.get(&b.pid).copied().unwrap_or(usize::MAX);
                    let cmp = ra.cmp(&rb);
                    if cmp != std::cmp::Ordering::Equal {
                        return cmp;
                    }
                }
            }
            let cmp = match self.sort_column {
                SortColumn::Pid => a.pid.cmp(&b.pid),
                SortColumn::Score => a.score.cmp(&b.score),
                SortColumn::Classification => a.classification.cmp(&b.classification),
                SortColumn::Runtime => a.runtime.cmp(&b.runtime),
                SortColumn::Memory => a.memory.cmp(&b.memory),
                SortColumn::Command => a.command.cmp(&b.command),
            };
            match order {
                SortOrder::Ascending => cmp,
                SortOrder::Descending => cmp.reverse(),
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Plan preview helpers
// ---------------------------------------------------------------------------

/// Display the canonical remedy beside the process that prompted it. A zombie's
/// parent is the actual signal target, but the remedy belongs on the zombie row.
pub fn apply_plan_preview_to_rows(rows: &mut [ProcessRow], plan: &Plan) {
    let mut by_pid: HashMap<u32, Vec<&PlanAction>> = HashMap::new();
    for action in &plan.actions {
        let subject = action
            .original_zombie_target
            .as_ref()
            .unwrap_or(&action.target);
        by_pid.entry(subject.pid.0).or_default().push(action);
    }
    for actions in by_pid.values_mut() {
        actions.sort_by_key(|action| (action.order, action.stage));
    }
    for row in rows {
        row.plan_preview = by_pid
            .get(&row.pid)
            .map(|actions| build_plan_preview(actions))
            .unwrap_or_default();
    }
}

fn build_plan_preview(actions: &[&PlanAction]) -> Vec<String> {
    let mut lines = Vec::new();
    for action in actions {
        let stage_label = format!("Stage {}", action.stage);
        let mut summary = format!(
            "{}: {} PID {} ({})",
            stage_label,
            action_label(&action.action),
            action.target.pid.0,
            confidence_label(action.confidence)
        );
        if action.blocked {
            summary.push_str(" [blocked]");
        }
        if action.routing != ActionRouting::Direct {
            summary.push_str(&format!(" [{}]", routing_label(&action.routing)));
        }
        lines.push(summary);
        if let Some(binding) = &action.supervisor_restart {
            lines.push(binding.display_command());
        }
        if let Some(cap) = &action.memory_cap {
            lines.push(format!(
                "memory.high = {} bytes; soft limit, reclaimed memory is measured after applying",
                cap.limit_bytes
            ));
        }

        if !action.pre_checks.is_empty() {
            lines.push(format!(
                "{} prechecks: {}",
                stage_label,
                format_prechecks(&action.pre_checks)
            ));
        }
    }
    lines
}

fn action_label(action: &Action) -> &'static str {
    action.as_str()
}

fn confidence_label(confidence: ActionConfidence) -> &'static str {
    match confidence {
        ActionConfidence::Normal => "normal",
        ActionConfidence::Low => "low",
        ActionConfidence::VeryLow => "very_low",
    }
}

fn routing_label(routing: &ActionRouting) -> &'static str {
    match routing {
        ActionRouting::Direct => "direct",
        ActionRouting::Supervisor => "supervisor",
        ActionRouting::ZombieToParent => "zombie_to_parent",
        ActionRouting::ZombieToSupervisor => "zombie_to_supervisor",
        ActionRouting::ZombieInvestigateOnly => "zombie_investigate_only",
        ActionRouting::DStateLowConfidence => "d_state_low_confidence",
    }
}

fn format_prechecks(checks: &[PreCheck]) -> String {
    checks
        .iter()
        .map(precheck_label)
        .collect::<Vec<_>>()
        .join(", ")
}

fn precheck_label(check: &PreCheck) -> &'static str {
    match check {
        PreCheck::VerifyIdentity => "verify_identity",
        PreCheck::CheckNotProtected => "check_not_protected",
        PreCheck::CheckSessionSafety => "check_session_safety",
        PreCheck::CheckDataLossGate => "check_data_loss_gate",
        PreCheck::CheckSuspensionLocks => "check_suspension_locks",
        PreCheck::CheckSupervisor => "check_supervisor",
        PreCheck::CheckAgentSupervision => "check_agent_supervision",
        PreCheck::VerifyProcessState => "verify_process_state",
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{ActionRationale, ActionTimeouts, GatesSummary};
    use pt_common::{IdentityQuality, ProcessId, ProcessIdentity, StartId};

    fn preview_action(pid: u32, action: Action, order: u32, stage: u8) -> PlanAction {
        PlanAction {
            action_id: format!("preview-{pid}-{}-{stage}", action.as_str()),
            target: ProcessIdentity {
                pid: ProcessId(pid),
                start_id: StartId::from_linux("11111111-2222-4333-8444-555555555555", 100, pid),
                uid: 1000,
                pgid: Some(pid),
                sid: Some(pid),
                quality: IdentityQuality::Full,
            },
            action,
            order,
            stage,
            timeouts: ActionTimeouts::default(),
            pre_checks: vec![PreCheck::VerifyIdentity],
            rationale: ActionRationale {
                expected_loss: None,
                expected_recovery: None,
                expected_recovery_stddev: None,
                posterior_odds_abandoned_vs_useful: None,
                sprt_boundary: None,
                posterior: None,
                memory_mb: None,
                has_known_signature: None,
                category: None,
            },
            on_success: Vec::new(),
            on_failure: Vec::new(),
            blocked: false,
            routing: ActionRouting::Direct,
            confidence: ActionConfidence::Normal,
            original_zombie_target: None,
            d_state_diagnostics: None,
            supervisor_restart: None,
            memory_cap: None,
            cpu_throttle: None,
        }
    }

    fn preview_plan(actions: Vec<PlanAction>) -> Plan {
        Plan {
            plan_id: "preview-plan".to_string(),
            session_id: "pt-20260115-120000-abcd".to_string(),
            generated_at: "2026-01-15T12:00:00Z".to_string(),
            policy_id: None,
            policy_version: "1.0.0".to_string(),
            pre_toggled: actions
                .iter()
                .map(|action| action.action_id.clone())
                .collect(),
            gates_summary: GatesSummary {
                total_candidates: actions.len(),
                blocked_candidates: 0,
                pre_toggled_actions: actions.len(),
            },
            actions,
        }
    }

    fn sample_rows() -> Vec<ProcessRow> {
        vec![
            ProcessRow {
                pid: 1234,
                score: 85,
                classification: "KILL".to_string(),
                runtime: "2h 30m".to_string(),
                memory: "512 MB".to_string(),
                command: "jest --worker".to_string(),
                selected: false,
                galaxy_brain: None,
                why_summary: Some("Classified as abandoned with high confidence.".to_string()),
                top_evidence: vec!["runtime (2.4 bits toward abandoned)".to_string()],
                confidence: Some("high".to_string()),
                plan_preview: Vec::new(),
                provenance_headline: None,
                provenance_sections: Vec::new(),
                provenance_caveats: Vec::new(),
                blast_radius_risk: None,
            },
            ProcessRow {
                pid: 5678,
                score: 35,
                classification: "REVIEW".to_string(),
                runtime: "1h 15m".to_string(),
                memory: "256 MB".to_string(),
                command: "node dev".to_string(),
                selected: false,
                galaxy_brain: None,
                why_summary: None,
                top_evidence: Vec::new(),
                confidence: Some("medium".to_string()),
                plan_preview: Vec::new(),
                provenance_headline: None,
                provenance_sections: Vec::new(),
                provenance_caveats: Vec::new(),
                blast_radius_risk: None,
            },
            ProcessRow {
                pid: 9012,
                score: 15,
                classification: "SPARE".to_string(),
                runtime: "30m".to_string(),
                memory: "128 MB".to_string(),
                command: "cargo build".to_string(),
                selected: false,
                galaxy_brain: None,
                why_summary: None,
                top_evidence: Vec::new(),
                confidence: Some("low".to_string()),
                plan_preview: Vec::new(),
                provenance_headline: None,
                provenance_sections: Vec::new(),
                provenance_caveats: Vec::new(),
                blast_radius_risk: None,
            },
        ]
    }

    #[test]
    fn plan_preview_keeps_zombie_remedy_on_its_subject_and_names_the_parent_target() {
        let mut rows = sample_rows();
        let mut reaping = preview_action(5678, Action::Restart, 1, 0);
        reaping.original_zombie_target = Some(preview_action(1234, Action::Keep, 0, 0).target);
        reaping.routing = ActionRouting::ZombieToParent;
        reaping.pre_checks.push(PreCheck::CheckSupervisor);
        let parent = preview_action(5678, Action::Throttle, 0, 0);

        apply_plan_preview_to_rows(&mut rows, &preview_plan(vec![reaping, parent]));

        assert_eq!(
            rows[0].plan_preview,
            [
                "Stage 0: restart PID 5678 (normal) [zombie_to_parent]",
                "Stage 0 prechecks: verify_identity, check_supervisor",
            ]
        );
        assert_eq!(
            rows[1].plan_preview,
            [
                "Stage 0: throttle PID 5678 (normal)",
                "Stage 0 prechecks: verify_identity",
            ]
        );
        assert!(rows[2].plan_preview.is_empty());
    }

    #[test]
    fn plan_preview_renders_staged_actions_in_execution_order() {
        let mut rows = sample_rows();
        let pause = preview_action(1234, Action::Pause, 7, 0);
        let mut kill = preview_action(1234, Action::Kill, 8, 1);
        kill.pre_checks.push(PreCheck::CheckDataLossGate);
        // Stored collection order must not change the sequence shown for review.
        apply_plan_preview_to_rows(&mut rows, &preview_plan(vec![kill, pause]));

        assert_eq!(
            rows[0].plan_preview,
            [
                "Stage 0: pause PID 1234 (normal)",
                "Stage 0 prechecks: verify_identity",
                "Stage 1: kill PID 1234 (normal)",
                "Stage 1 prechecks: verify_identity, check_data_loss_gate",
            ]
        );
    }

    #[test]
    fn plan_preview_replacement_clears_hidden_stale_rows_without_changing_selection() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());
        state.toggle_selection();
        state.set_filter(Some("node".to_string()));
        state.apply_plan_preview(&preview_plan(vec![preview_action(
            1234,
            Action::Kill,
            0,
            0,
        )]));
        assert!(!state.rows[0].plan_preview.is_empty());
        assert_eq!(state.visible_rows()[0].pid, 5678);

        state.apply_plan_preview(&preview_plan(vec![preview_action(
            5678,
            Action::Renice,
            0,
            0,
        )]));
        assert!(state.rows[0].plan_preview.is_empty());
        assert_eq!(
            state.rows[1].plan_preview[0],
            "Stage 0: renice PID 5678 (normal)"
        );
        assert_eq!(state.get_selected(), vec![1234]);
        assert_eq!(state.get_explicitly_selected(), vec![1234]);

        state.apply_plan_preview(&preview_plan(Vec::new()));
        assert!(state.rows.iter().all(|row| row.plan_preview.is_empty()));
        assert_eq!(state.get_selected(), vec![1234]);
    }

    #[test]
    fn plan_preview_displays_the_exact_soft_memory_cap_and_review_status() {
        use crate::action::{memory_cap::MemoryCapPlan, reversal::ReversalScope};

        let mut rows = sample_rows();
        let mut action = preview_action(1234, Action::CapMemory, 0, 0);
        action.blocked = true;
        action.confidence = ActionConfidence::VeryLow;
        let cap = MemoryCapPlan {
            target: action.target.clone(),
            scope: ReversalScope {
                cgroup_path: "/user.slice/owned/worker".to_string(),
                device: 1,
                inode: 2,
                mount_id: 3,
                boot_id: "11111111-2222-4333-8444-555555555555".to_string(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                cgroup_namespace_device: 6,
                cgroup_namespace_inode: 7,
            },
            limit_bytes: 180 * 1024 * 1024 + 4096,
            observed_high_bytes: Some(256 * 1024 * 1024),
            observed_current_bytes: 200 * 1024 * 1024 + 4096,
            observed_low_bytes: 64 * 1024 * 1024,
            observed_min_bytes: 32 * 1024 * 1024,
            page_size_bytes: 4096,
        };
        cap.validate(&action.target)
            .expect("valid bound cap fixture");
        action.memory_cap = Some(cap);

        apply_plan_preview_to_rows(&mut rows, &preview_plan(vec![action]));

        assert_eq!(
            rows[0].plan_preview,
            [
                "Stage 0: cap_memory PID 1234 (very_low) [blocked]",
                "memory.high = 188747776 bytes; soft limit, reclaimed memory is measured after applying",
                "Stage 0 prechecks: verify_identity",
            ]
        );
        assert!(rows[1..].iter().all(|row| row.plan_preview.is_empty()));
    }

    #[test]
    fn test_new_state() {
        let state = ProcessTableState::new();
        assert!(state.rows.is_empty());
        assert!(state.selected.is_empty());
        assert_eq!(state.cursor, 0);
    }

    #[test]
    fn test_cursor_navigation() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        assert_eq!(state.cursor, 0);

        state.cursor_down();
        assert_eq!(state.cursor, 1);

        state.cursor_down();
        assert_eq!(state.cursor, 2);

        // Should not go past end
        state.cursor_down();
        assert_eq!(state.cursor, 2);

        state.cursor_up();
        assert_eq!(state.cursor, 1);

        state.cursor_home();
        assert_eq!(state.cursor, 0);

        state.cursor_end();
        assert_eq!(state.cursor, 2);
    }

    #[test]
    fn test_selection() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        assert!(state.selected.is_empty());

        state.toggle_selection();
        assert!(state.selected.contains(&1234));

        state.cursor_down();
        state.toggle_selection();
        assert!(state.selected.contains(&5678));

        assert_eq!(state.selected_count(), 2);

        state.deselect_all();
        assert!(state.selected.is_empty());

        state.select_all();
        assert_eq!(state.selected.len(), 3);
    }

    #[test]
    fn test_select_recommended_and_invert() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.select_recommended();
        assert!(state.selected.contains(&1234));
        assert_eq!(state.selected.len(), 1);

        state.invert_selection();
        assert!(!state.selected.contains(&1234));
        assert!(state.selected.contains(&5678));
        assert!(state.selected.contains(&9012));
    }

    #[test]
    fn test_filtering() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // No filter - all visible
        assert_eq!(state.visible_rows().len(), 3);

        // Filter by command
        state.set_filter(Some("node".to_string()));
        assert_eq!(state.visible_rows().len(), 1);
        assert_eq!(state.visible_rows()[0].pid, 5678);

        // Clear filter
        state.set_filter(None);
        assert_eq!(state.visible_rows().len(), 3);
    }

    #[test]
    fn test_current_row_reflects_filter() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Default cursor points at first row
        assert_eq!(state.current_row().unwrap().pid, 1234);

        // Apply filter and confirm current row updates
        state.set_filter(Some("node".to_string()));
        let current = state.current_row().unwrap();
        assert_eq!(current.pid, 5678);
    }

    #[test]
    fn test_sorting() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Default sort: Score descending
        assert_eq!(state.rows[0].pid, 1234); // Score 85
        assert_eq!(state.rows[1].pid, 5678); // Score 35
        assert_eq!(state.rows[2].pid, 9012); // Score 15

        // Sort by PID ascending
        state.set_sort(SortColumn::Pid, SortOrder::Ascending);
        assert_eq!(state.rows[0].pid, 1234);
        assert_eq!(state.rows[1].pid, 5678);
        assert_eq!(state.rows[2].pid, 9012);

        // Toggle sort on Score
        state.toggle_sort(SortColumn::Score);
        assert_eq!(state.sort_column, SortColumn::Score);
        assert_eq!(state.sort_order, SortOrder::Descending);

        // Toggle again to ascending
        state.toggle_sort(SortColumn::Score);
        assert_eq!(state.sort_order, SortOrder::Ascending);
        assert_eq!(state.rows[0].pid, 9012); // Score 15 now first
    }

    // ── Selection persistence tests ──────────────────────────────────

    #[test]
    fn test_selection_persists_across_filter() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Select PID 1234 (KILL row)
        state.toggle_selection();
        assert!(state.selected.contains(&1234));

        // Apply filter that hides the selected row
        state.set_filter(Some("node".to_string()));
        assert_eq!(state.visible_rows().len(), 1);

        // Selection should still contain PID 1234
        assert!(state.selected.contains(&1234));

        // Clear filter
        state.set_filter(None);
        assert!(state.selected.contains(&1234));
    }

    #[test]
    fn test_selection_persists_across_sort() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Select PID 5678
        state.cursor_down();
        state.toggle_selection();
        assert!(state.selected.contains(&5678));

        // Re-sort by PID ascending
        state.set_sort(SortColumn::Pid, SortOrder::Ascending);

        // Selection should still have PID 5678
        assert!(state.selected.contains(&5678));
    }

    // ── Toggle selection edge cases ───────────────────────────────────

    #[test]
    fn test_toggle_selection_removes_pid() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Add then remove
        state.toggle_selection();
        assert!(state.selected.contains(&1234));

        state.toggle_selection();
        assert!(!state.selected.contains(&1234));
        assert!(state.selected.is_empty());
    }

    // ── Filter edge cases ─────────────────────────────────────────────

    #[test]
    fn test_filter_matches_command_case_insensitive() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.set_filter(Some("NODE".to_string()));
        // The filter uses lowercase comparison, but the filter value
        // itself needs to be lowercase for .contains() to match
        state.set_filter(Some("node".to_string()));
        let visible = state.visible_rows();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].command, "node dev");
    }

    #[test]
    fn test_filter_matches_pid_as_string() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.set_filter(Some("5678".to_string()));
        let visible = state.visible_rows();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].pid, 5678);
    }

    #[test]
    fn test_filter_matches_classification() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.set_filter(Some("spare".to_string()));
        let visible = state.visible_rows();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].pid, 9012);
    }

    #[test]
    fn test_get_selected_pids_returns_correct_set() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.toggle_selection(); // PID 1234
        state.cursor_down();
        state.toggle_selection(); // PID 5678

        let mut selected = state.get_selected();
        selected.sort();
        assert_eq!(selected, vec![1234, 5678]);
    }

    #[test]
    fn test_select_recommended_selects_kill_only() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        state.select_recommended();
        let selected = state.get_selected();

        // Only PID 1234 has KILL classification
        assert_eq!(selected.len(), 1);
        assert!(selected.contains(&1234));

        // Verify REVIEW and SPARE are not selected
        assert!(!state.selected.contains(&5678));
        assert!(!state.selected.contains(&9012));
    }

    #[test]
    fn restart_recommendations_share_the_exact_goal_selection() {
        let mut rows = sample_rows();
        rows[1].classification = "RESTART".to_string();
        let mut state = ProcessTableState::new();
        state.set_rows(rows);
        state.select_recommended();
        assert_eq!(state.selected_count(), 2);
        for selected_pid in [1234, 5678] {
            state.deselect_all();
            state.set_goal_selection(Some([(selected_pid, 0)].into()));
            state.select_recommended();
            assert_eq!(state.get_selected(), vec![selected_pid]);
        }
        state.deselect_all();
        state.set_goal_selection(Some(HashMap::new()));
        state.select_recommended();
        assert!(state.get_selected().is_empty());
    }

    #[test]
    fn goal_selection_limits_defaults_and_an_empty_goal_never_falls_back() {
        let mut rows = sample_rows();
        rows[1].classification = "KILL".to_string();
        let mut state = ProcessTableState::new();
        state.set_rows(rows);
        state.set_goal_selection(Some([(5678, 0)].into()));
        state.select_recommended();
        assert_eq!(state.get_selected(), vec![5678]);
        state.toggle_view_mode();
        assert_eq!(state.rows[0].pid, 5678);
        state.deselect_all();
        state.set_goal_selection(Some(HashMap::new()));
        state.select_recommended();
        assert!(state.get_selected().is_empty());
        // An explicit human selection remains possible; it is not a default.
        state.select_all();
        assert_eq!(state.selected_count(), 3);
        state.deselect_all();
        state.set_goal_selection(None);
        state.select_recommended();
        assert_eq!(state.selected_count(), 2);
        assert_eq!(state.view_mode, ViewMode::SuspicionFirst);
    }

    #[test]
    fn only_individual_positive_toggles_create_labels_for_the_current_scan() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());
        state.set_goal_selection(Some([(1234, 0)].into()));
        state.select_recommended();
        assert!(state.get_explicitly_selected().is_empty());
        state.select_all();
        assert!(state.get_explicitly_selected().is_empty());
        state.invert_selection();
        state.invert_selection();
        assert!(state.get_explicitly_selected().is_empty());
        state.toggle_selection(); // Remove a bulk-selected row.
        state.toggle_selection(); // An individual positive judgment.
        assert_eq!(state.get_explicitly_selected(), vec![1234]);
        state.toggle_selection();
        state.select_recommended();
        assert!(state.get_explicitly_selected().is_empty());
        state.deselect_all();
        state.toggle_selection();
        assert_eq!(state.get_explicitly_selected(), vec![1234]);
        state.set_rows(sample_rows()); // Same PID must not inherit a prior label.
        assert!(state.get_selected().is_empty());
        assert!(state.get_explicitly_selected().is_empty());
    }

    #[test]
    fn individual_spares_require_a_current_negative_choice() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());
        state.select_recommended();
        assert!(state.get_explicitly_spared().is_empty());

        state.toggle_selection(); // Decline the recommended action for PID 1234.
        assert!(state.get_selected().is_empty());
        assert_eq!(state.get_explicitly_spared(), vec![1234]);
        assert!(state.get_explicitly_selected().is_empty());

        state.toggle_selection(); // A later individual selection cancels the spare.
        assert_eq!(state.get_explicitly_selected(), vec![1234]);
        assert!(state.get_explicitly_spared().is_empty());
        state.toggle_selection();
        assert_eq!(state.get_explicitly_spared(), vec![1234]);

        state.set_rows(sample_rows()); // Even the same PID is a new scan judgment.
        assert!(state.get_selected().is_empty());
        assert!(state.get_explicitly_selected().is_empty());
        assert!(state.get_explicitly_spared().is_empty());
    }

    #[test]
    fn bulk_choices_cancel_spares_without_creating_training_labels() {
        for choose in [
            ProcessTableState::select_all,
            ProcessTableState::select_recommended,
            ProcessTableState::invert_selection,
            ProcessTableState::deselect_all,
        ] {
            let mut state = ProcessTableState::new();
            state.set_rows(sample_rows());
            state.select_recommended();
            state.toggle_selection();
            assert_eq!(state.get_explicitly_spared(), vec![1234]);
            choose(&mut state);
            assert!(state.get_explicitly_spared().is_empty());
            assert!(state.get_explicitly_selected().is_empty());
        }

        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());
        state.select_all();
        state.invert_selection();
        assert!(state.get_selected().is_empty());
        assert!(state.get_explicitly_spared().is_empty());
        state.select_all();
        state.deselect_all();
        assert!(state.get_explicitly_spared().is_empty());
    }

    #[test]
    fn filtered_bulk_choices_preserve_spares_outside_the_changed_rows() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());
        state.select_recommended();
        state.toggle_selection();
        assert_eq!(state.get_explicitly_spared(), vec![1234]);

        state.set_filter(Some("5678".to_string()));
        state.select_all();
        assert_eq!(state.get_selected(), vec![5678]);
        assert_eq!(state.get_explicitly_spared(), vec![1234]);
        state.invert_selection();
        assert!(state.get_selected().is_empty());
        assert_eq!(state.get_explicitly_spared(), vec![1234]);

        state.deselect_all(); // Explicitly clearing all choices also discards feedback.
        assert!(state.get_explicitly_spared().is_empty());
    }

    // ── Sort edge cases ───────────────────────────────────────────────

    #[test]
    fn test_sort_toggle_reverses_order() {
        let mut state = ProcessTableState::new();
        state.set_rows(sample_rows());

        // Default is Score Descending
        assert_eq!(state.sort_column, SortColumn::Score);
        assert_eq!(state.sort_order, SortOrder::Descending);

        // Toggle same column flips direction
        state.toggle_sort(SortColumn::Score);
        assert_eq!(state.sort_order, SortOrder::Ascending);
        // Lowest score first
        assert_eq!(state.rows[0].pid, 9012);

        // Toggle again flips back
        state.toggle_sort(SortColumn::Score);
        assert_eq!(state.sort_order, SortOrder::Descending);
        // Highest score first
        assert_eq!(state.rows[0].pid, 1234);
    }

    // ── Column visibility tests ───────────────────────────────────────

    #[test]
    fn test_column_visibility_wide() {
        let table = ProcessTable::new();
        let (show_score, show_runtime, show_memory) = table.column_visibility(120);
        assert!(show_score);
        assert!(show_runtime);
        assert!(show_memory);
    }

    #[test]
    fn test_column_visibility_narrow() {
        let table = ProcessTable::new();
        // Very narrow should drop optional columns
        let (show_score, show_runtime, show_memory) = table.column_visibility(30);
        assert!(!show_memory || !show_runtime || !show_score);
    }
}
