//! Pattern learning from user decisions.
//!
//! This module provides functionality to learn process patterns from user
//! kill/spare decisions. It handles:
//!
//! - **Command normalization**: Converting raw command strings to matchable patterns
//! - **Pattern candidate generation**: Creating patterns at different specificity levels
//! - **Pattern generalization**: Building broader patterns from observed instances
//!
//! # Normalization Strategy
//!
//! Commands are normalized to create patterns that can match similar future processes:
//!
//! ```text
//! Raw:        /usr/bin/node /home/user/project/node_modules/.bin/jest --watch tests/
//! Normalized: node .*/jest --watch .*
//!
//! Raw:        python3 -m pytest /home/user/app/tests/test_api.py -v
//! Normalized: python.* -m pytest .* -v
//! ```
//!
//! # Pattern Specificity Levels
//!
//! Patterns are generated at multiple specificity levels:
//!
//! 1. **Exact**: Preserves most detail (ports, specific args)
//! 2. **Standard**: Generalizes paths, preserves key flags
//! 3. **Broad**: Base command with minimal specifics
//!
//! # Example
//!
//! ```no_run
//! use pt_core::supervision::pattern_learning::{CommandNormalizer, PatternLearner};
//! use pt_core::supervision::PatternLibrary;
//!
//! // Normalize a command
//! let normalizer = CommandNormalizer::new();
//! let candidates = normalizer.generate_candidates(
//!     "node",
//!     "/usr/bin/node /home/user/proj/node_modules/.bin/jest --watch tests/",
//! );
//!
//! // Learn from a user decision
//! let mut library = PatternLibrary::with_default_config().unwrap();
//! library.load().unwrap();
//!
//! let mut learner = PatternLearner::new(&mut library);
//! learner.record_decision(
//!     "node",
//!     "/usr/bin/node /home/user/proj/node_modules/.bin/jest --watch tests/",
//!     true,  // killed
//! ).unwrap();
//! ```

use super::pattern_persistence::{PatternLibrary, PersistenceError};
use super::signature::{SignaturePatterns, SupervisorSignature};
use super::types::SupervisorCategory;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;
use thiserror::Error;

static VERSIONED_INTERPRETER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(python|ruby|perl|node)(\d+(?:\.\d+)*)$").expect("valid regex"));
static BROAD_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\s]+/[^\s]+").expect("valid regex"));
static BROAD_NUMBER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d+\b").expect("valid regex"));
static BROAD_WILDCARD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\.\*)+").expect("valid regex"));

/// Errors from pattern learning operations.
#[derive(Debug, Error)]
pub enum LearningError {
    #[error("Persistence error: {0}")]
    Persistence(#[from] PersistenceError),

    #[error("Invalid command: {0}")]
    InvalidCommand(String),

    #[error("Pattern compilation failed: {0}")]
    PatternCompilation(String),
}

/// Specificity level for pattern candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecificityLevel {
    /// Preserves most detail (ports, specific args).
    Exact,
    /// Generalizes paths, preserves key flags.
    Standard,
    /// Base command with minimal specifics.
    Broad,
}

impl SpecificityLevel {
    /// Get the priority offset for this specificity level.
    /// Lower values = higher priority. Exact patterns match first.
    pub fn priority_offset(&self) -> u32 {
        match self {
            Self::Exact => 0,
            Self::Standard => 10,
            Self::Broad => 20,
        }
    }
}

/// A pattern candidate at a specific specificity level.
#[derive(Debug, Clone)]
pub struct PatternCandidate {
    /// The specificity level.
    pub level: SpecificityLevel,
    /// Process name pattern (regex).
    pub process_pattern: String,
    /// Argument patterns (regexes).
    pub arg_patterns: Vec<String>,
    /// Human-readable description.
    pub description: String,
}

impl PatternCandidate {
    /// Generate a unique name for this pattern.
    pub fn generate_name(&self, base_name: &str) -> String {
        let suffix = match self.level {
            SpecificityLevel::Exact => "exact",
            SpecificityLevel::Standard => "std",
            SpecificityLevel::Broad => "broad",
        };
        format!("learned_{base_name}_{suffix}")
    }
}

static PATH_STRIPPER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|\s)/(?:[^/\s]+/)+").expect("valid regex"));
static NUMBER_REPLACER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{4,}\b").expect("valid regex"));
static PORT_FLAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(--?(?:port|p)\s*[=:]?\s*)\d+").expect("valid regex"));
static PORT_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":\d{2,5}\b").expect("valid regex"));
static TEMP_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(?:tmp|var/tmp|var/folders)/[^\s]+").expect("valid regex"));
static HOME_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(?:home|Users)/[^/\s]+/[^\s]*").expect("valid regex"));
static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        .expect("valid regex")
});
static HASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{8,}\b").expect("valid regex"));

/// Command normalizer for converting raw commands to patterns.
#[derive(Default)]
pub struct CommandNormalizer;

#[derive(Clone, Copy, PartialEq, Eq)]
enum InterpreterFamily {
    Shell,
    Python,
    Node,
    Ruby,
    Perl,
}

/// Existing, unambiguous script/module keys keep their historical verdicts.
/// Newly preserved jobs use separate namespaces so lossy old source identities
/// cannot contribute a second generalization vote.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LearningKeyMode {
    Existing,
    InlineProgram,
    OpaqueInterpreter,
    OpaqueArguments,
}

impl CommandNormalizer {
    /// Create a new normalizer.
    pub fn new() -> Self {
        Self
    }

    /// Normalize a process name.
    pub fn normalize_process_name(&self, name: &str) -> String {
        // Strip path prefix if present
        let base = if let Some(idx) = name.rfind('/') {
            &name[idx + 1..]
        } else {
            name
        };

        // Handle versioned interpreters (python3.11 -> python.*)
        if let Some(captures) = VERSIONED_INTERPRETER_RE.captures(base) {
            if let Some(lang) = captures.get(1) {
                return format!("{}.*", lang.as_str());
            }
        }

        base.to_string()
    }

    /// Normalize a command argument at the exact level.
    fn normalize_arg_exact(&self, arg: &str) -> String {
        let mut result = arg.to_string();
        let uuid_placeholder = "__UUID__";

        // Replace UUIDs with pattern
        result = UUID_RE.replace_all(&result, uuid_placeholder).to_string();

        // Escape regex metacharacters but keep the replacements
        result = regex::escape(&result);
        result = result.replace(uuid_placeholder, "[0-9a-f-]+");

        result
    }

    /// Normalize a command argument at the standard level.
    fn normalize_arg_standard(&self, arg: &str) -> String {
        let mut result = arg.to_string();

        // Strip absolute paths, keep final component
        result = PATH_STRIPPER_RE.replace_all(&result, "${1}.*").to_string();

        // Replace home paths
        result = HOME_PATH_RE.replace_all(&result, ".*").to_string();

        // Replace temp paths
        result = TEMP_PATH_RE.replace_all(&result, ".*").to_string();

        // Replace port numbers, preserving original form when possible
        result = PORT_FLAG_RE.replace_all(&result, r"${1}\d+").to_string();
        result = PORT_SUFFIX_RE.replace_all(&result, r":\d+").to_string();

        // Replace long numbers (PIDs, etc.)
        result = NUMBER_REPLACER_RE.replace_all(&result, r"\d+").to_string();

        // Replace UUIDs
        result = UUID_RE.replace_all(&result, "[0-9a-f-]+").to_string();

        // Replace hash-like strings
        result = HASH_RE.replace_all(&result, "[0-9a-fA-F]+").to_string();

        result
    }

    /// Normalize a command argument at the broad level.
    fn normalize_arg_broad(&self, arg: &str) -> String {
        // At broad level, we only keep key flags and replace everything else
        let mut result = arg.to_string();

        // Strip all paths
        result = PATH_STRIPPER_RE.replace_all(&result, "${1}").to_string();

        // Replace all paths (including relative)
        result = BROAD_PATH_RE.replace_all(&result, ".*").to_string();

        // Replace all numbers
        result = BROAD_NUMBER_RE.replace_all(&result, r"\d+").to_string();

        // Collapse multiple wildcards
        result = BROAD_WILDCARD_RE.replace_all(&result, ".*").to_string();

        result.trim().to_string()
    }

    fn interpreter_family(process_name: &str) -> Option<InterpreterFamily> {
        let name = process_name.rsplit('/').next().unwrap_or(process_name);
        let versioned = |prefix: &str| {
            name.strip_prefix(prefix).is_some_and(|version| {
                version.is_empty()
                    || version
                        .chars()
                        .all(|character| character.is_ascii_digit() || character == '.')
            })
        };
        if matches!(
            name,
            "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "fish"
        ) {
            Some(InterpreterFamily::Shell)
        } else if versioned("python") || versioned("pypy") {
            Some(InterpreterFamily::Python)
        } else if versioned("node") || matches!(name, "nodejs" | "bun") {
            Some(InterpreterFamily::Node)
        } else if versioned("ruby") {
            Some(InterpreterFamily::Ruby)
        } else if versioned("perl") {
            Some(InterpreterFamily::Perl)
        } else {
            None
        }
    }

    /// Locate an interpreter's inline program without parsing it as shell syntax.
    /// Process command lines are flattened argv, so quote and argument boundaries
    /// cannot be recovered reliably. Once an execution option is found, the whole
    /// remaining command is an opaque identity, including its whitespace.
    fn inline_program_index(process_name: &str, args: &[&str]) -> Option<usize> {
        let family = Self::interpreter_family(process_name)?;
        let shell = family == InterpreterFamily::Shell;
        let python = family == InterpreterFamily::Python;
        let node = family == InterpreterFamily::Node;
        let ruby = family == InterpreterFamily::Ruby;
        let perl = family == InterpreterFamily::Perl;
        let ruby_or_perl = ruby || perl;

        let mut skip_value = false;
        for (index, argument) in args.iter().enumerate() {
            if skip_value {
                skip_value = false;
                continue;
            }
            if *argument == "--" || !argument.starts_with('-') || *argument == "-" {
                // Everything after a script/module or `--` belongs to that job,
                // rather than to the interpreter's option parser.
                break;
            }
            if python && *argument == "-m" {
                break;
            }
            if (shell && matches!(*argument, "-o" | "-O" | "--rcfile" | "--init-file"))
                || (python && matches!(*argument, "-W" | "-X"))
                || (ruby && matches!(*argument, "-I" | "-r" | "-C" | "-E"))
                || (perl && matches!(*argument, "-I" | "-M" | "-m"))
                || (node
                    && matches!(
                        *argument,
                        "-r" | "--require"
                            | "--import"
                            | "--loader"
                            | "--experimental-loader"
                            | "--input-type"
                            | "--env-file"
                            | "--inspect-port"
                            | "--icu-data-dir"
                            | "--openssl-config"
                            | "--title"
                    ))
            {
                skip_value = true;
                continue;
            }

            if shell
                && (*argument == "--command"
                    || argument.starts_with("--command=")
                    || (!argument.starts_with("--") && argument[1..].contains('c')))
            {
                return Some(index);
            }
            if python && !argument.starts_with("--") {
                // Python accepts combined switches such as `-Ic` and an
                // attached program (`-cprint(1)`). Stop at an option whose
                // operand could merely contain the letter c.
                for option in argument[1..].chars() {
                    if option == 'c' {
                        return Some(index);
                    }
                    if !"bBdEiIOPqRsSuUvVx".contains(option) {
                        break;
                    }
                }
            }
            if node
                && (*argument == "--eval"
                    || argument.starts_with("--eval=")
                    || *argument == "--print"
                    || argument.starts_with("--print=")
                    || argument.starts_with("-e")
                    || argument.starts_with("-p"))
            {
                return Some(index);
            }
            if ruby_or_perl && !argument.starts_with("--") {
                for option in argument[1..].chars() {
                    if option == 'e' || (perl && option == 'E') {
                        return Some(index);
                    }
                    if !"anplwW".contains(option) {
                        break;
                    }
                }
            }
        }
        None
    }

    /// Whether learning keys must treat this command's program as opaque data.
    /// The decision store hashes those keys instead of persisting inline code.
    pub(crate) fn has_inline_program(&self, process_name: &str, cmdline: &str) -> bool {
        let args: Vec<&str> = cmdline.split_whitespace().collect();
        let skip = Self::command_word_count(process_name, &args);
        Self::inline_program_index(process_name, &args[skip..]).is_some()
    }

    /// Identify invocations whose exact normalizer retains their operands.
    /// Dropped paths require a complete recorded command. Interpreter options
    /// taking values, unknown syntax and extensionless programs keep the entire
    /// argv suffix: an rcfile/preload operand must never stand in for the job.
    pub(crate) fn learning_key_mode(&self, process_name: &str, cmdline: &str) -> LearningKeyMode {
        if self.has_inline_program(process_name, cmdline) {
            return LearningKeyMode::InlineProgram;
        }
        let args: Vec<&str> = cmdline.split_whitespace().collect();
        let args = &args[Self::command_word_count(process_name, &args)..];
        // An exact learning key must not discard an operand that identifies the
        // workload. For example, two cargo manifests, nginx configs or tail
        // inputs can differ only in a path that the signature normalizer omits.
        // Preserve the complete invocation in that case, without changing the
        // existing keys for commands whose exact arguments are all retained.
        let existing = if args
            .iter()
            .any(|argument| !self.is_significant_arg(argument))
        {
            LearningKeyMode::OpaqueArguments
        } else {
            LearningKeyMode::Existing
        };
        let Some(family) = Self::interpreter_family(process_name) else {
            return existing;
        };
        if args.is_empty() {
            return existing;
        }
        // Bun also dispatches subcommands such as "run"; their first positional
        // word is not necessarily the program. Retain the complete invocation.
        if process_name.rsplit('/').next() == Some("bun") {
            return LearningKeyMode::OpaqueInterpreter;
        }
        let Some((program, module)) = Self::simple_program_index(family, args) else {
            return LearningKeyMode::OpaqueInterpreter;
        };
        let argument = args[program];
        if self.is_significant_arg(argument) && (module || Self::is_script_arg(argument)) {
            existing
        } else {
            LearningKeyMode::OpaqueInterpreter
        }
    }

    /// Deliberately recognize only switches with no operand. Any option whose
    /// value or grammar is uncertain uses an opaque identity, not a guessed
    /// positional script. Flattened command lines cannot recover argv quoting.
    fn simple_program_index(family: InterpreterFamily, args: &[&str]) -> Option<(usize, bool)> {
        for (index, argument) in args.iter().enumerate() {
            if *argument == "--" {
                return args
                    .get(index + 1)
                    .filter(|program| **program != "-")
                    .map(|_| (index + 1, false));
            }
            if *argument == "-" || argument.starts_with('+') {
                return None;
            }
            if family == InterpreterFamily::Python && *argument == "-m" {
                return args
                    .get(index + 1)
                    .filter(|module| !module.starts_with('-'))
                    .map(|_| (index + 1, true));
            }
            if !argument.starts_with('-') {
                return Some((index, false));
            }
            let short_switches = match family {
                InterpreterFamily::Shell => "efinuvxl",
                InterpreterFamily::Python => "bBdEiIOPqRsSuUvVx",
                InterpreterFamily::Ruby | InterpreterFamily::Perl => "anpw",
                InterpreterFamily::Node => "",
            };
            let known_short = !argument.starts_with("--")
                && argument.len() > 1
                && argument[1..]
                    .chars()
                    .all(|option| short_switches.contains(option));
            let known_long = match family {
                InterpreterFamily::Shell => {
                    matches!(*argument, "--noprofile" | "--norc" | "--posix")
                }
                InterpreterFamily::Node => matches!(
                    *argument,
                    "--watch"
                        | "--test"
                        | "--no-warnings"
                        | "--enable-source-maps"
                        | "--no-deprecation"
                        | "--trace-warnings"
                        | "--trace-deprecation"
                ),
                _ => false,
            };
            if !known_short && !known_long {
                return None;
            }
        }
        None
    }

    fn command_word_count(process_name: &str, args: &[&str]) -> usize {
        usize::from(args.first().is_some_and(|first| {
            first.ends_with(process_name) || first.ends_with(&format!("/{process_name}"))
        }))
    }

    /// Get a suffix by token position while retaining the original bytes.
    fn argument_suffix<'a>(cmdline: &'a str, args: &[&str], index: usize) -> Option<&'a str> {
        let mut offset = 0;
        for (position, arg) in args.iter().enumerate() {
            offset += cmdline[offset..].find(arg)?;
            if position == index {
                return Some(&cmdline[offset..]);
            }
            offset += arg.len();
        }
        None
    }

    /// Generate pattern candidates at all specificity levels.
    pub fn generate_candidates(&self, process_name: &str, cmdline: &str) -> Vec<PatternCandidate> {
        let normalized_name = self.normalize_process_name(process_name);

        // Parse cmdline into components
        let args: Vec<&str> = cmdline.split_whitespace().collect();

        let skip = Self::command_word_count(process_name, &args);
        let args_to_process = &args[skip..];
        let inline_index = Self::inline_program_index(process_name, args_to_process);
        let key_mode = self.learning_key_mode(process_name, cmdline);
        let opaque_program = if key_mode == LearningKeyMode::OpaqueArguments {
            // Keep argv0 too: two same-named tools in different workspaces can
            // receive the same operands. The decision store hashes these bytes.
            Some(cmdline)
        } else {
            (key_mode != LearningKeyMode::Existing)
                .then(|| Self::argument_suffix(cmdline, &args, skip))
                .flatten()
        };
        let opaque_pattern = opaque_program.map(|program| {
            let escaped = regex::escape(program);
            if key_mode == LearningKeyMode::OpaqueArguments {
                // The shared pattern learner applies regexes to whole command
                // lines. A preserved invocation must not match a longer path,
                // appended operand or wrapper around the original command.
                format!(r"\A{escaped}\z")
            } else {
                escaped
            }
        });
        let ordinary_args = if key_mode == LearningKeyMode::OpaqueInterpreter {
            // A script path, preload value or unknown option operand can look
            // like a flag after argv flattening. Do not turn it into a broad
            // operation category.
            &args_to_process[..0]
        } else {
            &args_to_process[..inline_index.unwrap_or(args_to_process.len())]
        };

        let mut candidates = Vec::new();

        // Generate exact pattern
        let exact_args: Vec<String> = if let Some(pattern) = &opaque_pattern {
            // Preloads, rc files and options before the execution flag also
            // change what the program does. Preserve all argument bytes rather
            // than discarding their paths or normalizing source literals.
            vec![pattern.clone()]
        } else {
            ordinary_args
                .iter()
                .filter(|a| self.is_significant_arg(a))
                .map(|a| self.normalize_arg_exact(a))
                .collect()
        };

        if !exact_args.is_empty() {
            candidates.push(PatternCandidate {
                level: SpecificityLevel::Exact,
                process_pattern: format!("^{}$", regex::escape(&normalized_name)),
                arg_patterns: exact_args,
                description: format!("Exact match for {} with specific args", normalized_name),
            });
        }

        // Generate standard pattern: key flags and subcommands, plus the argument that
        // says WHICH program the interpreter runs (the first script, or the module after
        // `-m`). Without it every flagless `node <script>` shared one pattern, so a
        // verdict on `node x.js` spoke for `node y.js`.
        let mut identity_taken = false;
        let mut std_args: Vec<String> = ordinary_args
            .iter()
            .enumerate()
            .filter(|(i, a)| {
                if self.is_key_arg(a) {
                    return true;
                }
                let after_module_flag = *i > 0 && args_to_process[i - 1] == "-m";
                if !identity_taken && (after_module_flag || Self::is_script_arg(a)) {
                    identity_taken = true;
                    return true;
                }
                false
            })
            .map(|(_, a)| self.normalize_arg_standard(a))
            .collect();
        if let Some(pattern) = opaque_pattern {
            // Inline code and ambiguous interpreter invocations have no safely
            // generalizable argument subset. Only the separately gated broad
            // level can transfer their labels.
            std_args = vec![pattern];
        }

        candidates.push(PatternCandidate {
            level: SpecificityLevel::Standard,
            process_pattern: normalized_name.clone(),
            arg_patterns: std_args,
            description: format!("Standard match for {}", normalized_name),
        });

        // Generate broad pattern
        let broad_args: Vec<String> = ordinary_args
            .iter()
            .copied()
            // Filenames after the option separator may look like flags. They
            // identify operands, not a generalizable operation category.
            .take_while(|argument| {
                key_mode != LearningKeyMode::OpaqueArguments || *argument != "--"
            })
            .filter(|a| self.is_primary_flag(a))
            .map(|a| self.normalize_arg_broad(a))
            .filter(|a| !a.is_empty() && a != ".*")
            .collect();

        candidates.push(PatternCandidate {
            level: SpecificityLevel::Broad,
            process_pattern: format!(
                "{}.*",
                normalized_name
                    .split('.')
                    .next()
                    .unwrap_or(&normalized_name)
            ),
            arg_patterns: broad_args,
            description: format!("Broad match for {}-like processes", normalized_name),
        });

        candidates
    }

    /// Check if an argument is significant (worth keeping at exact level).
    fn is_significant_arg(&self, arg: &str) -> bool {
        // Skip empty args
        if arg.is_empty() {
            return false;
        }

        // Skip pure paths that don't contain useful info
        if arg.starts_with('/') && !arg.contains("=") && !arg.starts_with("--") {
            // Keep if it looks like a script/module path
            return arg.ends_with(".py")
                || arg.ends_with(".js")
                || arg.ends_with(".ts")
                || arg.ends_with(".rb")
                || arg.contains("bin/");
        }

        true
    }

    /// Whether an argument names a script an interpreter runs (`x.js`,
    /// `node_modules/.bin/jest`, `manage.py`).
    fn is_script_arg(arg: &str) -> bool {
        const SCRIPT_EXTENSIONS: [&str; 10] = [
            ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".sh", ".jar",
        ];
        !arg.starts_with('-')
            && (SCRIPT_EXTENSIONS.iter().any(|ext| arg.ends_with(ext)) || arg.contains("bin/"))
    }

    /// Check if an argument is a key flag (worth keeping at standard level).
    fn is_key_arg(&self, arg: &str) -> bool {
        // Flags are key
        if arg.starts_with('-') {
            return true;
        }

        // Module invocations are key
        if arg == "-m" {
            return true;
        }

        // Known important subcommands
        let important_subcommands = [
            "test", "serve", "dev", "build", "watch", "run", "start", "exec", "lint", "check",
            "format", "compile", "bundle",
        ];
        important_subcommands.contains(&arg.to_lowercase().as_str())
    }

    /// Check if an argument is a primary flag (worth keeping at broad level).
    fn is_primary_flag(&self, arg: &str) -> bool {
        // Only keep flags that indicate the type of operation
        let primary_flags = [
            "--watch",
            "-w",
            "--hot",
            "--dev",
            "--serve",
            "--test",
            "--build",
            "--verbose",
            "-v",
            "--debug",
            "-m",
        ];

        primary_flags.contains(&arg.to_lowercase().as_str())
            || (arg.starts_with("--") && !arg.contains('='))
    }
}

/// Action type for pattern learning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    /// User killed the process.
    Kill,
    /// User spared the process.
    Spare,
}

/// Pattern learner that integrates with PatternLibrary.
pub struct PatternLearner<'a> {
    library: &'a mut PatternLibrary,
    normalizer: CommandNormalizer,
    /// Track observations for pattern generalization.
    observations: HashMap<String, Vec<PatternObservation>>,
    /// Minimum observations before creating a stable pattern.
    min_observations: usize,
}

/// An observation of a user decision.
#[derive(Debug, Clone)]
pub struct PatternObservation {
    /// The raw command line.
    pub cmdline: String,
    /// The action taken.
    pub action: DecisionAction,
    /// Generated candidates.
    pub candidates: Vec<PatternCandidate>,
}

impl<'a> PatternLearner<'a> {
    /// Create a new pattern learner.
    pub fn new(library: &'a mut PatternLibrary) -> Self {
        Self {
            library,
            normalizer: CommandNormalizer::new(),
            observations: HashMap::new(),
            min_observations: 3,
        }
    }

    /// Set minimum observations before pattern creation.
    pub fn with_min_observations(mut self, min: usize) -> Self {
        self.min_observations = min;
        self
    }

    /// Record a user decision and potentially learn from it.
    pub fn record_decision(
        &mut self,
        process_name: &str,
        cmdline: &str,
        killed: bool,
    ) -> Result<Option<String>, LearningError> {
        let action = if killed {
            DecisionAction::Kill
        } else {
            DecisionAction::Spare
        };

        // Generate candidates
        let candidates = self.normalizer.generate_candidates(process_name, cmdline);

        // Store observation
        let observation = PatternObservation {
            cmdline: cmdline.to_string(),
            action,
            candidates: candidates.clone(),
        };

        self.observations
            .entry(process_name.to_string())
            .or_default()
            .push(observation);

        // Try to find or update a matching pattern
        let pattern_name = self.find_or_create_pattern(process_name, &candidates, action)?;

        // Record match in library stats
        // killed=false (spared) means process is a supervisor (accepted)
        // killed=true means process is not a supervisor (rejected)
        if let Some(ref name) = pattern_name {
            self.library.record_match(name, !killed);
        }

        Ok(pattern_name)
    }

    /// Find an existing pattern or create a new one.
    fn find_or_create_pattern(
        &mut self,
        process_name: &str,
        candidates: &[PatternCandidate],
        action: DecisionAction,
    ) -> Result<Option<String>, LearningError> {
        // First, check if any existing pattern matches
        for candidate in candidates {
            let name = candidate.generate_name(process_name);
            if self.library.get_pattern(&name).is_some() {
                return Ok(Some(name));
            }
        }

        // Check if we have enough observations to create a pattern
        let obs_count = self
            .observations
            .get(process_name)
            .map(|v| v.len())
            .unwrap_or(0);

        if obs_count < self.min_observations {
            // Not enough observations yet
            return Ok(None);
        }

        // Analyze observations to determine best pattern level
        let best_candidate = self.select_best_candidate(process_name, candidates)?;

        if let Some(candidate) = best_candidate {
            let name = self.create_learned_pattern(process_name, &candidate, action)?;
            return Ok(Some(name));
        }

        Ok(None)
    }

    /// Select the best candidate based on observation consistency.
    fn select_best_candidate(
        &self,
        process_name: &str,
        candidates: &[PatternCandidate],
    ) -> Result<Option<PatternCandidate>, LearningError> {
        let observations = match self.observations.get(process_name) {
            Some(obs) => obs,
            None => return Ok(None),
        };

        // Check action consistency - if actions are mixed, prefer broader patterns
        let kill_count = observations
            .iter()
            .filter(|o| o.action == DecisionAction::Kill)
            .count();
        let spare_count = observations.len() - kill_count;

        let action_consistency = if observations.is_empty() {
            0.0
        } else {
            let max_count = kill_count.max(spare_count) as f64;
            max_count / observations.len() as f64
        };

        // If actions are inconsistent (< 80% agreement), use broader patterns
        let preferred_level = if action_consistency < 0.8 {
            SpecificityLevel::Broad
        } else if action_consistency < 0.95 {
            SpecificityLevel::Standard
        } else {
            SpecificityLevel::Exact
        };

        // Find candidate at preferred level or broader
        for candidate in candidates {
            if candidate.level == preferred_level {
                return Ok(Some(candidate.clone()));
            }
        }

        // Fallback to standard
        candidates
            .iter()
            .find(|c| c.level == SpecificityLevel::Standard)
            .cloned()
            .map(Some)
            .ok_or_else(|| LearningError::InvalidCommand("No valid candidates".to_string()))
    }

    /// Create a learned pattern in the library.
    fn create_learned_pattern(
        &mut self,
        process_name: &str,
        candidate: &PatternCandidate,
        action: DecisionAction,
    ) -> Result<String, LearningError> {
        let name = candidate.generate_name(process_name);

        // Determine category based on typical behavior
        let category = self.infer_category(process_name);

        // Set initial confidence based on action consistency
        let obs_count = self
            .observations
            .get(process_name)
            .map(|v| v.len())
            .unwrap_or(0);
        let initial_confidence = 0.5 + (0.1 * (obs_count as f64).min(5.0));

        // Create signature patterns
        let patterns = SignaturePatterns {
            process_names: vec![candidate.process_pattern.clone()],
            arg_patterns: candidate.arg_patterns.clone(),
            ..Default::default()
        };

        // Create the signature
        let signature = SupervisorSignature {
            name: name.clone(),
            category,
            patterns,
            confidence_weight: initial_confidence,
            notes: Some(format!(
                "Learned from {} observations. Action: {:?}. {}",
                obs_count, action, candidate.description
            )),
            builtin: false,
            priors: Default::default(),
            expectations: Default::default(),
            priority: 100 + candidate.level.priority_offset(),
        };

        // Add to library
        self.library.add_learned(signature)?;

        Ok(name)
    }

    /// Infer the supervisor category from process name.
    fn infer_category(&self, process_name: &str) -> SupervisorCategory {
        let name_lower = process_name.to_lowercase();

        // Test runners
        if name_lower.contains("test")
            || name_lower.contains("jest")
            || name_lower.contains("pytest")
            || name_lower.contains("mocha")
            || name_lower.contains("bats")
        {
            return SupervisorCategory::Ci;
        }

        // Dev servers
        if name_lower.contains("vite")
            || name_lower.contains("webpack")
            || name_lower.contains("next")
            || name_lower.contains("serve")
        {
            return SupervisorCategory::Orchestrator;
        }

        // AI agents
        if name_lower.contains("claude")
            || name_lower.contains("codex")
            || name_lower.contains("copilot")
        {
            return SupervisorCategory::Agent;
        }

        // IDEs
        if name_lower.contains("code")
            || name_lower.contains("vim")
            || name_lower.contains("emacs")
            || name_lower.contains("idea")
        {
            return SupervisorCategory::Ide;
        }

        // Default to Other
        SupervisorCategory::Other
    }

    /// Get the current observation count for a process.
    pub fn observation_count(&self, process_name: &str) -> usize {
        self.observations
            .get(process_name)
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// Clear observations (useful after pattern creation).
    pub fn clear_observations(&mut self, process_name: &str) {
        self.observations.remove(process_name);
    }

    /// Save any pending changes to the library.
    pub fn save(&mut self) -> Result<(), LearningError> {
        self.library.save()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_process_name() {
        let normalizer = CommandNormalizer::new();

        assert_eq!(normalizer.normalize_process_name("node"), "node");
        assert_eq!(normalizer.normalize_process_name("/usr/bin/node"), "node");
        assert_eq!(normalizer.normalize_process_name("python3"), "python.*");
        assert_eq!(normalizer.normalize_process_name("python3.11"), "python.*");
    }

    #[test]
    fn test_generate_candidates_node_jest() {
        let normalizer = CommandNormalizer::new();

        let candidates = normalizer.generate_candidates(
            "node",
            "/usr/bin/node /home/user/project/node_modules/.bin/jest --watch tests/",
        );

        assert!(!candidates.is_empty());

        // Should have candidates at different levels
        let levels: Vec<_> = candidates.iter().map(|c| c.level).collect();
        assert!(levels.contains(&SpecificityLevel::Standard));
        assert!(levels.contains(&SpecificityLevel::Broad));
    }

    #[test]
    fn test_generate_candidates_python_pytest() {
        let normalizer = CommandNormalizer::new();

        let candidates = normalizer.generate_candidates(
            "python3",
            "python3 -m pytest /home/user/app/tests/test_api.py -v",
        );

        assert!(!candidates.is_empty());

        // Standard candidate should include -m pytest
        let std_candidate = candidates
            .iter()
            .find(|c| c.level == SpecificityLevel::Standard)
            .unwrap();

        assert!(std_candidate
            .arg_patterns
            .iter()
            .any(|p| p.contains("-m") || p.contains("pytest")));
    }

    #[test]
    fn inline_programs_keep_their_entire_identity_at_exact_and_standard_levels() {
        let normalizer = CommandNormalizer::new();
        for (comm, first, second) in [
            (
                "python3",
                "python3 -c print('a b')",
                "python3 -c print('a  b')",
            ),
            (
                "python3",
                "python3 -Ic print('first')",
                "python3 -Ic print('second')",
            ),
            (
                "python3",
                "python3 -cprint('first')",
                "python3 -cprint('second')",
            ),
            (
                "bash",
                "bash -lc exec /srv/first",
                "bash -lc exec /srv/second",
            ),
            ("node", "node -e doFirst()", "node -e doSecond()"),
            ("node", "node --eval=doFirst()", "node --eval=doSecond()"),
            ("node", "node -p getFirst()", "node -p getSecond()"),
            (
                "node",
                "node -r /srv/first -e run()",
                "node -r /srv/second -e run()",
            ),
            (
                "bash",
                "bash --rcfile /srv/first -c run",
                "bash --rcfile /srv/second -c run",
            ),
            ("perl", "perl -we print(1)", "perl -we print(2)"),
            ("ruby", "ruby -e puts(1)", "ruby -e puts(2)"),
        ] {
            assert!(normalizer.has_inline_program(comm, first), "{first}");
            let first_candidates = normalizer.generate_candidates(comm, first);
            let second_candidates = normalizer.generate_candidates(comm, second);
            for level in [SpecificityLevel::Exact, SpecificityLevel::Standard] {
                let a = first_candidates
                    .iter()
                    .find(|candidate| candidate.level == level)
                    .unwrap();
                let b = second_candidates
                    .iter()
                    .find(|candidate| candidate.level == level)
                    .unwrap();
                assert_ne!(a.arg_patterns, b.arg_patterns, "{level:?}: {first}");
                // These are still usable signature regexes, not hashes of code.
                let program = a.arg_patterns.last().unwrap();
                let expression = Regex::new(program).unwrap();
                assert!(expression.is_match(first));
                assert!(!expression.is_match(second));
            }
        }
    }

    #[test]
    fn inline_detection_respects_interpreter_options_and_script_boundaries() {
        let normalizer = CommandNormalizer::new();
        for (comm, cmdline) in [
            ("cc", "cc -c input.c"),
            ("python3", "python3 -m unittest -c"),
            ("python3", "python3 worker.py -c payload"),
            ("python3", "python3 -- -c payload"),
            ("python3", "python3 -W -cwarning worker.py"),
            ("node", "node -r -ehelper worker.js"),
            ("bash", "bash -o -coption worker.sh"),
        ] {
            assert!(!normalizer.has_inline_program(comm, cmdline), "{cmdline}");
        }
        for (comm, cmdline) in [
            ("python3", "python3 -W ignore -c print(1)"),
            ("node", "node -r helper --eval print(1)"),
            ("node", "node --input-type module --eval print(1)"),
            ("bash", "bash -o errexit -lc echo live"),
            ("bash", "bash --rcfile /tmp/setup -c echo live"),
            ("ruby", "ruby -I /srv/lib -e puts(1)"),
            ("perl", "perl -I /srv/lib -we print(1)"),
        ] {
            assert!(normalizer.has_inline_program(comm, cmdline), "{cmdline}");
        }
    }

    #[test]
    fn inline_source_cannot_become_a_broad_operation_flag() {
        let normalizer = CommandNormalizer::new();
        let candidates = normalizer.generate_candidates("bash", "bash -c echo --watch secret");
        let broad = candidates
            .iter()
            .find(|candidate| candidate.level == SpecificityLevel::Broad)
            .unwrap();
        assert!(broad.arg_patterns.is_empty());
    }

    #[test]
    fn opaque_interpreter_jobs_retain_scripts_and_option_operands() {
        let normalizer = CommandNormalizer::new();
        for (comm, first, second) in [
            ("bash", "bash /srv/backup", "bash /srv/build"),
            ("bash", "bash backup", "bash build"),
            ("bash", "bash -eu /srv/backup", "bash -eu /srv/build"),
            ("sh", "sh -- /srv/backup/run", "sh -- /srv/build/run"),
            (
                "bash",
                "bash /srv/nightly backup",
                "bash /srv/nightly build",
            ),
            (
                "python3",
                "python3 /srv/jobs/cleanup",
                "python3 /srv/jobs/backup",
            ),
            ("node", "node /srv/cleanup", "node /srv/backup"),
            ("ruby", "ruby /srv/cleanup", "ruby /srv/backup"),
            ("perl", "perl /srv/cleanup", "perl /srv/backup"),
            (
                "bash",
                "bash --rcfile /srv/shared.sh /srv/backup.sh",
                "bash --rcfile /srv/shared.sh /srv/build.sh",
            ),
            (
                "node",
                "node -r /srv/shared.js /srv/backup.js",
                "node -r /srv/shared.js /srv/build.js",
            ),
            (
                "python3",
                "python3 -W ignore /srv/worker.py",
                "python3 -W error /srv/worker.py",
            ),
            (
                "ruby",
                "ruby -I /srv/first /srv/worker.rb",
                "ruby -I /srv/second /srv/worker.rb",
            ),
            (
                "python3",
                "python3 --unknown /srv/config.py /srv/backup",
                "python3 --unknown /srv/config.py /srv/build",
            ),
            ("bun", "bun run /srv/backup.js", "bun run /srv/build.js"),
        ] {
            assert!(
                normalizer.learning_key_mode(comm, first) == LearningKeyMode::OpaqueInterpreter,
                "{first}"
            );
            let a = normalizer.generate_candidates(comm, first);
            let b = normalizer.generate_candidates(comm, second);
            for level in [SpecificityLevel::Exact, SpecificityLevel::Standard] {
                let first_pattern = a.iter().find(|candidate| candidate.level == level).unwrap();
                let second_pattern = b.iter().find(|candidate| candidate.level == level).unwrap();
                assert_ne!(
                    first_pattern.arg_patterns, second_pattern.arg_patterns,
                    "{first}"
                );
                let expression = Regex::new(&first_pattern.arg_patterns[0]).unwrap();
                assert!(expression.is_match(first));
                assert!(!expression.is_match(second));
            }
        }
    }

    #[test]
    fn unambiguous_existing_scripts_and_modules_keep_their_patterns() {
        let normalizer = CommandNormalizer::new();
        for (comm, cmdline, standard) in [
            (
                "node",
                "node /srv/worker.js --watch",
                vec![".*worker.js", "--watch"],
            ),
            (
                "python3",
                "python3 -I /srv/worker.py",
                vec!["-I", ".*worker.py"],
            ),
            (
                "python3",
                "python3 -m pytest -v",
                vec!["-m", "pytest", "-v"],
            ),
            ("node", "node -- /srv/worker.js", vec!["--", ".*worker.js"]),
            ("ruby", "ruby /srv/worker.rb", vec![".*worker.rb"]),
            ("cargo", "cargo build --release", vec!["build", "--release"]),
        ] {
            assert!(normalizer.learning_key_mode(comm, cmdline) == LearningKeyMode::Existing);
            let candidates = normalizer.generate_candidates(comm, cmdline);
            assert_eq!(
                candidates
                    .iter()
                    .find(|candidate| candidate.level == SpecificityLevel::Standard)
                    .unwrap()
                    .arg_patterns,
                standard,
                "{cmdline}"
            );
        }
    }

    #[test]
    fn omitted_path_operands_preserve_the_complete_invocation() {
        let normalizer = CommandNormalizer::new();
        for (comm, first, second) in [
            (
                "cargo",
                "cargo test --manifest-path /srv/old/Cargo.toml",
                "cargo test --manifest-path /srv/live/Cargo.toml",
            ),
            ("nginx", "nginx -c /etc/old.conf", "nginx -c /etc/live.conf"),
            ("tail", "tail -F /logs/old", "tail -F /logs/live"),
            ("tail", "tail -F /logs/old", "tail -F /logs/old-live"),
            ("tail", "tail -F /logs/old", "tail -F /logs/old /logs/live"),
            ("tail", "tail -F /logs/old", "/usr/bin/tail -F /logs/old"),
            ("tail", "tail -F /logs/old", "tail -F /logs/old\n"),
            (
                "rsync",
                "rsync -a /srv/source /srv/destination",
                "rsync -a /srv/destination /srv/source",
            ),
            (
                "runner",
                "/srv/old/runner --input /data/shared",
                "/srv/live/runner --input /data/shared",
            ),
            (
                "python3",
                "python3 worker.py --config /srv/old.conf",
                "python3 worker.py --config /srv/live.conf",
            ),
            (
                "tail",
                "tail -F /logs/project  one",
                "tail -F /logs/project one",
            ),
        ] {
            assert!(normalizer.learning_key_mode(comm, first) == LearningKeyMode::OpaqueArguments);
            let first_candidates = normalizer.generate_candidates(comm, first);
            let second_candidates = normalizer.generate_candidates(comm, second);
            for level in [SpecificityLevel::Exact, SpecificityLevel::Standard] {
                let pattern = &first_candidates
                    .iter()
                    .find(|candidate| candidate.level == level)
                    .unwrap()
                    .arg_patterns;
                let other = &second_candidates
                    .iter()
                    .find(|candidate| candidate.level == level)
                    .unwrap()
                    .arg_patterns;
                assert_ne!(pattern, other, "{first}");
                let expression = Regex::new(&pattern[0]).unwrap();
                assert!(expression.is_match(first), "{first}");
                assert!(!expression.is_match(second), "{second}");
            }
        }
    }

    #[test]
    fn opaque_argument_broad_patterns_stop_at_option_separator() {
        let normalizer = CommandNormalizer::new();
        for command in [
            "tail --retry -F /logs/old -- --PRIVATE_FILE_CANARY --watch",
            "tail --retry -F /logs/live -- --OTHER_FILE --debug",
        ] {
            assert!(
                normalizer.learning_key_mode("tail", command) == LearningKeyMode::OpaqueArguments
            );
            let candidates = normalizer.generate_candidates("tail", command);
            let broad = candidates
                .iter()
                .find(|candidate| candidate.level == SpecificityLevel::Broad)
                .unwrap();
            assert_eq!(broad.arg_patterns, vec!["--retry"]);
        }
    }

    #[test]
    fn opaque_script_arguments_cannot_become_broad_operation_flags() {
        let candidates =
            CommandNormalizer::new().generate_candidates("bash", "bash /srv/backup --watch secret");
        assert!(candidates
            .iter()
            .find(|candidate| candidate.level == SpecificityLevel::Broad)
            .unwrap()
            .arg_patterns
            .is_empty());
    }

    #[test]
    fn test_specificity_priority() {
        assert!(
            SpecificityLevel::Exact.priority_offset()
                < SpecificityLevel::Standard.priority_offset()
        );
        assert!(
            SpecificityLevel::Standard.priority_offset()
                < SpecificityLevel::Broad.priority_offset()
        );
    }

    // ── SpecificityLevel ────────────────────────────────────────────

    #[test]
    fn test_specificity_priority_values() {
        assert_eq!(SpecificityLevel::Exact.priority_offset(), 0);
        assert_eq!(SpecificityLevel::Standard.priority_offset(), 10);
        assert_eq!(SpecificityLevel::Broad.priority_offset(), 20);
    }

    // ── PatternCandidate::generate_name ─────────────────────────────

    #[test]
    fn test_candidate_generate_name() {
        let exact = PatternCandidate {
            level: SpecificityLevel::Exact,
            process_pattern: "^node$".to_string(),
            arg_patterns: vec![],
            description: String::new(),
        };
        assert_eq!(exact.generate_name("node"), "learned_node_exact");

        let std = PatternCandidate {
            level: SpecificityLevel::Standard,
            process_pattern: "node".to_string(),
            arg_patterns: vec![],
            description: String::new(),
        };
        assert_eq!(std.generate_name("jest"), "learned_jest_std");

        let broad = PatternCandidate {
            level: SpecificityLevel::Broad,
            process_pattern: "node.*".to_string(),
            arg_patterns: vec![],
            description: String::new(),
        };
        assert_eq!(broad.generate_name("node"), "learned_node_broad");
    }

    // ── CommandNormalizer: process name ──────────────────────────────

    #[test]
    fn test_normalize_process_name_plain() {
        let n = CommandNormalizer::new();
        assert_eq!(n.normalize_process_name("bash"), "bash");
        assert_eq!(n.normalize_process_name("nginx"), "nginx");
    }

    #[test]
    fn test_normalize_process_name_with_path() {
        let n = CommandNormalizer::new();
        assert_eq!(n.normalize_process_name("/usr/bin/python3"), "python.*");
        assert_eq!(n.normalize_process_name("/usr/local/bin/node"), "node");
    }

    #[test]
    fn test_normalize_process_name_versioned_interpreters() {
        let n = CommandNormalizer::new();
        assert_eq!(n.normalize_process_name("python3"), "python.*");
        assert_eq!(n.normalize_process_name("python3.11"), "python.*");
        assert_eq!(n.normalize_process_name("ruby3"), "ruby.*");
        assert_eq!(n.normalize_process_name("perl5"), "perl.*");
        assert_eq!(n.normalize_process_name("node18"), "node.*");
    }

    #[test]
    fn test_normalize_process_name_non_versioned() {
        let n = CommandNormalizer::new();
        // These should NOT be treated as versioned interpreters
        assert_eq!(n.normalize_process_name("python"), "python");
        assert_eq!(n.normalize_process_name("cargo"), "cargo");
        assert_eq!(n.normalize_process_name("rustc"), "rustc");
    }

    // ── CommandNormalizer: is_significant_arg ────────────────────────

    #[test]
    fn test_is_significant_arg_empty() {
        let n = CommandNormalizer::new();
        assert!(!n.is_significant_arg(""));
    }

    #[test]
    fn test_is_significant_arg_flags() {
        let n = CommandNormalizer::new();
        assert!(n.is_significant_arg("--watch"));
        assert!(n.is_significant_arg("-v"));
        assert!(n.is_significant_arg("--port=8080"));
    }

    #[test]
    fn test_is_significant_arg_path_with_script() {
        let n = CommandNormalizer::new();
        assert!(n.is_significant_arg("/home/user/test.py"));
        assert!(n.is_significant_arg("/home/user/app.js"));
        assert!(n.is_significant_arg("/home/user/app.ts"));
        assert!(n.is_significant_arg("/home/user/app.rb"));
        assert!(n.is_significant_arg("/usr/bin/node"));
    }

    #[test]
    fn test_is_significant_arg_pure_path_not_significant() {
        let n = CommandNormalizer::new();
        // A pure directory path without script extension is not significant
        assert!(!n.is_significant_arg("/home/user/data/something"));
    }

    #[test]
    fn test_is_significant_arg_regular_word() {
        let n = CommandNormalizer::new();
        assert!(n.is_significant_arg("test"));
        assert!(n.is_significant_arg("build"));
    }

    // ── CommandNormalizer: is_key_arg ────────────────────────────────

    #[test]
    fn test_is_key_arg_flags() {
        let n = CommandNormalizer::new();
        assert!(n.is_key_arg("--watch"));
        assert!(n.is_key_arg("-v"));
        assert!(n.is_key_arg("-m"));
    }

    #[test]
    fn test_is_key_arg_subcommands() {
        let n = CommandNormalizer::new();
        assert!(n.is_key_arg("test"));
        assert!(n.is_key_arg("serve"));
        assert!(n.is_key_arg("dev"));
        assert!(n.is_key_arg("build"));
        assert!(n.is_key_arg("watch"));
        assert!(n.is_key_arg("run"));
        assert!(n.is_key_arg("start"));
        assert!(n.is_key_arg("lint"));
        assert!(n.is_key_arg("check"));
        assert!(n.is_key_arg("compile"));
        assert!(n.is_key_arg("bundle"));
    }

    #[test]
    fn test_is_key_arg_case_insensitive() {
        let n = CommandNormalizer::new();
        assert!(n.is_key_arg("Test"));
        assert!(n.is_key_arg("BUILD"));
    }

    #[test]
    fn test_is_key_arg_non_key() {
        let n = CommandNormalizer::new();
        assert!(!n.is_key_arg("foo"));
        assert!(!n.is_key_arg("myfile.txt"));
        assert!(!n.is_key_arg("/some/path"));
    }

    // ── CommandNormalizer: is_primary_flag ───────────────────────────

    #[test]
    fn test_is_primary_flag_known_flags() {
        let n = CommandNormalizer::new();
        assert!(n.is_primary_flag("--watch"));
        assert!(n.is_primary_flag("-w"));
        assert!(n.is_primary_flag("--hot"));
        assert!(n.is_primary_flag("--dev"));
        assert!(n.is_primary_flag("--serve"));
        assert!(n.is_primary_flag("--test"));
        assert!(n.is_primary_flag("--build"));
        assert!(n.is_primary_flag("--verbose"));
        assert!(n.is_primary_flag("-v"));
        assert!(n.is_primary_flag("--debug"));
        assert!(n.is_primary_flag("-m"));
    }

    #[test]
    fn test_is_primary_flag_unknown_double_dash() {
        let n = CommandNormalizer::new();
        // Unknown --flag without = is still a primary flag
        assert!(n.is_primary_flag("--custom-flag"));
        // With = is NOT a primary flag (it's a key=value pair)
        assert!(!n.is_primary_flag("--port=8080"));
    }

    #[test]
    fn test_is_primary_flag_non_flags() {
        let n = CommandNormalizer::new();
        assert!(!n.is_primary_flag("test"));
        assert!(!n.is_primary_flag("/path/to/file"));
        assert!(!n.is_primary_flag("8080"));
    }

    // ── CommandNormalizer: normalize_arg_exact ───────────────────────

    #[test]
    fn test_normalize_arg_exact_plain() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_exact("--watch");
        assert_eq!(result, "\\-\\-watch");
    }

    #[test]
    fn test_normalize_arg_exact_uuid() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_exact("id=550e8400-e29b-41d4-a716-446655440000");
        assert!(result.contains("[0-9a-f-]+"));
        assert!(!result.contains("550e8400"));
    }

    // ── CommandNormalizer: normalize_arg_standard ────────────────────

    #[test]
    fn test_normalize_arg_standard_path_stripping() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_standard("/home/user/project/src/main.rs");
        assert!(result.contains(".*"));
    }

    #[test]
    fn test_normalize_arg_standard_port() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_standard("--port 8080");
        assert!(result.contains("\\d+") || result.contains("8080"));
    }

    #[test]
    fn test_normalize_arg_standard_long_number() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_standard("pid=12345");
        assert!(result.contains("\\d+"));
        assert!(!result.contains("12345"));
    }

    // ── CommandNormalizer: normalize_arg_broad ───────────────────────

    #[test]
    fn test_normalize_arg_broad_strips_paths() {
        let n = CommandNormalizer::new();
        // /usr/bin/something → path prefix stripped → "something"
        let result = n.normalize_arg_broad("/usr/bin/something");
        assert_eq!(result, "something");

        // Relative path with slash → replaced by .*
        let result = n.normalize_arg_broad("src/main.rs");
        assert!(result.contains(".*"));
    }

    #[test]
    fn test_normalize_arg_broad_replaces_numbers() {
        let n = CommandNormalizer::new();
        let result = n.normalize_arg_broad("port 8080");
        assert!(result.contains("\\d+"));
    }

    // ── generate_candidates: edge cases ─────────────────────────────

    #[test]
    fn test_generate_candidates_empty_cmdline() {
        let n = CommandNormalizer::new();
        let candidates = n.generate_candidates("node", "");
        // Should still get at least Standard and Broad
        assert!(candidates.len() >= 2);
    }

    #[test]
    fn test_generate_candidates_only_command() {
        let n = CommandNormalizer::new();
        let candidates = n.generate_candidates("node", "node");
        // Command-only: first arg is stripped as the process name
        assert!(candidates.len() >= 2);
    }

    #[test]
    fn test_generate_candidates_always_includes_standard_and_broad() {
        let n = CommandNormalizer::new();
        let candidates = n.generate_candidates("cargo", "cargo build --release");
        let levels: Vec<_> = candidates.iter().map(|c| c.level).collect();
        assert!(levels.contains(&SpecificityLevel::Standard));
        assert!(levels.contains(&SpecificityLevel::Broad));
    }

    #[test]
    fn test_generate_candidates_exact_only_with_significant_args() {
        let n = CommandNormalizer::new();
        // With significant args → should have Exact
        let candidates = n.generate_candidates("node", "node --watch test.js");
        let levels: Vec<_> = candidates.iter().map(|c| c.level).collect();
        assert!(levels.contains(&SpecificityLevel::Exact));
    }

    #[test]
    fn test_generate_candidates_broad_uses_base_name() {
        let n = CommandNormalizer::new();
        let candidates = n.generate_candidates("python3", "python3 -m pytest");
        let broad = candidates
            .iter()
            .find(|c| c.level == SpecificityLevel::Broad)
            .unwrap();
        // Broad pattern uses base name before dot: "python" from "python.*"
        assert!(broad.process_pattern.starts_with("python"));
    }

    // ── DecisionAction ──────────────────────────────────────────────

    #[test]
    fn test_decision_action_equality() {
        assert_eq!(DecisionAction::Kill, DecisionAction::Kill);
        assert_eq!(DecisionAction::Spare, DecisionAction::Spare);
        assert_ne!(DecisionAction::Kill, DecisionAction::Spare);
    }

    // ── PatternLearner ──────────────────────────────────────────────

    #[test]
    fn test_learner_observation_count_starts_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);
        assert_eq!(learner.observation_count("node"), 0);
    }

    #[test]
    fn test_learner_record_decision_increments_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib);

        learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        assert_eq!(learner.observation_count("node"), 1);

        learner
            .record_decision("node", "node --watch", false)
            .unwrap();
        assert_eq!(learner.observation_count("node"), 2);
    }

    #[test]
    fn test_learner_record_below_min_observations_returns_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib);

        // Default min_observations is 3, so first 2 should return None
        let result = learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        assert!(result.is_none());

        let result = learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_learner_creates_pattern_at_min_observations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib);

        // Record 3 decisions (default min)
        learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        let result = learner
            .record_decision("node", "node --watch", true)
            .unwrap();

        // Should have created a pattern
        assert!(result.is_some());
        let name = result.unwrap();
        assert!(name.starts_with("learned_node_"));
    }

    #[test]
    fn test_learner_with_min_observations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib).with_min_observations(1);

        // With min_observations=1, first decision should create pattern
        let result = learner
            .record_decision("cargo", "cargo test", true)
            .unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_learner_clear_observations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib);

        learner.record_decision("node", "node test", true).unwrap();
        assert_eq!(learner.observation_count("node"), 1);

        learner.clear_observations("node");
        assert_eq!(learner.observation_count("node"), 0);
    }

    #[test]
    fn test_learner_clear_observations_nonexistent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib);

        // Should not panic
        learner.clear_observations("nonexistent");
        assert_eq!(learner.observation_count("nonexistent"), 0);
    }

    // ── PatternLearner: infer_category ──────────────────────────────

    #[test]
    fn test_infer_category_test_runners() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);

        assert_eq!(learner.infer_category("jest"), SupervisorCategory::Ci);
        assert_eq!(learner.infer_category("pytest"), SupervisorCategory::Ci);
        assert_eq!(learner.infer_category("mocha"), SupervisorCategory::Ci);
        assert_eq!(learner.infer_category("bats"), SupervisorCategory::Ci);
        assert_eq!(
            learner.infer_category("test-runner"),
            SupervisorCategory::Ci
        );
    }

    #[test]
    fn test_infer_category_dev_servers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);

        assert_eq!(
            learner.infer_category("vite"),
            SupervisorCategory::Orchestrator
        );
        assert_eq!(
            learner.infer_category("webpack"),
            SupervisorCategory::Orchestrator
        );
        assert_eq!(
            learner.infer_category("next"),
            SupervisorCategory::Orchestrator
        );
    }

    #[test]
    fn test_infer_category_agents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);

        assert_eq!(learner.infer_category("claude"), SupervisorCategory::Agent);
        assert_eq!(learner.infer_category("codex"), SupervisorCategory::Agent);
        assert_eq!(learner.infer_category("copilot"), SupervisorCategory::Agent);
    }

    #[test]
    fn test_infer_category_ides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);

        assert_eq!(learner.infer_category("code"), SupervisorCategory::Ide);
        assert_eq!(learner.infer_category("vim"), SupervisorCategory::Ide);
        assert_eq!(learner.infer_category("emacs"), SupervisorCategory::Ide);
    }

    #[test]
    fn test_infer_category_other() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let learner = PatternLearner::new(&mut lib);

        assert_eq!(learner.infer_category("nginx"), SupervisorCategory::Other);
        assert_eq!(learner.infer_category("cargo"), SupervisorCategory::Other);
    }

    // ── PatternLearner: pattern reuse ───────────────────────────────

    #[test]
    fn test_learner_reuses_existing_pattern() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib).with_min_observations(1);

        // Create pattern on first decision
        let first = learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        assert!(first.is_some());
        let first_name = first.unwrap();

        // Second decision should reuse the same pattern
        let second = learner
            .record_decision("node", "node --watch", true)
            .unwrap();
        assert!(second.is_some());
        assert_eq!(second.unwrap(), first_name);
    }

    // ── PatternLearner: mixed actions select broader patterns ───────

    #[test]
    fn test_learner_mixed_actions_prefers_broader_pattern() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lib = PatternLibrary::new(dir.path());
        let mut learner = PatternLearner::new(&mut lib).with_min_observations(3);

        // Mix of kills and spares → should prefer Standard or Broad
        learner
            .record_decision("node", "node --watch test.js", true)
            .unwrap();
        learner
            .record_decision("node", "node --watch app.js", false)
            .unwrap();
        let result = learner
            .record_decision("node", "node --watch index.js", true)
            .unwrap();

        // Should create a pattern (enough observations)
        assert!(result.is_some());
        let name = result.unwrap();
        // With mixed actions (66% kill), should be broad or std
        assert!(name.contains("_broad") || name.contains("_std"));
    }

    // ── CommandNormalizer Default ────────────────────────────────────

    #[test]
    fn test_normalizer_default_trait() {
        let n = CommandNormalizer;
        // Should work identically to new()
        assert_eq!(n.normalize_process_name("node"), "node");
    }

    // ── LearningError ───────────────────────────────────────────────

    #[test]
    fn test_learning_error_display() {
        let err = LearningError::InvalidCommand("empty".to_string());
        assert!(err.to_string().contains("Invalid command"));

        let err = LearningError::PatternCompilation("bad regex".to_string());
        assert!(err.to_string().contains("Pattern compilation"));
    }
}
