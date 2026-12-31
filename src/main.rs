mod size;
mod snapshot;

use apk_info::Apk;
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, ValueEnum};
use clap_complete::Shell;
use colored::*;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use serde::Serialize;
use size::format_bytes;
use snapshot::{Snapshot, States};
use serde_json::json;
use std::sync::LazyLock;
use std::time::Instant;
use unicode_width::{UnicodeWidthStr, UnicodeWidthChar};
use terminal_size::{Width, terminal_size};

/// A tool to analyze dexopt status on Android devices.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Filter packages by name (substring match)
    #[arg(short, long)]
    filter: Option<String>,

    /// Filter by exact dexopt status (e.g., 'speed', 'verify', 'error')
    #[arg(short, long)]
    status: Option<String>,

    /// Filter by compilation reason (e.g., 'bg-dexopt', 'install', 'cmdline')
    #[arg(long)]
    reason: Option<String>,

    /// Type of applications to analyze
    #[arg(short, long, value_enum, default_value_t = AppType::User)]
    r#type: AppType,

    /// Show detailed information for each package
    #[arg(short, long)]
    verbose: bool,

    /// Output results as JSON
    #[arg(short, long)]
    json: bool,

    /// Optimize application(s). Use 'all' for background dexopt job (or --mode speed-profile for all apps).
    #[arg(short = 'o', long = "optimize")]
    optimize: Option<String>,

    /// Optimize all user apps that have no split part compiled to the target mode or better.
    /// Honors -f, -s and --reason.
    #[arg(short = 'm', long = "optimize-missing")]
    optimize_missing: bool,

    /// Remove a package's compiled code to reclaim storage
    #[arg(long, value_name = "PACKAGE", conflicts_with_all = ["optimize", "optimize_missing"])]
    reset: Option<String>,

    /// Compile mode for -o and -m [default: speed]; with '-o all', only speed-profile is supported
    #[arg(long, value_enum, conflicts_with = "reset")]
    mode: Option<CompileMode>,

    /// Keep app profiles instead of clearing them before compiling (implied by --mode speed-profile)
    #[arg(long, conflicts_with = "reset")]
    keep_profiles: bool,

    /// Show the disk space used by each app's oat/vdex/art files (uses the -v layout)
    #[arg(long, conflicts_with = "optimize_missing")]
    size: bool,

    /// Sort order; 'size' lists the largest first and implies --size
    #[arg(long, value_enum, conflicts_with = "optimize_missing")]
    sort: Option<SortKey>,

    /// Save the current dexopt state to a file
    #[arg(long, value_name = "FILE", conflicts_with_all = ["diff", "optimize", "optimize_missing", "reset", "status", "reason", "size", "sort", "verbose"])]
    snapshot: Option<String>,

    /// Compare the current dexopt state with a saved snapshot
    #[arg(long, value_name = "FILE", conflicts_with_all = ["optimize", "optimize_missing", "reset", "status", "reason", "size", "sort", "verbose"])]
    diff: Option<String>,

    /// Print a shell completion script and exit
    #[arg(long, value_name = "SHELL")]
    completions: Option<Shell>,

    /// Show what -o / -m / --reset would do without changing anything on the device.
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,

    /// Skip the confirmation prompt shown before -m batch-optimizes apps.
    #[arg(short = 'y', long = "yes")]
    yes: bool,
}

#[derive(Copy, Clone, ValueEnum, Debug)]
enum AppType {
    User,
    System,
    All,
}

impl fmt::Display for AppType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            AppType::User => "User",
            AppType::System => "System",
            AppType::All => "All",
        };
        write!(f, "{}", name)
    }
}

#[derive(Copy, Clone, ValueEnum, Debug, PartialEq)]
enum CompileMode {
    Verify,
    SpeedProfile,
    Speed,
    Everything,
}

impl CompileMode {
    fn as_str(self) -> &'static str {
        match self {
            CompileMode::Verify => "verify",
            CompileMode::SpeedProfile => "speed-profile",
            CompileMode::Speed => "speed",
            CompileMode::Everything => "everything",
        }
    }

    /// Whether an app with this dexopt status needs no work to reach the mode.
    /// 'speed' and 'speed-profile' are treated as equally good.
    fn is_satisfied_by(self, status: &str) -> bool {
        let compiled = matches!(status, "speed" | "speed-profile" | "everything" | "everything-profile");
        match self {
            CompileMode::Verify => compiled || status == "verify",
            CompileMode::SpeedProfile | CompileMode::Speed => compiled,
            CompileMode::Everything => status == "everything",
        }
    }
}

#[derive(Copy, Clone, ValueEnum, Debug, PartialEq)]
enum SortKey {
    Name,
    Size,
}

#[derive(Debug)]
struct Package {
    name: String,
    path: String,
}

impl Package {
    /// Fetches the package list using `pm list packages`.
    fn fetch_list(app_type: AppType) -> Result<Vec<Self>> {
        let mut cmd = Command::new("pm");
        cmd.arg("list").arg("packages").arg("-f");
        match app_type {
            AppType::User => cmd.arg("-3"),
            AppType::System => cmd.arg("-s"),
            AppType::All => &mut cmd,
        };

        let output = cmd.output()
            .with_context(|| "Failed to execute 'pm' command")?;

        let raw = String::from_utf8_lossy(&output.stdout);
        let mut list = Vec::new();

        for line in raw.lines() {
            if let Some(p) = line.trim().strip_prefix("package:") {
                if let Some((path, name)) = p.rsplit_once('=') {
                    list.push(Package {
                        name: name.trim().to_string(),
                        path: path.trim().to_string(),
                    });
                }
            }
        }

        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// Resolves the app label: `aapt` first when installed (fastest), then
    /// native `apk-info` parsing as a fallback.
    fn get_label(&self) -> Option<String> {
        if *AAPT_AVAILABLE {
            if let Some(label) = self.get_label_from_aapt() {
                return Some(label);
            }
        }

        let apk = Apk::new(&self.path).ok()?;
        let clean = apk.get_application_label()?.trim().replace(['\r', '\n'], " ");
        (!clean.is_empty() && Self::is_valid_label(&clean)).then_some(clean)
    }

    /// Returns true if the string looks like a real human-readable app label.
    /// Rejects resource refs, class names, URLs, JSON blobs, and other garbage
    /// that some APKs mistakenly store in the application-label field.
    fn is_valid_label(label: &str) -> bool {
        if label.starts_with('@') {
            return false;
        }
        if label.starts_with("http://") || label.starts_with("https://") {
            return false;
        }
        if label.starts_with('[') || label.starts_with('{') {
            return false;
        }
        let is_class_like = label.contains('.')
            && !label.contains(' ')
            && label.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '_' || c == '$');
        if is_class_like {
            return false;
        }
        if label.chars().count() > 64 {
            return false;
        }
        true
    }

    fn get_label_from_aapt(&self) -> Option<String> {
        let output = Command::new("aapt")
            .arg("dump")
            .arg("badging")
            .arg(&self.path)
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(label) = trimmed.strip_prefix("application-label:'") {
                if let Some(end) = label.find('\'') {
                    return Some(label[..end].to_string());
                }
            }
        }
        None
    }

    /// Probes `aapt` the same way it is later invoked: PATH under `su` can
    /// differ from a login shell, and `which` may be missing.
    fn is_aapt_available() -> bool {
        Command::new("aapt")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Whether `aapt` is installed, probed once.
static AAPT_AVAILABLE: LazyLock<bool> = LazyLock::new(Package::is_aapt_available);

#[derive(Debug, Clone, Serialize)]
struct DexOptInfo {
    raw_line: String,
    status: String,
    reason: Option<String>,
}

struct Analyzer {
    results: HashMap<String, Vec<DexOptInfo>>,
}

static REASON_EXTRACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\breason=([^\]\s]+)").expect("Invalid regex for reason extraction")
});

static STATUS_EXTRACT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bstatus=([^\]\s]+)").expect("Invalid regex for status extraction")
});

impl Analyzer {
    fn fetch_dump() -> Result<String> {
        let output = Command::new("dumpsys")
            .arg("package")
            .arg("dexopt")
            .output()?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn new(dump: &str) -> Self {
        let mut results: HashMap<String, Vec<DexOptInfo>> = HashMap::new();
        let mut current_pkg: Option<String> = None;

        for line in dump.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed.starts_with('[')
                && trimmed.ends_with(']')
                && !trimmed.contains(' ')
                && !trimmed.contains('=')
            {
                current_pkg = Some(trimmed[1..trimmed.len() - 1].to_string());
            } else if let Some(ref pkg) = current_pkg {
                if let Some(cap) = STATUS_EXTRACT_RE.captures(trimmed) {
                    results.entry(pkg.clone()).or_default().push(DexOptInfo {
                        raw_line: trimmed.to_string(),
                        status: cap[1].to_string(),
                        reason: REASON_EXTRACT_RE.captures(trimmed).map(|c| c[1].to_string()),
                    });
                }
            }
        }

        Analyzer { results }
    }

    fn get_info(&self, pkg_name: &str) -> Option<&Vec<DexOptInfo>> {
        self.results.get(pkg_name)
    }

    /// Returns true if any split part of this package already satisfies `mode`.
    fn is_compiled(&self, pkg_name: &str, mode: CompileMode) -> bool {
        self.results
            .get(pkg_name)
            .is_some_and(|infos| infos.iter().any(|i| mode.is_satisfied_by(&i.status)))
    }

    /// True if no status/reason filter is set, or one dexopt line matches both.
    fn matches(&self, pkg_name: &str, status: Option<&str>, reason: Option<&str>) -> bool {
        if status.is_none() && reason.is_none() {
            return true;
        }
        self.get_info(pkg_name).is_some_and(|infos| {
            infos.iter().any(|i| {
                status.is_none_or(|s| i.status.eq_ignore_ascii_case(s))
                    && reason.is_none_or(|r| i.reason.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(r)))
            })
        })
    }

    /// The package's statuses, sorted and joined, for before/after comparison.
    fn statuses(&self, pkg_name: &str) -> Vec<String> {
        let mut list: Vec<String> = self
            .get_info(pkg_name)
            .map(|infos| infos.iter().map(|i| i.status.clone()).collect())
            .unwrap_or_default();
        list.sort();
        list
    }
}

/// Summary row for packages without a dexopt status, such as resource-only overlays.
const NO_INFO: &str = "no dexopt info";
const MIN_ANDROID_SDK: u32 = 30;
const ART_SERVICE_SDK: u32 = 34;

/// Counts a package once, by its first dexopt line (base APK), so that the
/// summary rows add up to the number of packages.
fn tally(
    infos: Option<&Vec<DexOptInfo>>,
    stats: &mut BTreeMap<String, usize>,
    reasons: &mut BTreeMap<String, usize>,
) {
    let base = infos.and_then(|i| i.first());
    let status = base.map_or(NO_INFO, |i| i.status.as_str());
    *stats.entry(status.to_string()).or_insert(0) += 1;
    if let Some(reason) = base.and_then(|i| i.reason.as_ref()) {
        *reasons.entry(reason.clone()).or_insert(0) += 1;
    }
}

struct UI;

impl UI {
    fn get_status_color(status: &str) -> Color {
        match status {
            "speed-profile" | "speed" => Color::Green,
            "verify" => Color::Yellow,
            "quicken" => Color::Blue,
            "run-from-apk" | "error" => Color::Red,
            "everything" => Color::Magenta,
            _ => Color::White,
        }
    }

    fn get_reason_color(reason: &str) -> Color {
        match reason {
            "bg-dexopt" => Color::Green,
            "cmdline" => Color::Magenta,
            "prebuilt" => Color::Yellow,
            r if r.starts_with("install") => Color::Blue,
            r if r.contains("boot") => Color::BrightCyan,
            "error" | "unknown" => Color::Red,
            _ => Color::White,
        }
    }

    fn colorize_line(line: &str, status: &str) -> String {
        let color = Self::get_status_color(status);
        if status == "error" {
            line.color(color).bold().to_string()
        } else {
            line.color(color).to_string()
        }
    }

    fn print_header() {
        println!(
            "\n{} | {}\n",
            format!("{:<45}", "Package").bold().underline(),
            format!("{:<30}", "DexOpt Status").bold().underline()
        );
    }

    fn print_block_entry(
        stdout: &mut io::Stdout,
        pkg: &Package,
        app_label: Option<&str>,
        info_list: Option<&Vec<DexOptInfo>>,
        bytes: Option<u64>,
        max_term_width: usize,
    ) -> io::Result<()> {
        let min_width: usize = 40;

        let full_display_name = match app_label {
            Some(label) => format!("{} ({})", label, pkg.name),
            None => pkg.name.clone(),
        };

        let display_name: String = if full_display_name.width() > max_term_width {
            let mut truncated = String::new();
            let mut w = 0usize;
            for c in full_display_name.chars() {
                let cw = c.width().unwrap_or(0);
                if w + cw > max_term_width.saturating_sub(3) {
                    truncated.push_str("...");
                    break;
                }
                truncated.push(c);
                w += cw;
            }
            truncated
        } else {
            full_display_name
        };

        let content_width = display_name.width();
        let box_width = (content_width + 4).max(min_width).min(max_term_width);

        let border = "─".repeat(box_width);
        writeln!(stdout, "{}", format!("┌{}┐", border).cyan())?;

        let p_space = box_width.saturating_sub(content_width);
        let p_l = p_space / 2;
        let p_r = p_space - p_l;

        let inner_content = if display_name.ends_with("...") {
            display_name.bold().bright_white().to_string()
        } else {
            match app_label {
                Some(_) => {
                    let pkg_suffix = format!(" ({})", pkg.name);
                    if display_name.ends_with(&pkg_suffix) {
                        let label_part = &display_name[..display_name.len() - pkg_suffix.len()];
                        format!(
                            "{} ({})",
                            label_part.bold().cyan(),
                            pkg.name.bold().bright_white()
                        )
                    } else {
                        display_name.bold().bright_white().to_string()
                    }
                }
                None => display_name.bold().bright_white().to_string(),
            }
        };

        writeln!(
            stdout,
            "{}{}{}{}",
            "│".cyan(),
            " ".repeat(p_l),
            inner_content,
            format!("{}{}", " ".repeat(p_r), "│").cyan()
        )?;

        writeln!(stdout, "{}", format!("└{}┘", border).cyan())?;

        if let Some(bytes) = bytes {
            writeln!(stdout, "  artifacts: {}", format_bytes(bytes).bold())?;
        }

        if let Some(infos) = info_list {
            let max_prefix_len = infos
                .iter()
                .filter_map(|i| i.raw_line.find(':'))
                .max()
                .unwrap_or(0);

            for info in infos {
                let raw_line = if info.raw_line.width() > max_term_width {
                    let mut s = info.raw_line.chars().take(max_term_width - 3).collect::<String>();
                    s.push_str("...");
                    s
                } else {
                    info.raw_line.clone()
                };

                let formatted = if let Some(idx) = raw_line.find(':') {
                    let (prefix, rest) = raw_line.split_at(idx);
                    format!("{:width$}{}", prefix, rest, width = max_prefix_len)
                } else {
                    raw_line
                };
                writeln!(stdout, "  {}", Self::colorize_line(&formatted, &info.status))?;
            }
        } else {
            writeln!(stdout, "  {}", "(no info found)".italic().red())?;
        }
        writeln!(stdout)?;
        Ok(())
    }

    fn print_summary(
        total_apps: usize,
        stats: &BTreeMap<String, usize>,
        reasons: &BTreeMap<String, usize>,
        total_bytes: Option<u64>,
        app_type: AppType,
    ) {
        let width = 47;
        let b_blue = Color::BrightBlue;
        let b_yellow = Color::BrightYellow;

        println!("\n\n{}", format!("╔{}╗", "═".repeat(width)).color(b_blue));

        let title = "DEXOPT ANALYSIS SUMMARY";
        let p_s = (width - title.len()) / 2;
        let p_e = width - title.len() - p_s;
        println!(
            "{}{}{}{}",
            "║".color(b_blue),
            " ".repeat(p_s),
            title.bold().color(b_yellow),
            format!("{}{}", " ".repeat(p_e), "║").color(b_blue)
        );

        let mid = format!("╠{}╣", "═".repeat(width)).color(b_blue);
        println!("{}", mid);

        Self::add_summary_line("App Scope", &app_type.to_string(), Color::Cyan, Color::Magenta, width);
        Self::add_summary_line("Total Apps Checked", &total_apps.to_string(), Color::Cyan, Color::BrightGreen, width);
        if let Some(bytes) = total_bytes {
            Self::add_summary_line("Artifact Size", &format_bytes(bytes), Color::Cyan, Color::BrightGreen, width);
        }

        println!("{}", mid);
        let sub = "Profile Breakdown";
        let p_s = (width - sub.len()) / 2;
        let p_e = width - sub.len() - p_s;
        println!(
            "{}{}{}{}",
            "║".color(b_blue),
            " ".repeat(p_s),
            sub.dimmed().bold(),
            format!("{}{}", " ".repeat(p_e), "║").color(b_blue)
        );
        println!("{}", mid);

        if stats.is_empty() {
            let msg = "No profile data found.";
            let padding = " ".repeat(width.saturating_sub(2 + msg.len()));
            println!("{}  {}{}{}", "║".color(b_blue), msg, padding, "║".color(b_blue));
        } else {
            for (profile, count) in stats {
                let color = Self::get_status_color(profile);
                Self::add_summary_line(profile, &count.to_string(), Color::Cyan, color, width);
            }
        }
        if !reasons.is_empty() {
            println!("{}", mid);
            let sub = "Compile Reasons";
            let p_s = (width - sub.len()) / 2;
            let p_e = width - sub.len() - p_s;
            println!(
                "{}{}{}{}",
                "║".color(b_blue),
                " ".repeat(p_s),
                sub.dimmed().bold(),
                format!("{}{}", " ".repeat(p_e), "║").color(b_blue)
            );
            println!("{}", mid);
            for (reason, count) in reasons {
                Self::add_summary_line(reason, &count.to_string(), Color::Cyan, Self::get_reason_color(reason), width);
            }
        }
        println!("{}", format!("╚{}╝", "═".repeat(width)).color(b_blue));
    }

    fn add_summary_line(label: &str, value: &str, l_col: Color, v_col: Color, width: usize) {
        let l_part = format!("{:<22}", label).bold().color(l_col);
        let v_part = value.bold().color(v_col);
        let padding = " ".repeat(width.saturating_sub(5 + 22 + value.len()));
        println!(
            "{}  {} : {}{}{}",
            "║".color(Color::BrightBlue),
            l_part,
            v_part,
            padding,
            "║".color(Color::BrightBlue)
        );
    }
}

fn term_width() -> usize {
    terminal_size().map_or(120, |(Width(w), _)| (w as usize).saturating_sub(4))
}

fn check_root() -> Result<()> {
    if !nix::unistd::Uid::current().is_root() {
        anyhow::bail!("{}", "This tool requires root access (su).".red().bold());
    }
    Ok(())
}

/// Package names are limited to ASCII alphanumerics, '.', '_' and '-' so nothing
/// interpolated into `su -c "..."` can carry shell metacharacters.
fn is_shell_safe_target(target: &str) -> bool {
    !target.is_empty()
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn app_package_from_path(path: &Path) -> Option<String> {
    let parts: Vec<&str> = path
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .collect();
    for (index, part) in parts.iter().enumerate() {
        if *part != "data" {
            continue;
        }
        let package = match parts.get(index + 1).copied() {
            Some("data") => parts.get(index + 2).copied(),
            Some("user" | "user_de") => parts.get(index + 3).copied(),
            _ => None,
        };
        if let Some(package) = package.filter(|name| is_shell_safe_target(name)) {
            return Some(package.to_string());
        }
    }
    None
}

fn running_app_package() -> Option<String> {
    std::env::current_exe()
        .ok()
        .and_then(|path| app_package_from_path(&path))
        .or_else(|| {
            ["PREFIX", "HOME"]
                .iter()
                .filter_map(std::env::var_os)
                .map(|path| Path::new(&path).to_path_buf())
                .find_map(|path| app_package_from_path(&path))
        })
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|path| app_package_from_path(&path))
        })
}

fn ensure_safe_target(action: &str, target: &str) -> Result<()> {
    if !is_shell_safe_target(target) {
        anyhow::bail!(
            "Refusing to {} '{}': contains characters not valid in a package name",
            action,
            target
        );
    }
    Ok(())
}

/// The commands that optimize a package: clear its profiles (unless they are
/// kept), then compile. Shared by real runs and `--dry-run`; enforces the name
/// allowlist. 'speed-profile' compiles from the profile, so it is never cleared.
fn optimize_commands(
    target: &str,
    mode: CompileMode,
    keep_profiles: bool,
    sdk_level: Option<u32>,
) -> Result<Vec<String>> {
    ensure_safe_target("optimize", target)?;
    let mut cmds = Vec::new();
    if !keep_profiles && mode != CompileMode::SpeedProfile {
        let sdk_level = sdk_level.context("Android SDK level is required to clear app profiles")?;
        cmds.push(profile_clear_command(target, sdk_level)?);
    }
    cmds.push(format!("cmd package compile -m {} -f {}", mode.as_str(), target));
    Ok(cmds)
}

fn profile_clear_command(target: &str, sdk_level: u32) -> Result<String> {
    ensure_safe_target("clear profiles for", target)?;
    if sdk_level < MIN_ANDROID_SDK {
        anyhow::bail!(
            "Android API {} is unsupported; Android 11 (API {}) or later is required",
            sdk_level,
            MIN_ANDROID_SDK
        );
    }
    if sdk_level < ART_SERVICE_SDK {
        Ok(format!("cmd package compile --reset {}", target))
    } else {
        Ok(format!("pm art clear-app-profiles {}", target))
    }
}

fn compile_reset_succeeded(output: &str) -> bool {
    output.trim() == "Success" || output.contains("PERFORMED")
}

fn optimize_all_command(mode: Option<CompileMode>) -> Result<&'static str> {
    match mode {
        Some(CompileMode::SpeedProfile) => Ok("cmd package compile -m speed-profile -f -a"),
        Some(_) => anyhow::bail!("'-o all' supports only '--mode speed-profile'"),
        None => Ok("cmd package bg-dexopt-job"),
    }
}

fn reset_command(target: &str) -> Result<String> {
    ensure_safe_target("reset", target)?;
    if target == "all" {
        anyhow::bail!("--reset takes a single package name");
    }
    Ok(format!("cmd package compile --reset {}", target))
}

fn android_sdk_level() -> Result<u32> {
    let output = Command::new("su")
        .arg("-c")
        .arg("getprop ro.build.version.sdk")
        .output()
        .context("Failed to read Android SDK version")?;
    if !output.status.success() {
        anyhow::bail!("Failed to read Android SDK version");
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .context("Android SDK version is not a valid number")
}

/// Runs a command through `su -c`; `Ok(true)` on a zero exit status.
fn run_su(command: &str) -> Result<bool> {
    Ok(Command::new("su")
        .arg("-c")
        .arg(command)
        .status()
        .with_context(|| format!("Failed to run '{}'", command))?
        .success())
}

fn run_su_compile_reset(command: &str) -> Result<bool> {
    let output = Command::new("su")
        .arg("-c")
        .arg(command)
        .output()
        .with_context(|| format!("Failed to run '{}'", command))?;
    Ok(compile_reset_succeeded(&String::from_utf8_lossy(&output.stdout)))
}

/// Optimizes one package. `Ok(true)` if the compile succeeded, `Ok(false)` if it
/// ran and failed, `Err` if a command could not be spawned or the name was
/// rejected. A failed profile clear only warns.
fn optimize_package(
    target: &str,
    mode: CompileMode,
    keep_profiles: bool,
    profile_reset_sdk: Option<u32>,
) -> Result<bool> {
    let cmds = optimize_commands(target, mode, keep_profiles, profile_reset_sdk)?;
    let prefix = "[-]".cyan();
    let (compile, clear) = cmds.split_last().context("No commands to run")?;

    for cmd in clear {
        let cleared = if profile_reset_sdk.is_some_and(|sdk| sdk < ART_SERVICE_SDK) {
            run_su_compile_reset(cmd)?
        } else {
            run_su(cmd)?
        };
        if !cleared {
            eprintln!("{} Failed to clear app profiles for {}", prefix, target);
        }
    }

    let ok = run_su(compile)?;
    if !ok {
        eprintln!("{} Failed to compile {}", prefix, target);
    }
    Ok(ok)
}

/// Counts "before → after" status changes across the optimized packages.
fn transitions(names: &[&str], before: &Analyzer, after: &Analyzer) -> BTreeMap<String, usize> {
    let describe = |a: &Analyzer, name: &str| {
        let mut list = a.statuses(name);
        list.dedup();
        if list.is_empty() { "no info".to_string() } else { list.join("+") }
    };
    let mut counts = BTreeMap::new();
    for name in names {
        let key = format!("{} → {}", describe(before, name), describe(after, name));
        *counts.entry(key).or_insert(0) += 1;
    }
    counts
}

/// Handles `--snapshot` and `--diff`.
fn run_snapshot(args: &Args, packages: &[Package], analyzer: &Analyzer) -> Result<()> {
    let wanted = |name: &str| args.filter.as_ref().is_none_or(|f| name.contains(f));
    let current: States = packages
        .iter()
        .filter(|p| wanted(&p.name))
        .map(|p| (p.name.clone(), analyzer.statuses(&p.name)))
        .collect();
    let scope = args.r#type.to_string();

    if let Some(ref path) = args.snapshot {
        let count = current.len();
        Snapshot { scope, packages: current }.save(path)?;
        if args.json {
            println!("{}", json!({ "snapshot": path, "packages": count }));
        } else {
            println!("{} Saved {} package(s) to {}", "[-]".cyan(), count, path);
        }
        return Ok(());
    }

    let Some(ref path) = args.diff else {
        return Ok(());
    };
    let mut old = Snapshot::load(path)?;
    if old.scope != scope {
        anyhow::bail!(
            "Snapshot was taken with --type {}, but this run uses --type {}",
            old.scope.to_lowercase(),
            scope.to_lowercase()
        );
    }
    old.packages.retain(|name, _| wanted(name));
    let changes = snapshot::diff(&old.packages, &current);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&changes)?);
        return Ok(());
    }
    if changes.is_empty() {
        println!("{} No changes since the snapshot.", "[-]".cyan());
        return Ok(());
    }
    let show = |s: &Option<Vec<String>>, missing: &str| match s {
        None => missing.to_string(),
        Some(v) if v.is_empty() => "no info".to_string(),
        Some(v) => v.join(", "),
    };
    for c in &changes {
        println!(
            "{} : {} → {}",
            c.package.bright_white(),
            show(&c.before, "not in snapshot").dimmed(),
            show(&c.after, "removed").bold()
        );
    }
    println!("{} {} package(s) changed.", "[-]".cyan(), changes.len());
    Ok(())
}

/// True for "y" / "yes" (any case, surrounding whitespace ignored).
fn is_affirmative(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Asks a yes/no question on stdin; the default (empty input / EOF) is "no".
fn confirm(question: &str) -> io::Result<bool> {
    print!("{} [y/N] ", question);
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(is_affirmative(&line))
}

fn main() -> Result<()> {
    // Parsed before the root check so --help/--version don't require root.
    let mut args = Args::parse();
    if let Some(shell) = args.completions {
        clap_complete::generate(shell, &mut Args::command(), env!("CARGO_BIN_NAME"), &mut io::stdout());
        return Ok(());
    }
    let compiles = args.optimize.is_some() || args.optimize_missing;
    if args.dry_run && !compiles && args.reset.is_none() {
        anyhow::bail!("--dry-run only applies together with -o/--optimize, -m/--optimize-missing or --reset");
    }
    if (args.mode.is_some() || args.keep_profiles) && !compiles {
        anyhow::bail!("--mode and --keep-profiles only apply together with -o/--optimize or -m/--optimize-missing");
    }
    if args.optimize.as_deref() == Some("all") {
        optimize_all_command(args.mode)?;
        if args.keep_profiles && args.mode != Some(CompileMode::SpeedProfile) {
            anyhow::bail!("--keep-profiles with '-o all' requires '--mode speed-profile'");
        }
    }
    check_root()?;
    let mode = args.mode.unwrap_or(CompileMode::Speed);
    let needs_profile_clear = !args.keep_profiles
        && mode != CompileMode::SpeedProfile
        && (args
            .optimize
            .as_deref()
            .is_some_and(|target| target != "all")
            || args.optimize_missing);
    let profile_reset_sdk = if needs_profile_clear {
        let sdk_level = android_sdk_level()?;
        if sdk_level < MIN_ANDROID_SDK {
            anyhow::bail!(
                "Android API {} is unsupported; Android 11 (API {}) or later is required",
                sdk_level,
                MIN_ANDROID_SDK
            );
        }
        Some(sdk_level)
    } else {
        None
    };

    // After -o or --reset, show the resulting state of just the targeted package.
    let target = args.optimize.clone().or_else(|| args.reset.clone());
    let mut only_package = None;
    if let Some(target) = target {
        args.verbose = true;
        if target != "all" && args.filter.is_none() {
            only_package = Some(target);
        }
    }

    let prefix = "[-]".cyan();

    if let Some(ref target) = args.optimize {
        if args.dry_run {
            if target == "all" {
                let cmd = optimize_all_command(args.mode)?;
                println!("{} {} su -c \"{}\"", prefix, "Dry run, would run:".yellow().bold(), cmd);
            } else {
                let cmds =
                    optimize_commands(target, mode, args.keep_profiles, profile_reset_sdk)?;
                println!("{} {} {}", prefix, "Dry run, would optimize:".yellow().bold(), target);
                for cmd in &cmds {
                    println!("      su -c \"{}\"", cmd);
                }
            }
        } else {
            let msg = if target == "all" {
                if args.mode == Some(CompileMode::SpeedProfile) {
                    "Profile-guided compiling all apps...".bold()
                } else {
                    "Triggering background dexopt job...".bold()
                }
            } else {
                format!("Optimizing package: {}", target).bold()
            };
            println!("{} {}", prefix, msg);

            if target == "all" {
                let status = Command::new("su")
                    .arg("-c")
                    .arg(optimize_all_command(args.mode)?)
                    .status()
                    .with_context(|| "Failed to execute all-app optimization")?;
                if !status.success() {
                    eprintln!("{} Optimization command failed.", prefix);
                }
            } else {
                optimize_package(target, mode, args.keep_profiles, profile_reset_sdk)?;
            }
        }
    }

    if let Some(ref target) = args.reset {
        let cmd = reset_command(target)?;
        if args.dry_run {
            println!("{} {} su -c \"{}\"", prefix, "Dry run, would run:".yellow().bold(), cmd);
        } else {
            println!("{} {}", prefix, format!("Resetting package: {}", target).bold());
            if !run_su(&cmd)? {
                anyhow::bail!("Failed to reset {}", target);
            }
        }
    }

    let quiet = args.json;
    if !quiet {
        println!("{} {} ({}) ...", prefix, "Fetching package list".bold(), args.r#type);
    }
    let packages = Package::fetch_list(args.r#type)?;

    if !args.json {
        println!("{} Found {} packages.", prefix, packages.len().to_string().green().bold());
        println!("{} {}", prefix, "Fetching dexopt dump...".bold());
    }
    let dump = Analyzer::fetch_dump()?;
    let analyzer = Analyzer::new(&dump);

    if args.snapshot.is_some() || args.diff.is_some() {
        return run_snapshot(&args, &packages, &analyzer);
    }

    if args.optimize_missing {
        // Always user apps, regardless of --type.
        let user_packages_storage;
        let user_packages: &[Package] = if matches!(args.r#type, AppType::User) {
            &packages
        } else {
            user_packages_storage = Package::fetch_list(AppType::User)?;
            &user_packages_storage
        };

        let host_app_package = running_app_package();
        if let Some(host_app) = host_app_package
            .as_deref()
            .filter(|host| user_packages.iter().any(|pkg| pkg.name == *host))
        {
            println!(
                "{} Skipping the current app '{}' so compiling it doesn't close Dexter's host session.",
                prefix,
                host_app
            );
        }

        let candidates: Vec<&Package> = user_packages
            .iter()
            .filter(|pkg| args.filter.as_ref().is_none_or(|f| pkg.name.contains(f)))
            .filter(|pkg| analyzer.matches(&pkg.name, args.status.as_deref(), args.reason.as_deref()))
            .filter(|pkg| host_app_package.as_deref() != Some(pkg.name.as_str()))
            .filter(|pkg| !analyzer.is_compiled(&pkg.name, mode))
            .collect();

        if candidates.is_empty() {
            println!("{} {}", prefix, "No matching user apps need compiling — nothing to do.".green().bold());
            return Ok(());
        }

        let total = candidates.len();
        println!(
            "{} Found {} user app(s) not yet compiled to '{}' or better.",
            prefix,
            total.to_string().yellow().bold(),
            mode.as_str()
        );

        if args.dry_run {
            for pkg in &candidates {
                println!("  {} {}", "would optimize:".dimmed(), pkg.name.bright_white());
            }
            println!("{} {}", prefix, "Dry run: nothing was changed.".yellow().bold());
            return Ok(());
        }

        // Prompt only on a terminal so scripts and Magisk services are unaffected.
        if !args.yes && io::stdin().is_terminal() {
            let clears = profile_reset_sdk.is_some();
            let action = if clears { "Clear profiles and recompile" } else { "Recompile" };
            let question = format!("{} {} app(s) with '{}'?", action, total, mode.as_str());
            if !confirm(&question)? {
                println!("{} Aborted.", prefix);
                return Ok(());
            }
        }

        let started = Instant::now();
        let mut failed: Vec<(String, String)> = Vec::new();
        for (i, pkg) in candidates.iter().enumerate() {
            println!(
                "{} [{}/{}] Optimizing: {}",
                prefix,
                i + 1,
                total,
                pkg.name.bright_white().bold()
            );
            // One bad package must not abort the whole batch.
            match optimize_package(&pkg.name, mode, args.keep_profiles, profile_reset_sdk) {
                Ok(true) => {}
                Ok(false) => failed.push((pkg.name.clone(), "compile command failed".to_string())),
                Err(e) => {
                    eprintln!("{} {:#}", prefix, e);
                    failed.push((pkg.name.clone(), format!("{:#}", e)));
                }
            }
        }
        println!(
            "{} Optimized {}/{} app(s) in {:.1}s",
            prefix,
            (total - failed.len()).to_string().green().bold(),
            total,
            started.elapsed().as_secs_f32()
        );

        println!("{} {}", prefix, "Fetching updated dexopt dump...".bold());
        let updated_dump = Analyzer::fetch_dump()?;
        let updated_analyzer = Analyzer::new(&updated_dump);

        let max_term_width = term_width();
        let mut stdout = io::stdout();

        let display_data: Vec<(&Package, Option<String>, Option<&Vec<DexOptInfo>>)> = candidates
            .par_iter()
            .map(|pkg| (*pkg, pkg.get_label(), updated_analyzer.get_info(&pkg.name)))
            .collect();

        for (pkg, app_label, info_list) in display_data {
            UI::print_block_entry(&mut stdout, pkg, app_label.as_deref(), info_list, None, max_term_width)?;
        }

        let mut stats: BTreeMap<String, usize> = BTreeMap::new();
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for pkg in &candidates {
            tally(updated_analyzer.get_info(&pkg.name), &mut stats, &mut reasons);
        }
        UI::print_summary(total, &stats, &reasons, None, AppType::User);

        let names: Vec<&str> = candidates.iter().map(|p| p.name.as_str()).collect();
        println!("\n{}", "Before → After".bold().underline());
        for (change, count) in transitions(&names, &analyzer, &updated_analyzer) {
            println!("  {}: {} app(s)", change, count);
        }

        if !failed.is_empty() {
            eprintln!("\n{} {} app(s) failed to optimize:", "[!]".red().bold(), failed.len());
            for (name, why) in &failed {
                eprintln!("  - {}: {}", name, why);
            }
            anyhow::bail!("{} of {} app(s) failed to optimize", failed.len(), total);
        }

        return Ok(());
    }

    let with_size = args.size || args.sort == Some(SortKey::Size);
    // Sizes are shown in the same block layout as -v.
    let blocks = args.verbose || with_size;
    if !args.json && !blocks {
        UI::print_header();
    }

    let mut stdout = io::stdout();
    let mut stats: BTreeMap<String, usize> = BTreeMap::new();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut total_displayed = 0;
    let mut json_results = Vec::new();
    let max_term_width = term_width();

    let selected: Vec<&Package> = packages
        .iter()
        .filter(|pkg| only_package.as_ref().is_none_or(|t| &pkg.name == t))
        .filter(|pkg| args.filter.as_ref().is_none_or(|f| pkg.name.contains(f)))
        .filter(|pkg| analyzer.matches(&pkg.name, args.status.as_deref(), args.reason.as_deref()))
        .collect();

    let need_label = blocks || args.json;
    let mut display_data: Vec<(&Package, Option<String>, Option<u64>)> = selected
        .par_iter()
        .map(|pkg| {
            let label = if need_label { pkg.get_label() } else { None };
            let bytes = with_size.then(|| size::artifact_bytes(&pkg.path));
            (*pkg, label, bytes)
        })
        .collect();
    if args.sort == Some(SortKey::Size) {
        // Stable, so equal sizes stay in name order.
        display_data.sort_by_key(|d| std::cmp::Reverse(d.2));
    }

    for (pkg, app_label, bytes) in display_data {
        let info_list = analyzer.get_info(&pkg.name);
        total_displayed += 1;
        total_bytes += bytes.unwrap_or(0);

        tally(info_list, &mut stats, &mut reasons);

        if args.json {
            let mut entry = json!({
                "package": pkg.name,
                "label": app_label,
                "path": pkg.path,
                "dexopt_info": info_list
            });
            if let Some(bytes) = bytes {
                entry["artifact_bytes"] = json!(bytes);
            }
            json_results.push(entry);
        } else if blocks {
            UI::print_block_entry(&mut stdout, pkg, app_label.as_deref(), info_list, bytes, max_term_width)?;
        } else {
            let lines: Vec<String> = match info_list {
                Some(infos) => infos.iter().map(|i| UI::colorize_line(&i.raw_line, &i.status)).collect(),
                None => vec!["(no info found)".italic().red().to_string()],
            };
            for (i, line) in lines.iter().enumerate() {
                let name = if i == 0 { pkg.name.as_str() } else { "" };
                writeln!(stdout, "{} | {}", format!("{:<45}", name).bright_white(), line)?;
            }
            writeln!(stdout)?;
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&json_results)?);
    } else {
        UI::print_summary(total_displayed, &stats, &reasons, with_size.then_some(total_bytes), args.r#type);

        if blocks && !*AAPT_AVAILABLE {
            println!();
            eprintln!("{}", "Warning: 'aapt' is not installed. Some application labels might be missing.".yellow().bold());
            eprintln!("{}", "Install it via 'pkg install aapt' for the best experience.".yellow().bold());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyzer_parsing() {
        let sample_dump = r#"
[com.example.app]
  arm64: [status=speed-profile] [reason=bg-dexopt] [primary-abi]
[com.system.service]
  arm64: [status=verify] [reason=prebuilt]
"#;
        let analyzer = Analyzer::new(sample_dump);

        let info_app = analyzer.get_info("com.example.app").unwrap();
        assert_eq!(info_app.len(), 1);
        assert_eq!(info_app[0].status, "speed-profile");

        let info_sys = analyzer.get_info("com.system.service").unwrap();
        assert_eq!(info_sys.len(), 1);
        assert_eq!(info_sys[0].status, "verify");

        assert!(analyzer.get_info("non.existent").is_none());
    }

    #[test]
    fn test_label_heuristic_filters_class_names() {
        let too_long = "a".repeat(65);
        let cases: &[(&str, bool)] = &[
            ("com.example.SomeActivity", false),
            ("com.foo.bar", false),
            ("@0x1040001", false),
            ("https://www.facebook.com/.well-known/assetlinks.json", false),
            ("[{ \"include\": \"https://example.com\" }]", false),
            ("{ \"key\": \"value\" }", false),
            (too_long.as_str(), false),
            ("My Cool App", true),
            ("MyApp", true),
            ("Calculator", true),
            ("Facebook", true),
        ];

        for (label, should_keep) in cases {
            assert_eq!(
                Package::is_valid_label(label),
                *should_keep,
                "Failed for label: {:?}", label
            );
        }
    }

    #[test]
    fn test_is_compiled() {
        let dump = r#"
[com.example.partial]
  arm64: [status=verify] [reason=prebuilt]
  arm64: [status=speed] [reason=cmdline]
[com.example.everything]
  arm64: [status=everything] [reason=cmdline]
[com.example.verify]
  arm64: [status=verify] [reason=prebuilt]
"#;
        let a = Analyzer::new(dump);
        assert!(a.is_compiled("com.example.partial", CompileMode::Speed));
        assert!(a.is_compiled("com.example.everything", CompileMode::Speed));
        assert!(!a.is_compiled("com.example.partial", CompileMode::Everything));
        assert!(!a.is_compiled("com.example.verify", CompileMode::Speed));
        assert!(a.is_compiled("com.example.verify", CompileMode::Verify));
        assert!(!a.is_compiled("com.does.not.exist", CompileMode::Verify));
    }

    #[test]
    fn test_status_and_reason_filters_are_exact() {
        let a = Analyzer::new("[a.b]\n  arm64: [status=speed-profile] [reason=bg-dexopt]\n");
        assert!(!a.matches("a.b", Some("speed"), None));
        assert!(a.matches("a.b", Some("SPEED-PROFILE"), None));
        assert!(a.matches("a.b", None, Some("bg-dexopt")));
        assert!(!a.matches("a.b", Some("speed-profile"), Some("install")));
        assert!(a.matches("missing", None, None));
        assert!(!a.matches("missing", None, Some("install")));
    }

    #[test]
    fn test_tally_counts_each_package_once() {
        let a = Analyzer::new(
            "[a.b]\n  arm64: [status=speed-profile] [reason=cmdline]\n  arm64: [status=speed] [reason=install]\n[c.d]\n",
        );
        let (mut stats, mut reasons) = (BTreeMap::new(), BTreeMap::new());
        for name in ["a.b", "c.d"] {
            tally(a.get_info(name), &mut stats, &mut reasons);
        }
        assert_eq!(stats, BTreeMap::from([("speed-profile".to_string(), 1), (NO_INFO.to_string(), 1)]));
        assert_eq!(reasons, BTreeMap::from([("cmdline".to_string(), 1)]));
    }

    #[test]
    fn test_transitions() {
        let before = Analyzer::new("[a.b]\n  arm64: [status=verify]\n");
        let after = Analyzer::new("[a.b]\n  arm64: [status=speed]\n");
        let counts = transitions(&["a.b", "c.d"], &before, &after);
        assert_eq!(counts["verify → speed"], 1);
        assert_eq!(counts["no info → no info"], 1);
    }

    #[test]
    fn test_optimize_commands_are_built_for_safe_names() {
        assert_eq!(
            optimize_commands("com.example.app", CompileMode::Speed, false, Some(34)).unwrap(),
            [
                "pm art clear-app-profiles com.example.app",
                "cmd package compile -m speed -f com.example.app"
            ]
        );
        assert_eq!(
            optimize_commands("com.example.app", CompileMode::Speed, false, Some(33)).unwrap(),
            [
                "cmd package compile --reset com.example.app",
                "cmd package compile -m speed -f com.example.app"
            ]
        );
        assert_eq!(
            optimize_commands(
                "com.foo_bar-baz.App2",
                CompileMode::SpeedProfile,
                false,
                None
            )
            .unwrap(),
            ["cmd package compile -m speed-profile -f com.foo_bar-baz.App2"]
        );
        assert_eq!(
            optimize_commands("a.b", CompileMode::Everything, true, None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(reset_command("a.b").unwrap(), "cmd package compile --reset a.b");
    }

    #[test]
    fn test_profile_clear_command_matches_android_api() {
        assert!(profile_clear_command("a.b", 29).is_err());
        for sdk_level in 30..34 {
            assert_eq!(
                profile_clear_command("a.b", sdk_level).unwrap(),
                "cmd package compile --reset a.b"
            );
        }
        for sdk_level in [34, 35, 36, 37, 38] {
            assert_eq!(
                profile_clear_command("a.b", sdk_level).unwrap(),
                "pm art clear-app-profiles a.b"
            );
        }
        assert!(profile_clear_command("a;id", 33).is_err());
        assert!(compile_reset_succeeded("Success\n"));
        assert!(compile_reset_succeeded("PERFORMED"));
        assert!(!compile_reset_succeeded("Failure"));
    }

    #[test]
    fn test_optimize_all_command() {
        assert_eq!(
            optimize_all_command(Some(CompileMode::SpeedProfile)).unwrap(),
            "cmd package compile -m speed-profile -f -a"
        );
        assert_eq!(
            optimize_all_command(None).unwrap(),
            "cmd package bg-dexopt-job"
        );
        assert!(optimize_all_command(Some(CompileMode::Verify)).is_err());
        assert!(optimize_all_command(Some(CompileMode::Speed)).is_err());
        assert!(optimize_all_command(Some(CompileMode::Everything)).is_err());
    }

    #[test]
    fn test_commands_reject_shell_metacharacters() {
        for bad in [
            "", "a b", "a;reboot", "a$(id)", "a`id`", "a&&b", "a|b", "a\nb", "a'b", "a\"b",
        ] {
            assert!(
                optimize_commands(bad, CompileMode::Speed, false, Some(34)).is_err(),
                "should reject {:?}",
                bad
            );
            assert!(reset_command(bad).is_err(), "should reject {:?}", bad);
        }
        assert!(reset_command("all").is_err());
    }

    #[test]
    fn test_app_package_is_detected_from_android_private_paths() {
        for (path, package) in [
            ("/data/data/com.termux/files/usr/bin/dexter", "com.termux"),
            ("/data/user/0/com.termux/files/home/dexter", "com.termux"),
            (
                "/data/user_de/10/com.example.host/files/usr/bin/dexter",
                "com.example.host",
            ),
        ] {
            assert_eq!(
                app_package_from_path(Path::new(path)).as_deref(),
                Some(package)
            );
        }
        assert_eq!(
            app_package_from_path(Path::new("/data/local/tmp/dexter")),
            None
        );
        assert_eq!(
            app_package_from_path(Path::new("/storage/emulated/0/dexter")),
            None
        );
    }

    #[test]
    fn test_is_affirmative() {
        for yes in ["y", "Y", "yes", "YES", " Yes \n", "y\r\n"] {
            assert!(is_affirmative(yes), "should accept {:?}", yes);
        }
        for no in ["", "\n", "n", "no", "yep", "ye", "yes please", "0"] {
            assert!(!is_affirmative(no), "should reject {:?}", no);
        }
    }

    #[test]
    fn test_new_flags_parse() {
        assert!(Args::try_parse_from(["dexter", "-m", "-n", "-y"]).is_ok());
        let a = Args::try_parse_from(["dexter", "-o", "com.example.app", "--dry-run"]).unwrap();
        assert!(a.dry_run && !a.yes);
        assert!(Args::try_parse_from(["dexter", "-m", "--mode", "speed-profile", "-f", "x"]).is_ok());
        assert!(Args::try_parse_from(["dexter", "--reset", "a.b", "-o", "a.b"]).is_err());
        assert!(Args::try_parse_from(["dexter", "--diff", "f", "-s", "speed"]).is_err());
        Args::command().debug_assert();
    }
}
