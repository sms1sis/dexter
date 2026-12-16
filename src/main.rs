use apk_info::Apk;
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use colored::*;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};
use serde::Serialize;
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

    /// Filter by specific dexopt status (e.g., 'speed', 'verify', 'error')
    #[arg(short, long)]
    status: Option<String>,

    /// Type of applications to analyze
    #[arg(short, long, value_enum, default_value_t = AppType::User)]
    r#type: AppType,

    /// Show detailed information for each package
    #[arg(short, long)]
    verbose: bool,

    /// Output results as JSON
    #[arg(short, long)]
    json: bool,

    /// Optimize application(s). Use 'all' for background dexopt job, or specify a package name.
    #[arg(short = 'o', long = "optimize")]
    optimize: Option<String>,

    /// Optimize all user apps that have no split part with 'speed' or 'speed-profile' status.
    /// Runs `dexter -o <package>` for each qualifying app.
    #[arg(short = 'm', long = "optimize-missing")]
    optimize_missing: bool,

    /// Show what -o / -m would do without changing anything on the device.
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
}

struct Analyzer {
    results: HashMap<String, Vec<DexOptInfo>>,
}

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
                    });
                }
            }
        }

        Analyzer { results }
    }

    fn get_info(&self, pkg_name: &str) -> Option<&Vec<DexOptInfo>> {
        self.results.get(pkg_name)
    }

    /// Returns true if any split part of this package already has 'speed' or 'speed-profile'.
    fn has_speed_status(&self, pkg_name: &str) -> bool {
        self.results
            .get(pkg_name)
            .map(|infos| infos.iter().any(|i| i.status == "speed" || i.status == "speed-profile"))
            .unwrap_or(false)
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

    fn print_summary(total_apps: usize, stats: &BTreeMap<String, usize>, app_type: AppType) {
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

/// The commands that optimize a package: clear its profiles, then compile to
/// 'speed'. Shared by real runs and `--dry-run`; enforces the name allowlist.
fn optimize_commands(target: &str) -> Result<[String; 2]> {
    if !is_shell_safe_target(target) {
        anyhow::bail!(
            "Refusing to optimize '{}': contains characters not valid in a package name",
            target
        );
    }
    Ok([
        format!("pm art clear-app-profiles {}", target),
        format!("cmd package compile -m speed -f {}", target),
    ])
}

/// Clears profiles and force-compiles one package. `Ok(true)` if the compile
/// succeeded, `Ok(false)` if it ran and failed, `Err` if a command could not be
/// spawned or the name was rejected. A failed profile clear only warns.
fn optimize_package(target: &str) -> Result<bool> {
    let [cmd_clear, cmd_compile] = optimize_commands(target)?;
    let prefix = "[-]".cyan();

    let status1 = Command::new("su")
        .arg("-c")
        .arg(&cmd_clear)
        .status()
        .with_context(|| format!("Failed to clear app profiles for {}", target))?;
    if !status1.success() {
        eprintln!("{} Failed to clear app profiles for {}", prefix, target);
    }

    let status2 = Command::new("su")
        .arg("-c")
        .arg(&cmd_compile)
        .status()
        .with_context(|| format!("Failed to compile {}", target))?;
    if !status2.success() {
        eprintln!("{} Failed to compile {}", prefix, target);
    }

    Ok(status2.success())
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
    if args.dry_run && args.optimize.is_none() && !args.optimize_missing {
        anyhow::bail!("--dry-run only applies together with -o/--optimize or -m/--optimize-missing");
    }
    check_root()?;

    if let Some(ref target) = args.optimize {
        args.verbose = true;
        if target != "all" && args.filter.is_none() {
            args.filter = Some(target.clone());
        }
    }

    let prefix = "[-]".cyan();

    if let Some(ref target) = args.optimize {
        if args.dry_run {
            if target == "all" {
                println!("{} {} su -c \"cmd package bg-dexopt-job\"", prefix, "Dry run, would run:".yellow().bold());
            } else {
                let cmds = optimize_commands(target)?;
                println!("{} {} {}", prefix, "Dry run, would optimize:".yellow().bold(), target);
                for cmd in &cmds {
                    println!("      su -c \"{}\"", cmd);
                }
            }
        } else {
            let msg = if target == "all" {
                "Triggering background dexopt job...".bold()
            } else {
                format!("Optimizing package: {}", target).bold()
            };
            println!("{} {}", prefix, msg);

            if target == "all" {
                let status = Command::new("su")
                    .arg("-c")
                    .arg("cmd package bg-dexopt-job")
                    .status()
                    .with_context(|| "Failed to execute background optimization")?;
                if !status.success() {
                    eprintln!("{} Optimization command failed.", prefix);
                }
            } else {
                optimize_package(target)?;
            }
        }
    }

    if !args.json {
        println!("{} {} ({}) ...", prefix, "Fetching package list".bold(), args.r#type);
    }
    let packages = Package::fetch_list(args.r#type)?;

    if !args.json {
        println!("{} Found {} packages.", prefix, packages.len().to_string().green().bold());
        println!("{} {}", prefix, "Fetching dexopt dump...".bold());
    }
    let dump = Analyzer::fetch_dump()?;
    let analyzer = Analyzer::new(&dump);

    if args.optimize_missing {
        // Always user apps, regardless of --type.
        let user_packages_storage;
        let user_packages: &[Package] = if matches!(args.r#type, AppType::User) {
            &packages
        } else {
            user_packages_storage = Package::fetch_list(AppType::User)?;
            &user_packages_storage
        };

        let candidates: Vec<&Package> = user_packages
            .iter()
            .filter(|pkg| !analyzer.has_speed_status(&pkg.name))
            .collect();

        if candidates.is_empty() {
            println!("{} {}", prefix, "All user apps already have speed/speed-profile — nothing to do.".green().bold());
            return Ok(());
        }

        let total = candidates.len();
        println!(
            "{} Found {} user app(s) without speed/speed-profile.",
            prefix,
            total.to_string().yellow().bold()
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
            let question = format!("Clear profiles and recompile {} app(s) with 'speed'?", total);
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
            match optimize_package(&pkg.name) {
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
            UI::print_block_entry(&mut stdout, pkg, app_label.as_deref(), info_list, max_term_width)?;
        }

        let mut stats: BTreeMap<String, usize> = BTreeMap::new();
        for pkg in &candidates {
            if let Some(infos) = updated_analyzer.get_info(&pkg.name) {
                for info in infos {
                    *stats.entry(info.status.clone()).or_insert(0) += 1;
                }
            }
        }
        UI::print_summary(total, &stats, AppType::User);

        if !failed.is_empty() {
            eprintln!("\n{} {} app(s) failed to optimize:", "[!]".red().bold(), failed.len());
            for (name, why) in &failed {
                eprintln!("  - {}: {}", name, why);
            }
            anyhow::bail!("{} of {} app(s) failed to optimize", failed.len(), total);
        }

        return Ok(());
    }

    if !args.json && !args.verbose {
        UI::print_header();
    }

    let mut stdout = io::stdout();
    let mut stats: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_displayed = 0;
    let mut json_results = Vec::new();
    let max_term_width = term_width();

    let name_filtered: Vec<&Package> = packages
        .iter()
        .filter(|pkg| args.filter.as_ref().is_none_or(|f| pkg.name.contains(f)))
        .collect();

    let status_filtered: Vec<(&Package, Option<&Vec<DexOptInfo>>)> = name_filtered
        .iter()
        .filter_map(|pkg| {
            let info_list = analyzer.get_info(&pkg.name);
            if let Some(ref status_filter) = args.status {
                let infos = info_list?;
                if !infos.iter().any(|i| i.status.contains(status_filter)) {
                    return None;
                }
                Some((*pkg, Some(infos)))
            } else {
                Some((*pkg, info_list))
            }
        })
        .collect();

    let display_data: Vec<(&Package, Option<String>, Option<&Vec<DexOptInfo>>)> =
        if args.verbose || args.json {
            status_filtered
                .par_iter()
                .map(|(pkg, info_list)| (*pkg, pkg.get_label(), *info_list))
                .collect()
        } else {
            status_filtered
                .iter()
                .map(|(pkg, info_list)| (*pkg, None, *info_list))
                .collect()
        };

    for (pkg, app_label, info_list) in display_data {
        total_displayed += 1;

        if let Some(infos) = info_list {
            for info in infos {
                *stats.entry(info.status.clone()).or_insert(0) += 1;
            }
        }

        if args.json {
            json_results.push(json!({
                "package": pkg.name,
                "label": app_label,
                "path": pkg.path,
                "dexopt_info": info_list
            }));
        } else if args.verbose {
            UI::print_block_entry(&mut stdout, pkg, app_label.as_deref(), info_list, max_term_width)?;
        } else if let Some(infos) = info_list {
            for (i, info) in infos.iter().enumerate() {
                let colored_raw = UI::colorize_line(&info.raw_line, &info.status);
                if i == 0 {
                    writeln!(stdout, "{} | {}", format!("{:<45}", pkg.name).bright_white(), colored_raw)?;
                } else {
                    writeln!(stdout, "{:<45} | {}", "", colored_raw)?;
                }
            }
            writeln!(stdout)?;
        } else {
            writeln!(
                stdout,
                "{} | {}",
                format!("{:<45}", pkg.name).bright_white(),
                "(no info found)".italic().red()
            )?;
            writeln!(stdout)?;
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&json_results)?);
    } else {
        UI::print_summary(total_displayed, &stats, args.r#type);

        if args.verbose && !*AAPT_AVAILABLE {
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
    fn test_has_speed_status() {
        let dump = r#"
[com.example.optimized]
  arm64: [status=speed-profile] [reason=bg-dexopt] [primary-abi]
[com.example.partially.optimized]
  arm64: [status=verify] [reason=prebuilt]
  arm64: [status=speed] [reason=cmdline]
[com.example.unoptimized]
  arm64: [status=verify] [reason=prebuilt]
[com.example.no.info]
"#;
        let analyzer = Analyzer::new(dump);

        assert!(analyzer.has_speed_status("com.example.optimized"));

        assert!(analyzer.has_speed_status("com.example.partially.optimized"));

        assert!(!analyzer.has_speed_status("com.example.unoptimized"));

        assert!(!analyzer.has_speed_status("com.example.no.info"));

        assert!(!analyzer.has_speed_status("com.does.not.exist"));
    }

    #[test]
    fn test_optimize_commands_are_built_for_safe_names() {
        let [clear, compile] = optimize_commands("com.example.app").unwrap();
        assert_eq!(clear, "pm art clear-app-profiles com.example.app");
        assert_eq!(compile, "cmd package compile -m speed -f com.example.app");
        assert!(optimize_commands("com.foo_bar-baz.App2").is_ok());
    }

    #[test]
    fn test_optimize_commands_reject_shell_metacharacters() {
        for bad in ["", "a b", "a;reboot", "a$(id)", "a`id`", "a&&b", "a|b", "a\nb", "a'b", "a\"b"] {
            assert!(optimize_commands(bad).is_err(), "should reject {:?}", bad);
        }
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
    }
}
