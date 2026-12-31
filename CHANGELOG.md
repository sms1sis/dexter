# Changelog

## [0.6.4] - 2026-12-31

### 🐛 Bug Fixes
* **Termux Batch Optimization:** `-m` skips the app hosting Dexter when detected, preventing the running Termux session from being terminated.

## [0.6.1] - 2026-12-29

### 🛠 Improvements
* **Size Layout:** `--size` and `--sort size` now use the same boxed layout as `-v`, with app labels and an `artifacts:` line.
* **Reason Colors:** Compile reason counts in the summary are colored by reason.

### 🐛 Bug Fixes
* **Summary Totals:** The breakdown and compile reasons now count each package once, by its base APK, instead of once per split APK and ABI. Packages without a status are listed as `no dexopt info`, so the breakdown adds up to the total.

---

## [0.6.0] - 2026-12-29

### ✨ Features
* **Compile Mode:** `--mode verify|speed-profile|speed|everything` for `-o` and `-m` (default `speed`). `--keep-profiles` skips clearing profiles; `speed-profile` always keeps them.
* **All-App Profile Compilation:** `-o all --mode speed-profile` directly compiles all installed apps using their profiles; bare `-o all` still triggers the background dexopt job.
* **Android 11–18 Compatibility:** Use `cmd package compile --reset` on API 30–33 and ART Service profile clearing on API 34 and later. Android builds now target API 30 as their minimum.
* **Batch Optimization Safety:** `-m` skips the app hosting Dexter (such as Termux) when detected, preventing the running session from being terminated.
* **Reset:** `--reset <package>` removes an app's compiled code. Works with `--dry-run`.
* **Compile Reasons:** New `--reason` filter, a summary breakdown, and a `reason` field in JSON output.
* **Artifact Sizes:** `--size` shows oat/vdex/art disk usage (`artifact_bytes` in JSON); `--sort size` lists the largest first.
* **Snapshot / Diff:** `--snapshot <file>` saves the state; `--diff <file>` lists changed, added and removed packages.
* **Before → After:** `-m` ends with a count of each status change.
* **Shell Completions:** `--completions <shell>`.

### 🐛 Bug Fixes
* **`-m` Ignored Filters:** `-f` and `-s` were ignored, so `-m -f <name>` recompiled every unoptimized user app.
* **`-m` Downgraded `everything` Apps:** Apps compiled with `everything` were recompiled to `speed`.
* **`-o <package>` Output:** Now lists only that package, not others whose names contain it.

### ⚠️ Behavior Changes
* `-s` now matches the status exactly (case-insensitive): `-s speed` no longer includes `speed-profile`.

---

## [0.5.0] - 2026-12-16

### ✨ Features
* **Dry Run:** New `-n` / `--dry-run` flag for `-o` and `-m`. Prints exactly which `su -c` commands (or which apps) would be touched and changes nothing on the device. Using it without `-o`/`-m` is a usage error and does not need root.
* **Confirmation Before Batch Optimize:** `-m` now asks `[y/N]` before clearing profiles and recompiling apps. The prompt only appears on an interactive terminal, so scripts and Magisk services behave exactly as before. New `-y` / `--yes` skips it.
* **Batch Progress:** `-m` shows `[i/N]` progress per app and the total elapsed time.

### 🛠 Improvements
* **Batch Keeps Going On Failure:** One failing app no longer aborts the whole `-m` run. Failures are collected, reported at the end, and the process exits non-zero (`1 of N app(s) failed to optimize`). Exit code behavior of a single `-o <package>` is unchanged.
* **Single Source For Optimize Commands:** `optimize_commands()` builds the clear-profiles and compile commands and enforces the shell-safety allowlist; real runs and `--dry-run` share it.

### 🐛 Bug Fixes
* **Test Suite Compiled Again:** `test_label_heuristic_filters_class_names` did not compile (temporary dropped while borrowed), which broke `cargo test` entirely.

### 🧪 Tests
* Added tests for command building, shell-metacharacter rejection, the yes/no parser and the new CLI flags.

### 📦 Dependencies / Build
* Updated `nix` to 0.32.
* Removed the leftover `OPENSSL_NO_VENDOR` build config and OpenSSL install step; the dependency tree no longer contains OpenSSL.
* Added a manually triggered GitHub release workflow (aarch64 Android).

---

## [0.4.3] - 2026-08-17

### 🔒 Security
* **Command Injection Hardening:** Package/target names passed via `-o`/`-m` are now validated against a strict allowlist (ASCII alphanumerics, `.`, `_`, `-`) before being interpolated into a `su -c` shell command, closing a shell-injection vector.

### 🐛 Bug Fixes
* **`--help`/`--version` Under Root:** The root-privilege check now runs *after* argument parsing, so `--help` and `--version` no longer require root to print.
* **Multi-byte App Labels:** The label-length heuristic now counts characters instead of bytes, so labels containing CJK, emoji, or accented characters are no longer incorrectly rejected as "too long".
* **`aapt` Detection Reliability:** `aapt` availability is now probed by invoking it directly instead of via `which`, avoiding a mismatch between detection and actual invocation under `su`/`sudo` shells where `PATH` can differ.

### 🚀 Performance
* **Restored `aapt`-First Label Resolution:** A newer `apk-info-zip` release now performs full signature/certificate parsing per APK, making native-first label resolution significantly slower in practice. `aapt` is back to being tried first when available (checked once, cached), with native `apk-info` parsing as the fallback — total analysis time reduced from ~10.8s back to ~1.9s in verbose mode on the reference benchmark.
* **Release Profile Tuning:** Enabled `lto`, `codegen-units = 1`, and `strip` for a smaller, faster release binary.

### 🛠 Improvements
* **Deduplicated Optimization Logic:** The clear-profiles + compile sequence used by both `-o` and `-m` is now a single shared `optimize_package()` helper.
* **Consistent Error Handling:** Root-check failure now returns a proper `Result` instead of calling `process::exit` directly, matching the rest of the codebase.
* **Dependency Cleanup:** Replaced `once_cell::sync::Lazy` with `std::sync::LazyLock`, dropping the `once_cell` direct dependency.
* **Regex Cleanup:** Removed a vestigial `filter=` alternation that never matched real `dumpsys` output; the status-extraction regex was renamed for clarity.

---

## [0.4.2] - 2026-05-30

### ✨ Features
* **Optimize Missing Flag:** Added `-m` / `--optimize-missing` flag to batch-compile all user apps that lack `speed` or `speed-profile` dexopt status.
    * Automatically skips any package where at least one split part already has `speed` or `speed-profile`.
    * Re-fetches the dexopt dump after compilation and displays verbose block entries with updated statuses.
    * Shows the full summary box on completion.

### 🚀 Performance
* **Single Regex Pass:** Removed redundant `STATUS_RE` gate; `FILTER_EXTRACT_RE` now serves as both the line filter and status extractor in one pass.
* **Cached Terminal Width:** `terminal_size()` is now resolved once before the display loop instead of on every package in verbose mode.
* **Zero-Alloc Char Width:** Replaced per-character `String` allocation in the Unicode truncation path with `UnicodeWidthChar`, eliminating heap allocations in the hot loop.

---

## [0.3.1] - 2026-01-29

### 🛠 Improvements
* **Optimization Workflow:** 
    * Automatically enables verbose output (`-v`) after optimization for a cleaner and more detailed status view.
    * Automatically filters the results to the targeted package when optimizing a specific app, eliminating noise from other packages.

## [0.3.0] - 2026-01-29

### ✨ Features
* **Optimization Flag:** Added `-o` / `--optimize` flag to trigger app-specific or system-wide dexopt.
    * Use `-o <package_name>` to clear profiles and force compile a specific app.
    * Use `-o all` to trigger the system background dexopt job (`bg-dexopt-job`).
* **Root Enforcement:** Improved root access validation for administrative commands.

### 🛠 Improvements
* **CLI Options:** Updated help menus and argument parsing to include optimization targets.
* **Version Bump:** Formalized v0.3.0 release.

---

## [0.2.0] - 2026-01-18

### 🚀 Performance
* **Native Parsing:** Replaced `aapt` subprocess calls with native Rust APK parsing using `apk-info`.
* **Speedup:** Analysis with labels (verbose mode) is now **~3x faster**.
* **Parallelism:** Parsing is fully parallelized across all available cores.

### ✨ Features
* **Robust Label Extraction:** Can now extract labels for apps where `aapt` failed or returned missing data.
* **Dependency Removal:** The tool no longer requires `aapt` to be installed. It is now self-contained.

### 🛠 Bug Fixes
* **Missing Labels:** Fixed an issue where some system apps showed no name due to `aapt` limitations.

### 🎨 Styling
* **Cyan Highlights:** Application names are highlighted for better visibility.
* **Dynamic Summary:** Summary box adjusts colors based on status.
