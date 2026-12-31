# Dexter

An advanced, high-performance Android DexOpt status analyzer written in Rust. This tool replaces slow shell scripts by efficiently parsing global package status from `dumpsys` and correlating it with installed apps.

## Features

- **Blazing Fast**: Captures global state in a single pass instead of per-package lookups.
- **Robust Label Resolution**: Uses a hybrid approach (`aapt` first, native APK parsing as the fallback) to correctly identify app names, even for split APKs.
- **Visuals**: Unicode-aware, perfectly aligned boxes that respect your terminal width.
- **Advanced Filtering**: Filter by package name or **DexOpt Status** (e.g., find all `error` or `run-from-apk` apps).
- **App Optimization**: Force optimize specific apps, batch-optimize all unoptimized user apps, or trigger a system-wide background dexopt job, with a choice of compile mode.
- **Reset**: Remove an app's compiled code to reclaim storage.
- **Artifact Sizes**: See how much space each app's oat/vdex/art files use.
- **Snapshots**: Save the dexopt state and compare against it later, e.g. after an OTA update.
- **Shell Completions**: For bash, zsh, fish and others.
- **JSON Output**: Export structured data for automation and scripts.
- **Root Check**: Built-in validation to ensure proper privileges.

## Requirements

- **Termux** or a Linux environment on Android.
- **Android 11 (API 30) or newer** for the prebuilt Android binary, which is built with Android NDK API 30 as its minimum.
- **Root access** (`su` or `tsu`) is required.
- **aapt** (Android Asset Packaging Tool) is recommended for best results (fetching labels for system apps), but the tool works without it.
- **Rust/Cargo** (for building from source).

## Installation

1. **Install Dependencies** (Termux):
   ```bash
   pkg install rust
   # Optional but recommended:
   pkg install aapt
   ```

2. **Build from Source**:
   ```bash
   git clone https://github.com/sms1sis/dexter.git
   cd dexter
   cargo build --release
   ```

The binary will be available at `target/release/dexter-rs`.

Prebuilt `aarch64` Android binaries, when published, are on the [Releases page](https://github.com/sms1sis/dexter/releases).

## Usage

Run the tool with root privileges:

```bash
# Analyze user apps (default)
sudo ./target/release/dexter-rs

# Analyze system apps
sudo ./target/release/dexter-rs -t system

# Show verbose details for each package
sudo ./target/release/dexter-rs -v

# Filter by name
sudo ./target/release/dexter-rs -f google

# Filter by dexopt status (exact match) or compilation reason
sudo ./target/release/dexter-rs -s run-from-apk
sudo ./target/release/dexter-rs --reason install

# Show artifact sizes, largest first (same layout as -v)
sudo ./target/release/dexter-rs --sort size

# Output as JSON (useful for scripts)
sudo ./target/release/dexter-rs -j

# Optimize a specific package (clears profiles then compiles to 'speed')
sudo ./target/release/dexter-rs -o com.example.app

# Compile from the app's profile instead (profiles are kept)
sudo ./target/release/dexter-rs -o com.example.app --mode speed-profile

# Remove compiled code to reclaim storage
sudo ./target/release/dexter-rs --reset com.example.app

# Trigger system background dexopt job
sudo ./target/release/dexter-rs -o all

# Compile all installed apps using their profiles
sudo ./target/release/dexter-rs -o all --mode speed-profile

# Batch-optimize all user apps not yet compiled to the target mode or better.
# Honors -f, -s and --reason
# (asks for confirmation on an interactive terminal; add -y to skip)
sudo ./target/release/dexter-rs -m

# Preview what -o / -m would do without changing anything
sudo ./target/release/dexter-rs -m --dry-run
sudo ./target/release/dexter-rs -o com.example.app -n

# Save the state, then see what changed
sudo ./target/release/dexter-rs --snapshot before.json
sudo ./target/release/dexter-rs --diff before.json

# Install shell completions (bash example; does not need root)
./target/release/dexter-rs --completions bash > ~/.local/share/bash-completion/completions/dexter-rs
```

### Options

```text
Usage: dexter-rs [OPTIONS]

Options:
  -f, --filter <FILTER>      Filter packages by name (substring match)
  -s, --status <STATUS>      Filter by exact dexopt status (e.g., 'speed', 'verify', 'error')
      --reason <REASON>      Filter by compilation reason (e.g., 'bg-dexopt', 'install', 'cmdline')
  -t, --type <TYPE>          Type of applications to analyze [default: user] [possible values: user, system, all]
  -v, --verbose              Show detailed information for each package
  -j, --json                 Output results as JSON
  -o, --optimize <OPTIMIZE>  Optimize application(s). Use 'all' for background dexopt job (or --mode speed-profile for all apps), or specify a package name
  -m, --optimize-missing     Optimize all user apps that have no split part compiled to the target mode or better. Honors -f, -s and --reason
      --reset <PACKAGE>      Remove a package's compiled code to reclaim storage
      --mode <MODE>          Compile mode for -o and -m [default: speed] [possible values: verify, speed-profile, speed, everything]; with '-o all', only speed-profile is supported
      --keep-profiles        Keep app profiles instead of clearing them before compiling (implied by --mode speed-profile)
      --size                 Show the disk space used by each app's oat/vdex/art files (uses the -v layout)
      --sort <SORT>          Sort order; 'size' lists the largest first and implies --size [possible values: name, size]
      --snapshot <FILE>      Save the current dexopt state to a file
      --diff <FILE>          Compare the current dexopt state with a saved snapshot
      --completions <SHELL>  Print a shell completion script and exit [possible values: bash, elvish, fish, powershell, zsh]
  -n, --dry-run              Show what -o / -m / --reset would do without changing anything on the device
  -y, --yes                  Skip the confirmation prompt shown before -m batch-optimizes apps
  -h, --help                 Print help
  -V, --version              Print version
```

### Compile Modes

Used with `-o` and `-m` through `--mode`.

`-o all --mode speed-profile` compiles all installed apps using their profiles. Unlike bare `-o all`, which triggers the system background dexopt job, this runs a direct all-packages compile. Other compile modes are not supported with `-o all`.

| Mode | What it compiles | Profiles |
|---|---|---|
| `speed` (default) | All code | Profiles reset first unless `--keep-profiles` is given |
| `speed-profile` | Code listed in the app's profile | Always kept |
| `verify` | Nothing, bytecode is only verified | Profiles reset first unless `--keep-profiles` is given |
| `everything` | Everything that can be compiled | Profiles reset first unless `--keep-profiles` is given |

For compile modes other than `speed-profile`, unless `--keep-profiles` is set, Dexter selects the profile reset command by Android version:

| Android version | API level | Profile reset command |
|---|---:|---|
| Android 11 | 30 | `cmd package compile --reset <package>` |
| Android 12 | 31–32 | `cmd package compile --reset <package>` |
| Android 13 | 33 | `cmd package compile --reset <package>` |
| Android 14 | 34 | `pm art clear-app-profiles <package>` |
| Android 15 | 35 | `pm art clear-app-profiles <package>` |
| Android 16 | 36 | `pm art clear-app-profiles <package>` |
| Android 17 | 37 | `pm art clear-app-profiles <package>` |
| Android 18 | 38 | `pm art clear-app-profiles <package>` |

`--keep-profiles` and `speed-profile` skip the reset command.

`-m` skips apps that already meet the target. For `speed` and `speed-profile`, any of `speed`, `speed-profile` or `everything` counts. When Dexter can identify the app it is running from (for example, Termux), `-m` skips that host app so compiling it cannot terminate the session running Dexter.

### Snapshots

`--diff` compares dexopt statuses only, so a change in compile reason alone is not listed. Use the same `--type` as when the snapshot was taken.

### DexOpt Status Reference

| Status | Meaning |
|---|---|
| `everything` | Everything that can be compiled is compiled |
| `speed` | Fully compiled to native code — best runtime performance |
| `speed-profile` | Compiled based on a profile — good balance of performance and install size |
| `verify` | Bytecode verified only — slower at runtime |
| `quicken` | Lightly optimized bytecode — faster than verify, slower than speed |
| `run-from-apk` | Not compiled at all — runs directly from the APK |
| `error` | Compilation failed |

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
