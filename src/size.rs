//! Disk usage of the compiled artifacts (odex / vdex / art) belonging to an APK.

use std::fs;
use std::path::Path;

const EXTENSIONS: [&str; 3] = ["odex", "vdex", "art"];
const DALVIK_CACHE: &str = "/data/dalvik-cache";

/// Total bytes of the artifacts of the app whose base APK is `apk_path`.
pub fn artifact_bytes(apk_path: &str) -> u64 {
    let apk = Path::new(apk_path);
    let Some(dir) = apk.parent() else {
        return 0;
    };

    // Under /data/app the directory belongs to one app, so its split APKs count
    // too. System directories can be shared: only count the APK itself there.
    let apks: Vec<_> = if apk_path.starts_with("/data/app/") {
        entries(dir)
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "apk"))
            .collect()
    } else {
        vec![apk.to_path_buf()]
    };

    next_to_apk(dir, &apks) + in_dalvik_cache(Path::new(DALVIK_CACHE), &apks)
}

fn entries(dir: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default()
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// `<dir>/oat/<isa>/<apk stem>.{odex,vdex,art}`
fn next_to_apk(dir: &Path, apks: &[std::path::PathBuf]) -> u64 {
    entries(&dir.join("oat"))
        .iter()
        .flat_map(|isa| entries(isa))
        .filter(|f| {
            f.extension().is_some_and(|e| EXTENSIONS.iter().any(|x| e == *x))
                && apks.iter().any(|a| a.file_stem() == f.file_stem())
        })
        .map(|f| file_len(&f))
        .sum()
}

/// `<cache>/<isa>/system@app@Foo@Foo.apk@classes.{dex,vdex,art}`
fn in_dalvik_cache(cache: &Path, apks: &[std::path::PathBuf]) -> u64 {
    let prefixes: Vec<String> = apks
        .iter()
        .map(|a| format!("{}@classes.", a.to_string_lossy().trim_start_matches('/').replace('/', "@")))
        .collect();

    entries(cache)
        .iter()
        .flat_map(|isa| entries(isa))
        .filter(|f| {
            f.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| prefixes.iter().any(|p| n.starts_with(p)))
        })
        .map(|f| file_len(&f))
        .sum()
}

/// Human-readable size with binary units.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn put(path: PathBuf, len: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0u8; len]).unwrap();
    }

    #[test]
    fn counts_only_artifacts_of_the_given_apks() {
        let root = std::env::temp_dir().join(format!("dexter-size-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        put(root.join("oat/arm64/base.odex"), 10);
        put(root.join("oat/arm64/base.vdex"), 20);
        put(root.join("oat/arm64/base.prof"), 40);
        put(root.join("oat/arm64/other.odex"), 80);
        assert_eq!(next_to_apk(&root, &[root.join("base.apk")]), 30);

        let cache = root.join("cache");
        put(cache.join("arm64/system@app@Foo@Foo.apk@classes.vdex"), 7);
        put(cache.join("arm64/system@app@FooBar@FooBar.apk@classes.vdex"), 9);
        assert_eq!(in_dalvik_cache(&cache, &[PathBuf::from("/system/app/Foo/Foo.apk")]), 7);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
    }
}
