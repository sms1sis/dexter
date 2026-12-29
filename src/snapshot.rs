//! Saving the dexopt state to a file and comparing a later state against it.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;

/// Package name to its statuses, one per dexopt line, sorted.
pub type States = BTreeMap<String, Vec<String>>;

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    /// The `--type` scope the snapshot was taken with.
    pub scope: String,
    pub packages: States,
}

impl Snapshot {
    pub fn save(&self, path: &str) -> Result<()> {
        fs::write(path, serde_json::to_string_pretty(self)?)
            .with_context(|| format!("Failed to write snapshot to {}", path))
    }

    pub fn load(path: &str) -> Result<Self> {
        let raw = fs::read_to_string(path).with_context(|| format!("Failed to read snapshot {}", path))?;
        serde_json::from_str(&raw).with_context(|| format!("{} is not a dexter snapshot", path))
    }
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Change {
    pub package: String,
    /// `None` if the package was not in the snapshot.
    pub before: Option<Vec<String>>,
    /// `None` if the package is gone.
    pub after: Option<Vec<String>>,
}

/// Packages that were added, removed, or whose statuses differ.
pub fn diff(before: &States, after: &States) -> Vec<Change> {
    let mut names: Vec<&String> = before.keys().chain(after.keys()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|n| before.get(*n) != after.get(*n))
        .map(|n| Change {
            package: n.clone(),
            before: before.get(n).cloned(),
            after: after.get(n).cloned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(items: &[(&str, &str)]) -> States {
        items.iter().map(|(p, s)| (p.to_string(), vec![s.to_string()])).collect()
    }

    #[test]
    fn diff_reports_changed_added_and_removed() {
        let before = states(&[("a", "speed"), ("b", "verify"), ("c", "speed")]);
        let after = states(&[("a", "verify"), ("b", "verify"), ("d", "speed")]);
        let changes = diff(&before, &after);
        let names: Vec<&str> = changes.iter().map(|c| c.package.as_str()).collect();
        assert_eq!(names, ["a", "c", "d"]);
        assert_eq!(changes[1].after, None);
        assert_eq!(changes[2].before, None);
    }
}
