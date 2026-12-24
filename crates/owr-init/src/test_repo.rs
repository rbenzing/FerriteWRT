//! What the tests of this crate read from the repository around it.

use std::path::{Path, PathBuf};

/// The repository root, or `None` when the repository is not visible (a cross-built test
/// binary on another OS); the host run covers those tests.
pub(crate) fn root() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.join("build/build-image.sh").is_file().then_some(root)
}

/// `build/build-image.sh`.
pub(crate) fn image_build_script() -> Option<String> {
    std::fs::read_to_string(root()?.join("build/build-image.sh")).ok()
}

/// The words of the bash array `NAME=(...)` that `script` sets on one line.
pub(crate) fn script_list(script: &str, name: &str) -> Vec<String> {
    script
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=(")))
        .and_then(|l| l.split(')').next())
        .unwrap_or_else(|| unreachable!("{name}=(...) not found in build-image.sh"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}
