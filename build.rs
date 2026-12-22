fn main() {
    // Best-effort Git revision detection; never fail the build.
    // If git is missing, the command fails, output is empty/non-UTF-8,
    // or the revision is empty, we simply do not emit ANTT_GIT_REV.
    let mut rev: Option<String> = None;
    if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
    {
        if output.status.success() {
            if let Ok(text) = String::from_utf8(output.stdout) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    rev = Some(trimmed.to_string());
                }
            }
        }
    }

    if let Some(rev) = rev {
        println!("cargo:rustc-env=ANTT_GIT_REV={rev}");
    }

    // Re-run the build script when the HEAD reference changes, if present.
    if std::path::Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
}
