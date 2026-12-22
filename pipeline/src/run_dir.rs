use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use chrono::{DateTime, Local};

pub struct RunDir {
    pub root: PathBuf,
    pub started: DateTime<Local>,
}

impl RunDir {
    pub fn create(parent: &Path) -> Result<Self> {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create runs-dir parent {:?}", parent))?;

        let started = Local::now();
        let stamp = started.format("%Y%m%d-%H%M%S").to_string();
        let root = parent.join(format!("run-{stamp}"));
        fs::create_dir(&root).with_context(|| format!("failed to create run dir {:?}", root))?;
        Ok(Self { root, started })
    }

    pub fn compile_time_json(&self) -> PathBuf {
        self.root.join("compile_time.json")
    }

    pub fn v5a_ckt(&self) -> PathBuf {
        self.root.join("g16.ckt")
    }

    pub fn v5c_ckt(&self) -> PathBuf {
        self.root.join("v5c.ckt")
    }

    pub fn summary_path(&self) -> PathBuf {
        self.root.join("summary.txt")
    }
}

pub struct StepTiming {
    pub name: &'static str,
    pub duration: Duration,
}

pub fn write_summary(
    run: &RunDir,
    source: &str,
    timings: &[StepTiming],
    total: Duration,
    success: bool,
) -> Result<()> {
    let mut out = String::new();
    out.push_str(&format!(
        "status: {}\n",
        if success { "ok" } else { "FAILED" }
    ));
    out.push_str(&format!("source: {}\n", source));
    out.push_str(&format!(
        "started: {}\n",
        run.started.format("%Y-%m-%d %H:%M:%S %z")
    ));
    out.push_str(&format!("total: {:.2?}\n\n", total));
    out.push_str("steps:\n");
    for t in timings {
        out.push_str(&format!("  {:<18} {:.2?}\n", t.name, t.duration));
    }
    fs::write(run.summary_path(), out).context("failed to write summary.txt")?;
    Ok(())
}

pub fn update_latest_symlink(parent: &Path, run: &RunDir) -> Result<()> {
    let link = parent.join("latest");
    let target = run.root.file_name().context("run dir has no file name")?;

    #[cfg(unix)]
    {
        let temp = parent.join(format!(".latest-{}", std::process::id()));
        std::os::unix::fs::symlink(target, &temp)?;
        fs::rename(&temp, &link)
            .with_context(|| format!("failed to update 'latest' symlink at {:?}", link))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (link, target);
    }
    Ok(())
}

pub fn cleanup_intermediates(run: &RunDir, keep: bool) -> Result<()> {
    if keep {
        return Ok(());
    }
    let _ = fs::remove_file(run.v5a_ckt());
    // g16gen writes these to its cwd (= run dir); they can be tens of GB and
    // are not reused across runs.
    let _ = fs::remove_file(run.root.join("credits.u24"));
    let _ = fs::remove_file(run.root.join("fanout.cache"));
    let _ = fs::remove_file(run.root.join("outputs.cache"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn summary_reports_run_start_time() {
        let parent = std::env::temp_dir().join(format!("g16-pipeline-test-{}", std::process::id()));
        fs::create_dir_all(&parent).unwrap();
        let run = RunDir {
            root: parent.clone(),
            started: Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        };

        write_summary(&run, "vk.bin", &[], Duration::from_secs(60), true).unwrap();
        let summary = fs::read_to_string(run.summary_path()).unwrap();
        fs::remove_dir_all(&parent).unwrap();

        assert!(
            summary.contains("started: 2026-01-02 03:04:05 "),
            "unexpected summary:\n{summary}"
        );
    }
}
