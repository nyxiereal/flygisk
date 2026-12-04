use crate::mount;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct NoMountState {
    pub installed: bool,
    pub enabled: bool,
    pub active: bool,
    pub available: bool,
    pub version: Option<String>,
    pub error: Option<String>,
}

impl NoMountState {
    pub fn detect(modules: &Path, active: Option<&str>) -> Self {
        Self::detect_at(modules, Path::new("/data/adb/nomount"), active)
    }

    fn detect_at(modules: &Path, data: &Path, active: Option<&str>) -> Self {
        let module = modules.join("nomount");
        let selected = active == Some("nomount");
        let mut state = Self {
            installed: module.is_dir(),
            ..Self::default()
        };
        state.enabled = state.installed
            && !["disable", "remove"]
                .iter()
                .any(|name| module.join(name).exists())
            && !data.join("disable").exists();
        if !state.installed {
            if selected {
                state.error = Some("The selected NoMount module is missing".into());
            }
        } else if !state.enabled {
            state.error = Some("NoMount is disabled or in safe mode".into());
        } else {
            match run(
                &module.join("bin/nm"),
                &["version".as_ref()],
                Duration::from_secs(1),
            ) {
                Ok(version) if !version.trim().is_empty() => {
                    state.version = Some(version.trim().chars().take(256).collect());
                    state.available = true;
                }
                Ok(_) => state.error = Some("NoMount returned an empty kernel version".into()),
                Err(error) => {
                    state.error = Some(format!("NoMount kernel API unavailable: {error}"))
                }
            }
        }
        state.active = selected && state.enabled && state.available;
        state
    }

    pub fn mount_mode(&self, active: Option<&str>, fallback: bool) -> &'static str {
        if active == Some("nomount") {
            if self.enabled && self.available {
                "nomount"
            } else {
                "nomount_unavailable"
            }
        } else if active.is_some_and(|id| id != "flygisk") {
            "coexist"
        } else if fallback {
            "fallback"
        } else {
            "disabled"
        }
    }
}

pub fn modules(root: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    Ok(mount::enabled_modules(root)?
        .into_iter()
        .filter(|(id, path)| id != "nomount" && !path.join("skip_mount").exists())
        .collect())
}

pub fn execute(root: &Path) -> io::Result<Vec<String>> {
    let binary = root.join("nomount/bin/nm");
    let mut loaded = Vec::new();
    for (id, path) in modules(root)? {
        run(
            &binary,
            &["module".as_ref(), "load".as_ref(), path.as_os_str()],
            Duration::from_secs(30),
        )
        .map_err(|error| {
            io::Error::other(format!(
                "NoMount could not load {id}: {error}. Earlier modules remain loaded"
            ))
        })?;
        loaded.push(id);
    }
    Ok(loaded)
}

pub(crate) fn run(
    binary: &Path,
    args: &[&std::ffi::OsStr],
    timeout: Duration,
) -> io::Result<String> {
    let deadline = Instant::now() + timeout;
    let mut child = loop {
        match Command::new(binary)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => break child,
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "executable remained busy",
                    ));
                }
                // A concurrent fork can briefly inherit an installer or fixture's write descriptor.
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result.err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "root-manager command timed out")
                }));
            }
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail: String = detail.trim().chars().take(512).collect();
        return Err(io::Error::other(if detail.is_empty() {
            format!("{} exited with {}", binary.display(), output.status)
        } else {
            detail
        }));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "flygisk-nomount-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(path.join("modules/nomount/bin")).unwrap();
            Self(path)
        }
        fn cli(&self, script: &str) {
            let path = self.0.join("modules/nomount/bin/nm");
            let temporary = path.with_extension("tmp");
            fs::write(&temporary, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(temporary, path).unwrap();
        }
        fn state(&self) -> NoMountState {
            NoMountState::detect_at(
                &self.0.join("modules"),
                &self.0.join("data"),
                Some("nomount"),
            )
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn requires_a_working_kernel_api_and_respects_both_disable_markers() {
        let temp = Temp::new();
        temp.cli("echo v2.3.1");
        let state = temp.state();
        assert!(state.installed && state.enabled && state.active && state.available);
        assert_eq!(state.version.as_deref(), Some("v2.3.1"));
        assert_eq!(state.mount_mode(Some("nomount"), true), "nomount");
        temp.cli("exit 1");
        let state = temp.state();
        assert!(!state.available && !state.active);
        assert!(state.error.unwrap().contains("kernel API unavailable"));
        for marker in [
            "modules/nomount/disable",
            "modules/nomount/remove",
            "data/disable",
        ] {
            let path = temp.0.join(marker);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "").unwrap();
            let state = temp.state();
            assert!(!state.enabled && !state.available && !state.active);
            assert_eq!(
                state.mount_mode(Some("nomount"), true),
                "nomount_unavailable"
            );
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn loading_uses_upstream_cli_in_order_and_skips_inactive_modules() {
        let temp = Temp::new();
        let root = temp.0.join("modules");
        for id in ["b", "a", "disabled", "removed", "skipped"] {
            fs::create_dir_all(root.join(id)).unwrap();
        }
        for marker in ["disabled/disable", "removed/remove", "skipped/skip_mount"] {
            fs::write(root.join(marker), "").unwrap();
        }
        temp.cli("printf '%s\\n' \"$@\" >> \"$0.calls\"");
        assert_eq!(execute(&root).unwrap(), ["a", "b"]);
        let calls = fs::read_to_string(root.join("nomount/bin/nm.calls")).unwrap();
        assert_eq!(
            calls,
            format!(
                "module\nload\n{}\nmodule\nload\n{}\n",
                root.join("a").display(),
                root.join("b").display()
            )
        );
        temp.cli("echo 'kernel rejected rules' >&2; exit 1");
        let error = execute(&root).unwrap_err().to_string();
        assert!(error.contains("could not load a") && error.contains("kernel rejected rules"));
    }

    #[test]
    fn unselected_nomount_does_not_override_another_mounter_or_disabled_fallback() {
        let state = NoMountState::default();
        assert_eq!(state.mount_mode(Some("meta-mm"), true), "coexist");
        assert_eq!(state.mount_mode(Some("flygisk"), true), "fallback");
        assert_eq!(state.mount_mode(None, false), "disabled");
    }

    #[test]
    fn a_stalled_cli_is_terminated() {
        let temp = Temp::new();
        temp.cli("exec sleep 10");
        let error = run(
            &temp.0.join("modules/nomount/bin/nm"),
            &[],
            Duration::from_millis(30),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn briefly_open_write_descriptors_do_not_make_cli_execution_fail() {
        let temp = Temp::new();
        temp.cli("echo v2.3.1");
        let binary = temp.0.join("modules/nomount/bin/nm");
        let writer = fs::OpenOptions::new().write(true).open(&binary).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(writer);
        });
        assert_eq!(
            run(&binary, &[], Duration::from_secs(1)).unwrap().trim(),
            "v2.3.1"
        );
        release.join().unwrap();
    }
}
