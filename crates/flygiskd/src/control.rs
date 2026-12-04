use crate::{json, modules};
use flygisk_abi::config::{self, AppPolicy, FlygiskConfig};
use flygisk_ksu::root::RootState;
use flygisk_ksu::{ksu, mount, nomount, umount, KsuState};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const LOG_LIMIT: usize = 256 * 1024;

#[derive(Clone)]
pub struct Paths {
    pub data: PathBuf,
    pub modules: PathBuf,
    pub config: PathBuf,
    pub log: PathBuf,
    pub packages: PathBuf,
    pub ctl: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            data: config::DATA_DIR.into(),
            modules: config::MODULES_ROOT.into(),
            config: config::CONFIG_PATH.into(),
            log: config::LOG_PATH.into(),
            packages: "/data/system/packages.list".into(),
            ctl: config::CTL_ADDRESS_PATH.into(),
        }
    }
}

pub struct State {
    pub paths: Paths,
    pub config: FlygiskConfig,
    pub ksu: KsuState,
    pub root: RootState,
    pub running: bool,
    pub companion64: bool,
    pub companion32: bool,
    pub zygote64_pid: Option<u32>,
    pub zygote32_pid: Option<u32>,
    pub zygote64_injected: bool,
    pub zygote32_injected: bool,
    pub apps_specialized: u64,
    pub server_specialized: u64,
    pub apps_self_unloaded: u64,
    pub apps_umounted: u64,
    pub init_tracer_active: bool,
    pub init_targets_configured: usize,
    pub init_attached_count: u64,
    pub init_failed_count: u64,
}

fn load_config(path: &Path) -> io::Result<FlygiskConfig> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(FlygiskConfig::parse(&text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(FlygiskConfig::default()),
        Err(error) => Err(error),
    }
}

impl State {
    pub fn load(paths: Paths, running: bool) -> io::Result<Self> {
        let config = load_config(&paths.config)?;
        let ksu = KsuState::detect();
        let root = RootState::detect(&ksu);
        Ok(Self {
            paths,
            config,
            ksu,
            root,
            running,
            companion64: false,
            companion32: false,
            zygote64_pid: None,
            zygote32_pid: None,
            zygote64_injected: false,
            zygote32_injected: false,
            apps_specialized: 0,
            server_specialized: 0,
            apps_self_unloaded: 0,
            apps_umounted: 0,
            init_tracer_active: false,
            init_targets_configured: 0,
            init_attached_count: 0,
            init_failed_count: 0,
        })
    }

    pub fn command(&mut self, arguments: &[String]) -> io::Result<String> {
        let command = arguments.first().map(String::as_str).unwrap_or("status");
        let args = arguments.get(1..).unwrap_or_default();
        match (command, args) {
            ("status", []) => self.status(),
            ("modules", []) => self.modules(),
            ("module-toggle", [id, value]) => {
                if !mount::valid_module_id(id) || !self.paths.modules.join(id).is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unknown module id",
                    ));
                }
                let enabled = match value.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err(input("expected on or off")),
                };
                self.update_config(|cfg| {
                    cfg.set_module_enabled(id, enabled);
                    Ok(())
                })?;
                Ok(json::ok())
            }
            ("apps", []) => {
                self.root.refresh();
                self.apps()
            }
            ("app-policy", [package, policy]) => {
                if !valid_package(package) {
                    return Err(input("invalid package name"));
                }
                let policy = AppPolicy::parse(policy).ok_or_else(|| input("unknown app policy"))?;
                self.update_config(|cfg| {
                    cfg.set_app_policy(package, policy);
                    Ok(())
                })?;
                Ok(json::ok())
            }
            ("mounts", []) => mounts_json(),
            ("sync-umount", []) => {
                let mounts = umount::list_module_mounts(1)?;
                let mut synced = 0usize;
                for m in &mounts {
                    if self.ksu.add_try_umount(Path::new(&m.mount_point)).is_ok() {
                        synced += 1;
                    }
                }
                Ok(json::object(&[
                    ("ok", "true".into()),
                    ("synced", synced.to_string()),
                ]))
            }
            ("config-get", []) => Ok(config_json(&self.config)),
            ("config-set", [key, value]) => {
                self.update_config(|cfg| set_config(cfg, key, value))?;
                Ok(json::ok())
            }
            ("logs", []) => self.logs(100),
            ("logs", [count]) => {
                let count = count
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or_else(|| input("log line count must be between 1 and 1000"))?;
                self.logs(count)
            }
            ("reload", []) => {
                self.config = load_config(&self.paths.config)?;
                self.ksu = KsuState::detect();
                self.root = RootState::detect(&self.ksu);
                Ok(json::ok())
            }
            _ => Err(input("unknown command or invalid arguments")),
        }
    }

    fn update_config(
        &mut self,
        apply: impl FnOnce(&mut FlygiskConfig) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut next = self.config.clone();
        apply(&mut next)?;
        next.save(&self.paths.config)?;
        self.config = next;
        Ok(())
    }

    fn status(&self) -> io::Result<String> {
        let active = ksu::active_metamodule();
        let nomount = nomount::NoMountState::detect(&self.paths.modules, active.as_deref());
        let modules = match modules::scan(&self.paths.modules, &self.config) {
            Ok(m) => m,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        Ok(json::object(&[
            ("root_manager", json::string(self.root.kind.as_str())),
            (
                "root_version",
                self.root
                    .version
                    .as_deref()
                    .map_or_else(|| "null".into(), json::string),
            ),
            (
                "root_error",
                self.root
                    .error
                    .as_deref()
                    .map_or_else(|| "null".into(), json::string),
            ),
            ("boot_guard", crate::boot::status(&self.paths.data)?),
            (
                "capabilities",
                json::object(&[
                    ("zygisk_api_min", "1".into()),
                    ("zygisk_api_max", "5".into()),
                    ("native_host_api", "4".into()),
                    ("native_launcher", "true".into()),
                    ("native_init_api", "true".into()),
                    ("hyperos_runtime", "false".into()),
                ]),
            ),
            ("daemon_running", self.running.to_string()),
            (
                "daemon_pid",
                if self.running {
                    std::process::id().to_string()
                } else {
                    "null".into()
                },
            ),
            (
                "ksu_version",
                self.ksu
                    .ksu_version()
                    .map_or_else(|| "null".into(), |v| v.to_string()),
            ),
            (
                "ksu_manager_uid",
                self.ksu
                    .manager_uid()
                    .map_or_else(|| "null".into(), |v| v.to_string()),
            ),
            (
                "active_metamodule",
                active
                    .as_deref()
                    .map_or_else(|| "null".into(), json::string),
            ),
            (
                "nomount",
                json::object(&[
                    ("installed", nomount.installed.to_string()),
                    ("enabled", nomount.enabled.to_string()),
                    ("active", nomount.active.to_string()),
                    ("available", nomount.available.to_string()),
                    (
                        "version",
                        nomount
                            .version
                            .as_deref()
                            .map_or_else(|| "null".into(), json::string),
                    ),
                    (
                        "error",
                        nomount
                            .error
                            .as_deref()
                            .map_or_else(|| "null".into(), json::string),
                    ),
                ]),
            ),
            (
                "zygisk_modules_total",
                modules
                    .iter()
                    .filter(|m| m.has64 || m.has32)
                    .count()
                    .to_string(),
            ),
            (
                "zygisk_modules_enabled",
                modules
                    .iter()
                    .filter(|m| m.enabled && m.selected && (m.has64 || m.has32))
                    .count()
                    .to_string(),
            ),
            ("companion64_ready", self.companion64.to_string()),
            ("companion32_ready", self.companion32.to_string()),
            (
                "injection_supported",
                flygisk_ptracer::LIVE_INJECTION_SUPPORTED.to_string(),
            ),
            ("app_concealment_supported", "true".into()),
            (
                "zygote64_pid",
                self.zygote64_pid
                    .map_or_else(|| "null".into(), |p| p.to_string()),
            ),
            (
                "zygote32_pid",
                self.zygote32_pid
                    .map_or_else(|| "null".into(), |p| p.to_string()),
            ),
            ("zygote64_injected", self.zygote64_injected.to_string()),
            ("zygote32_injected", self.zygote32_injected.to_string()),
            ("apps_specialized", self.apps_specialized.to_string()),
            ("server_specialized", self.server_specialized.to_string()),
            ("apps_self_unloaded", self.apps_self_unloaded.to_string()),
            ("apps_umounted", self.apps_umounted.to_string()),
            ("init_attach_enabled", self.config.init_attach.to_string()),
            ("init_tracer_active", self.init_tracer_active.to_string()),
            (
                "init_targets_configured",
                self.init_targets_configured.to_string(),
            ),
            ("init_attached_count", self.init_attached_count.to_string()),
            ("init_failed_count", self.init_failed_count.to_string()),
            (
                "ksu_umount_enabled",
                self.ksu.ksu_version().is_some().to_string(),
            ),
            (
                "mount_mode",
                json::string(
                    if active.is_none()
                        && matches!(
                            self.root.kind,
                            flygisk_ksu::root::RootKind::Magisk
                                | flygisk_ksu::root::RootKind::APatch
                        )
                    {
                        self.root.kind.as_str()
                    } else {
                        nomount.mount_mode(active.as_deref(), self.config.auto_mount_fallback)
                    },
                ),
            ),
        ]))
    }

    fn modules(&self) -> io::Result<String> {
        let modules = modules::scan(&self.paths.modules, &self.config)?;
        Ok(json::object(&[(
            "modules",
            json::array(modules.into_iter().map(|module| {
                let property = |name| {
                    json::string(
                        module
                            .properties
                            .get(name)
                            .map(String::as_str)
                            .unwrap_or(""),
                    )
                };
                json::object(&[
                    ("id", json::string(&module.id)),
                    ("name", property("name")),
                    ("version", property("version")),
                    ("author", property("author")),
                    ("description", property("description")),
                    ("enabled", module.enabled.to_string()),
                    ("zygisk_enabled", module.selected.to_string()),
                    ("has_arm64", module.has64.to_string()),
                    ("has_arm32", module.has32.to_string()),
                    ("has_native", module.has_native.to_string()),
                    ("has_system", module.has_mounts.to_string()),
                    (
                        "metamodule",
                        (module.path.join("metamount.sh").is_file()
                            || module.path.join("metamodule.sh").is_file())
                        .to_string(),
                    ),
                ])
            })),
        )]))
    }

    fn apps(&self) -> io::Result<String> {
        let mut apps = BTreeMap::<String, Option<u32>>::new();
        match fs::read_to_string(&self.paths.packages) {
            Ok(text) => {
                for line in text.lines() {
                    let mut fields = line.split_ascii_whitespace();
                    if let (Some(package), Some(uid)) = (fields.next(), fields.next()) {
                        if valid_package(package) {
                            apps.insert(package.to_owned(), uid.parse().ok());
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        for package in self.config.app_policies.keys() {
            apps.entry(package.clone()).or_default();
        }
        let policies: Vec<_> = self
            .config
            .app_policies
            .iter()
            .map(|(package, policy)| (package.as_str(), json::string(policy.as_str())))
            .collect();
        Ok(json::object(&[
            ("policies", json::object(&policies)),
            (
                "apps",
                json::array(apps.into_iter().map(|(package, uid)| {
                    let (root, umount) = uid
                        .map(|uid| self.root.query_uid_flags(&self.ksu, uid, &package))
                        .unwrap_or_default();
                    json::object(&[
                        ("package", json::string(&package)),
                        (
                            "uid",
                            uid.map_or_else(|| "null".into(), |uid| uid.to_string()),
                        ),
                        ("granted_root", root.to_string()),
                        ("should_umount", umount.to_string()),
                        (
                            "policy",
                            json::string(self.config.app_policy(&package).as_str()),
                        ),
                    ])
                })),
            ),
        ]))
    }

    fn logs(&self, count: usize) -> io::Result<String> {
        let text = match fs::read_to_string(&self.paths.log) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let lines: Vec<_> = text.lines().collect();
        Ok(json::object(&[(
            "log",
            json::string(&lines[lines.len().saturating_sub(count)..].join("\n")),
        )]))
    }
}

fn input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub fn valid_package(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 255
        && package.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

fn boolean(value: &str) -> io::Result<bool> {
    match value {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(input("expected a boolean value")),
    }
}

pub fn set_config(config: &mut FlygiskConfig, key: &str, value: &str) -> io::Result<()> {
    let target = match key {
        "self_unload" => &mut config.self_unload,
        "restore_plt" => &mut config.restore_plt,
        "restore_jni" => &mut config.restore_jni,
        "strict_umount" => &mut config.strict_umount,
        "auto_mount_fallback" => &mut config.auto_mount_fallback,
        "init_attach" => &mut config.init_attach,
        "debug_log" => &mut config.debug_log,
        _ => return Err(input("unknown configuration key")),
    };
    *target = boolean(value)?;
    Ok(())
}

pub fn config_json(config: &FlygiskConfig) -> String {
    let policies: Vec<_> = config
        .app_policies
        .iter()
        .map(|(pkg, policy)| (pkg.as_str(), json::string(policy.as_str())))
        .collect();
    json::object(&[
        ("self_unload", config.self_unload.to_string()),
        ("restore_plt", config.restore_plt.to_string()),
        ("restore_jni", config.restore_jni.to_string()),
        ("strict_umount", config.strict_umount.to_string()),
        (
            "auto_mount_fallback",
            config.auto_mount_fallback.to_string(),
        ),
        ("init_attach", config.init_attach.to_string()),
        ("debug_log", config.debug_log.to_string()),
        (
            "disabled_modules",
            json::array(config.disabled_modules.iter().map(|m| json::string(m))),
        ),
        ("app_policies", json::object(&policies)),
    ])
}

pub fn mounts_json() -> io::Result<String> {
    let mounts = umount::list_module_mounts(1)?;
    Ok(json::object(&[(
        "mounts",
        json::array(mounts.into_iter().map(|m| {
            json::object(&[
                ("id", m.mount_id.to_string()),
                ("root", json::string(&m.root)),
                ("mount_point", json::string(&m.mount_point)),
                ("fstype", json::string(&m.fs_type)),
                ("source", json::string(&m.source)),
                ("options", json::string(&m.mount_options)),
            ])
        })),
    )]))
}

pub fn append_log(path: &Path, message: &str) -> io::Result<()> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let safe: String = message
        .chars()
        .take(4096)
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let line = format!("{timestamp} {safe}\n");
    let length = fs::metadata(path).map(|m| m.len()).unwrap_or_default();
    if length.saturating_add(line.len() as u64) > LOG_LIMIT as u64 {
        let old = fs::read(path)?;
        let start = old.len().saturating_sub(LOG_LIMIT * 3 / 4);
        let start = old[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(old.len(), |offset| start + offset + 1);
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.write_all(&old[start..])?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_unknown_key_and_invalid_boolean_without_mutation() {
        let mut cfg = FlygiskConfig::default();
        let original = cfg.clone();
        assert!(set_config(&mut cfg, "debug_log", "garbage").is_err());
        assert_eq!(cfg, original);
        assert!(set_config(&mut cfg, "other", "1").is_err());
        set_config(&mut cfg, "debug_log", "1").unwrap();
        assert!(cfg.debug_log);
    }

    #[test]
    fn package_names_cannot_inject_config_lines() {
        assert!(valid_package("com.example.app_1"));
        assert!(!valid_package("com.example\napp.x=allow"));
        assert!(!valid_package("../etc"));
        assert!(!valid_package("com..app"));
    }

    #[test]
    fn commands_persist_changes_and_reject_unsupported_policies() {
        let data = std::env::temp_dir().join(format!("flygisk-control-{}", std::process::id()));
        fs::create_dir(&data).unwrap();
        let paths = Paths {
            modules: data.join("modules"),
            config: data.join("config.conf"),
            log: data.join("log"),
            packages: data.join("packages.list"),
            ctl: data.join("ctl.addr"),
            data: data.clone(),
        };
        fs::create_dir_all(paths.modules.join("example/zygisk")).unwrap();
        fs::write(paths.modules.join("example/zygisk/arm64-v8a.so"), "").unwrap();
        fs::create_dir_all(paths.modules.join("native_only")).unwrap();
        fs::write(
            paths.modules.join("native_only/zn_modules.txt"),
            "name=probe lib.so\n",
        )
        .unwrap();
        fs::write(
            &paths.packages,
            "com.example.app 10001 0 /data/user/0/com.example.app\n",
        )
        .unwrap();
        let mut state = State::load(paths.clone(), false).unwrap();
        let args = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        state
            .command(&args(&["module-toggle", "example", "off"]))
            .unwrap();
        assert!(FlygiskConfig::load(&paths.config).is_module_disabled("example"));
        state
            .command(&args(&["app-policy", "com.example.app", "allow"]))
            .unwrap();
        assert_eq!(
            FlygiskConfig::load(&paths.config).app_policy("com.example.app"),
            AppPolicy::Allow
        );
        state
            .command(&args(&["app-policy", "com.example.app", "stealth_skip"]))
            .unwrap();
        assert_eq!(
            FlygiskConfig::load(&paths.config).app_policy("com.example.app"),
            AppPolicy::StealthSkip
        );
        state
            .command(&args(&["app-policy", "com.example.app", "allow"]))
            .unwrap();
        assert!(state
            .command(&args(&["module-toggle", "../escape", "on"]))
            .is_err());
        assert!(state
            .command(&args(&["modules"]))
            .unwrap()
            .contains("\"has_arm64\":true"));
        assert!(state
            .command(&args(&["modules"]))
            .unwrap()
            .contains("\"has_native\":true"));
        state
            .command(&args(&["module-toggle", "native_only", "off"]))
            .unwrap();
        assert!(FlygiskConfig::load(&paths.config).is_module_disabled("native_only"));
        assert!(state
            .command(&args(&["apps"]))
            .unwrap()
            .contains("\"policies\":{\"com.example.app\":\"allow\"}"));
        assert!(state
            .command(&args(&["status"]))
            .unwrap()
            .contains("\"daemon_running\":false"));
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn log_is_capped_and_rotation_retains_complete_lines() {
        let path = std::env::temp_dir().join(format!("flygisk-log-{}", std::process::id()));
        fs::write(&path, "old line\n".repeat(LOG_LIMIT / 8)).unwrap();
        append_log(&path, "latest\ninjected").unwrap();
        let log = fs::read_to_string(&path).unwrap();
        assert!(log.len() <= LOG_LIMIT);
        assert!(log.ends_with(" latest injected\n"));
        assert!(log.starts_with("old line\n"));
        fs::remove_file(path).unwrap();
    }
}
