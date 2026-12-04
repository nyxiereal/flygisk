use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

pub const MODULE_DIR: &str = "/data/adb/modules/flygisk";
pub const DATA_DIR: &str = "/data/adb/flygisk";
pub const MODULES_ROOT: &str = "/data/adb/modules";
pub const CONFIG_PATH: &str = "/data/adb/flygisk/config.conf";
pub const CTL_ADDRESS_PATH: &str = "/data/adb/flygisk/ctl.addr";
pub const LOG_PATH: &str = "/data/adb/flygisk/flygisk.log";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPolicy {
    /// Follow KernelSU/KowSU umount + allowlist state automatically.
    Auto,
    /// Force mount-namespace unmount; modules still receive PROCESS_ON_DENYLIST.
    Umount,
    /// Strict stealth: skip loading any Zygisk modules and unmount immediately.
    StealthSkip,
    /// Do not unmount (keep module mounts visible).
    Allow,
}

impl AppPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            AppPolicy::Auto => "auto",
            AppPolicy::Umount => "umount",
            AppPolicy::StealthSkip => "stealth_skip",
            AppPolicy::Allow => "allow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(AppPolicy::Auto),
            "umount" => Some(AppPolicy::Umount),
            "stealth_skip" | "skip" => Some(AppPolicy::StealthSkip),
            "allow" => Some(AppPolicy::Allow),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlygiskConfig {
    pub self_unload: bool,
    pub restore_plt: bool,
    pub restore_jni: bool,
    pub strict_umount: bool,
    pub auto_mount_fallback: bool,
    pub init_attach: bool,
    pub debug_log: bool,
    pub disabled_modules: Vec<String>,
    pub app_policies: BTreeMap<String, AppPolicy>,
}

impl Default for FlygiskConfig {
    fn default() -> Self {
        Self {
            self_unload: true,
            restore_plt: true,
            restore_jni: true,
            strict_umount: true,
            auto_mount_fallback: true,
            init_attach: true,
            debug_log: false,
            disabled_modules: Vec::new(),
            app_policies: BTreeMap::new(),
        }
    }
}

impl FlygiskConfig {
    pub fn load(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("conf.tmp");
        fs::write(&tmp, self.serialize())?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn parse(text: &str) -> Self {
        let mut cfg = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "self_unload" => cfg.self_unload = parse_bool(val, true),
                "restore_plt" => cfg.restore_plt = parse_bool(val, true),
                "restore_jni" => cfg.restore_jni = parse_bool(val, true),
                "strict_umount" => cfg.strict_umount = parse_bool(val, true),
                "auto_mount_fallback" => cfg.auto_mount_fallback = parse_bool(val, true),
                "init_attach" => cfg.init_attach = parse_bool(val, false),
                "debug_log" => cfg.debug_log = parse_bool(val, false),
                "disabled_module" if !val.is_empty() => {
                    if !cfg.disabled_modules.iter().any(|m| m == val) {
                        cfg.disabled_modules.push(val.to_string());
                    }
                }
                _ if key.starts_with("app.") => {
                    let pkg = &key[4..];
                    if !pkg.is_empty() {
                        if let Some(policy) = AppPolicy::parse(val) {
                            if policy == AppPolicy::Auto {
                                cfg.app_policies.remove(pkg);
                            } else {
                                cfg.app_policies.insert(pkg.to_string(), policy);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("# Flygisk configuration\n");
        out.push_str(&format!("self_unload={}\n", bool_str(self.self_unload)));
        out.push_str(&format!("restore_plt={}\n", bool_str(self.restore_plt)));
        out.push_str(&format!("restore_jni={}\n", bool_str(self.restore_jni)));
        out.push_str(&format!("strict_umount={}\n", bool_str(self.strict_umount)));
        out.push_str(&format!(
            "auto_mount_fallback={}\n",
            bool_str(self.auto_mount_fallback)
        ));
        out.push_str(&format!("init_attach={}\n", bool_str(self.init_attach)));
        out.push_str(&format!("debug_log={}\n", bool_str(self.debug_log)));
        for m in &self.disabled_modules {
            out.push_str(&format!("disabled_module={m}\n"));
        }
        for (pkg, policy) in &self.app_policies {
            if *policy != AppPolicy::Auto {
                out.push_str(&format!("app.{pkg}={}\n", policy.as_str()));
            }
        }
        out
    }

    pub fn is_module_disabled(&self, id: &str) -> bool {
        self.disabled_modules.iter().any(|m| m == id)
    }

    pub fn set_module_enabled(&mut self, id: &str, enabled: bool) {
        self.disabled_modules.retain(|m| m != id);
        if !enabled {
            self.disabled_modules.push(id.to_string());
        }
    }

    pub fn app_policy(&self, pkg: &str) -> AppPolicy {
        self.app_policies.get(pkg).copied().unwrap_or(AppPolicy::Auto)
    }

    pub fn set_app_policy(&mut self, pkg: &str, policy: AppPolicy) {
        if policy == AppPolicy::Auto {
            self.app_policies.remove(pkg);
        } else {
            self.app_policies.insert(pkg.to_string(), policy);
        }
    }
}

fn parse_bool(s: &str, default: bool) -> bool {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

fn bool_str(v: bool) -> &'static str {
    if v { "1" } else { "0" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let mut cfg = FlygiskConfig::default();
        assert!(cfg.init_attach);
        cfg.init_attach = false;
        cfg.debug_log = true;
        cfg.set_module_enabled("foo", false);
        cfg.set_app_policy("com.bank.app", AppPolicy::StealthSkip);
        let s = cfg.serialize();
        let parsed = FlygiskConfig::parse(&s);
        assert_eq!(parsed, cfg);
        assert!(!FlygiskConfig::parse("init_attach=invalid\n").init_attach);
        assert!(FlygiskConfig::parse("debug_log=0\n").init_attach);
    }
}
