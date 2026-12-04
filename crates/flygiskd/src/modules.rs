use flygisk_abi::config::{FlygiskConfig, MODULES_ROOT};
use flygisk_ksu::mount::{self, valid_module_id};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Module {
    pub id: String,
    pub path: PathBuf,
    pub properties: BTreeMap<String, String>,
    pub enabled: bool,
    pub selected: bool,
    pub has64: bool,
    pub has32: bool,
    pub has_native: bool,
    pub has_mounts: bool,
}

pub fn scan(root: &Path, config: &FlygiskConfig) -> io::Result<Vec<Module>> {
    let mut modules = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let id = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("module id is not UTF-8"))?;
        if !valid_module_id(&id) {
            continue;
        }
        let path = entry.path();
        let properties = fs::read_to_string(path.join("module.prop"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.starts_with('#') {
                    return None;
                }
                let (key, value) = line.split_once('=')?;
                Some((key.trim().to_owned(), value.trim().to_owned()))
            })
            .collect();
        modules.push(Module {
            selected: !config.is_module_disabled(&id),
            enabled: !path.join("disable").exists() && !path.join("remove").exists(),
            has64: path.join("zygisk/arm64-v8a.so").is_file(),
            has32: path.join("zygisk/armeabi-v7a.so").is_file(),
            has_native: path.join("zn_modules.txt").is_file(),
            has_mounts: !path.join("skip_mount").exists()
                && ["system", "vendor", "product", "system_ext", "odm", "oem"]
                    .iter()
                    .any(|p| path.join(p).is_dir()),
            id,
            path,
            properties,
        });
    }
    modules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(modules)
}

pub fn module_directory(id: &str) -> io::Result<PathBuf> {
    if !valid_module_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid module id",
        ));
    }
    let root = fs::canonicalize(MODULES_ROOT)?;
    let directory = fs::canonicalize(root.join(id))?;
    if directory.parent() != Some(root.as_path()) {
        return Err(io::Error::other("module path escapes modules root"));
    }
    Ok(directory)
}

pub fn module_library(id: &str, abi: u32) -> io::Result<PathBuf> {
    let directory = module_directory(id)?;
    let file = match abi {
        64 => "arm64-v8a.so",
        32 => "armeabi-v7a.so",
        _ => return Err(io::Error::other("invalid ABI")),
    };
    let library = fs::canonicalize(directory.join("zygisk").join(file))?;
    if !library.starts_with(&directory) {
        return Err(io::Error::other("library path escapes module directory"));
    }
    Ok(library)
}

pub fn label_libraries(modules: &[Module]) -> io::Result<()> {
    for module in modules.iter().filter(|m| m.enabled && m.selected) {
        for (present, file) in [
            (module.has64, "zygisk/arm64-v8a.so"),
            (module.has32, "zygisk/armeabi-v7a.so"),
        ] {
            if present {
                label_library(&module.path.join(file))?;
            }
        }
    }
    Ok(())
}

pub fn label_library(path: &Path) -> io::Result<()> {
    let desired = b"u:object_r:system_lib_file:s0\0";
    if mount::selinux_label(path).ok().is_some_and(|label| {
        label.strip_suffix(&[0]).unwrap_or(&label) == &desired[..desired.len() - 1]
    }) {
        return Ok(());
    }
    mount::set_selinux_label(path, desired)
}
