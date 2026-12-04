//! Validated launch records and the independently declared native module ABI.

use libc::{c_char, c_int, c_void};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

pub const API_VERSION: c_int = 4;
pub const MAX_BYTES: usize = 65536;
pub const MAX_MODULES: usize = 64;
pub const BOOTSTRAP_ENV: &str = "FLYGISK_NATIVE_BOOTSTRAP_FD";
pub const ROLE_HOST: u8 = 1;
pub const ROLE_COMPANION: u8 = 2;
pub const ROLE_INIT_HOST: u8 = 3;
pub const NATIVE_INIT_TOKEN_LEN: usize = 32;
pub const NATIVE_OP_BOOTSTRAP: u8 = 1;
pub const NATIVE_OP_CONNECT_COMPANION: u8 = 2;
pub const NATIVE_OP_DONE: u8 = 3;

#[repr(C)]
pub struct NativeApi {
    pub plt_hook:
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *mut *mut c_void) -> c_int,
    pub inline_hook: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> c_int,
    pub inline_unhook: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub new_resolver: unsafe extern "C" fn(*const c_char, *mut c_void) -> *mut c_void,
    pub free_resolver: unsafe extern "C" fn(*mut c_void),
    pub get_base: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    pub lookup: unsafe extern "C" fn(*mut c_void, *const c_char, bool, *mut usize) -> *mut c_void,
    pub for_each: unsafe extern "C" fn(
        *mut c_void,
        Option<unsafe extern "C" fn(*const c_char, *mut c_void, usize, *mut c_void) -> bool>,
        *mut c_void,
    ),
    pub connect_companion: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub get_runtime: unsafe extern "C" fn() -> *const NativeRuntime,
}

#[repr(C)]
pub struct NativeRuntime {
    pub kind: c_int,
    pub api_version: c_int,
    pub register_module: Option<unsafe extern "C" fn(*const c_void) -> c_int>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NativeModule {
    pub target_api_version: c_int,
    pub on_loaded: Option<unsafe extern "C" fn(*mut c_void, *const NativeApi)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompanionModule {
    pub target_api_version: c_int,
    pub on_loaded: Option<unsafe extern "C" fn()>,
    pub on_connected: Option<unsafe extern "C" fn(c_int)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleRecord {
    pub root: PathBuf,
    pub library: PathBuf,
    pub fd: RawFd,
    pub dev: u64,
    pub ino: u64,
    pub has_companion: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bootstrap {
    pub role: u8,
    pub executable: PathBuf,
    pub executable_dev: u64,
    pub executable_ino: u64,
    pub companion: PathBuf,
    pub modules_root: PathBuf,
    pub control_fd: RawFd,
    pub modules: Vec<ModuleRecord>,
}

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub fn require_root() -> io::Result<()> {
    root_identity(unsafe { libc::getuid() }, unsafe { libc::geteuid() })
}

fn root_identity(real: u32, effective: u32) -> io::Result<()> {
    if real == 0 && effective == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native launch requires real and effective root",
        ))
    }
}

pub fn canonical_file(path: &Path, executable: bool) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid("path must be absolute"));
    }
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::metadata(&canonical)?;
    if !metadata.is_file()
        || metadata.mode() & 0o6000 != 0
        || executable && metadata.mode() & 0o111 == 0
    {
        return Err(invalid(
            "expected a regular file without setuid or setgid bits",
        ));
    }
    text_path(&canonical)?;
    Ok(canonical)
}

fn text_path(path: &Path) -> io::Result<&str> {
    let value = path.to_str().ok_or_else(|| invalid("path is not UTF-8"))?;
    if value.is_empty() || value.len() > 4096 || value.bytes().any(|b| b == 0 || b < 32) {
        return Err(invalid("invalid path length or control character"));
    }
    Ok(value)
}

pub fn owned_executable(modules_root: &Path, executable: &Path) -> io::Result<PathBuf> {
    let modules_root = fs::canonicalize(modules_root)?;
    let executable = canonical_file(executable, true)?;
    let relative = executable
        .strip_prefix(&modules_root)
        .map_err(|_| invalid("native executable is outside modules root"))?;
    let mut components = relative.components();
    let id = components
        .next()
        .ok_or_else(|| invalid("native executable has no owning module"))?;
    if components.next().is_none() {
        return Err(invalid(
            "native executable must be inside a module directory",
        ));
    }
    let module = modules_root.join(id);
    if !fs::symlink_metadata(&module)?.file_type().is_dir()
        || fs::canonicalize(&module)?.parent() != Some(modules_root.as_path())
    {
        return Err(invalid("native executable has no real direct child module"));
    }
    let property = canonical_file(&module.join("module.prop"), false)?;
    if !property.starts_with(&module) {
        return Err(invalid("owning module property escapes module"));
    }
    Ok(executable)
}

pub fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("file exceeds size limit"));
    }
    Ok(bytes)
}

pub fn elf_identity(path: &Path, executable: bool) -> io::Result<(u8, u16)> {
    let bytes = read_bounded(path, 128 * 1024 * 1024)?;
    let elf = flygisk_plt::elf::ElfFile::parse(&bytes)?;
    let kind = u16::from_le_bytes([bytes[16], bytes[17]]);
    if !matches!(kind, 2 | 3)
        || executable
            && !elf
                .program_headers
                .iter()
                .any(|p| p.kind == 3 && p.file_size > 1)
    {
        return Err(invalid(
            "native launch needs a dynamically linked ELF executable",
        ));
    }
    Ok((bytes[4], elf.machine))
}

fn marker(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

pub fn enabled(root: &Path) -> bool {
    !marker(&root.join("disable")) && !marker(&root.join("remove"))
}

pub fn module_library(root: &Path, input: &Path) -> io::Result<PathBuf> {
    if input
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(invalid("parent traversal in module library"));
    }
    let path = if input.is_absolute() {
        input.to_owned()
    } else {
        root.join(input)
    };
    let library = canonical_file(&path, false)?;
    if !library.starts_with(root) {
        return Err(invalid("native library escapes its module"));
    }
    Ok(library)
}

pub fn parse_manifest(text: &str) -> io::Result<Vec<(String, String, bool)>> {
    if text.len() > MAX_BYTES || text.contains('\0') {
        return Err(invalid("native manifest exceeds limits"));
    }
    let mut entries = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        let (selector, library, companion) = match fields.as_slice() {
            [selector, library] if *library != "companion" => (*selector, *library, false),
            [selector, "companion", library] | [selector, library, "companion"]
                if *library != "companion" =>
            {
                (*selector, *library, true)
            }
            _ => {
                return Err(invalid(format!(
                    "invalid zn_modules.txt line {}",
                    number + 1
                )))
            }
        };
        if fields.iter().any(|s| s.len() > 4096) || entries.len() >= 512 {
            return Err(invalid(format!(
                "invalid zn_modules.txt line {}",
                number + 1
            )));
        }
        if let Some(path) = selector.strip_prefix("path=") {
            if !Path::new(path).is_absolute() || path.is_empty() {
                return Err(invalid("path selector must be absolute"));
            }
        } else if let Some(name) = selector.strip_prefix("name=") {
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(invalid("invalid name selector"));
            }
        } else {
            return Err(invalid("unknown native manifest selector"));
        }
        entries.push((selector.to_owned(), library.to_owned(), companion));
    }
    Ok(entries)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitManifestIndex {
    pub names: BTreeSet<String>,
    pub paths: BTreeSet<PathBuf>,
}

impl InitManifestIndex {
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.paths.is_empty()
    }

    pub fn count(&self) -> usize {
        self.names.len() + self.paths.len()
    }

    pub fn matches_executable(&self, executable: &Path) -> bool {
        if self.paths.contains(executable) {
            return true;
        }
        executable
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| self.names.contains(name))
    }
}

pub fn collect_init_rules(
    modules_root: &Path,
    disabled: &[String],
) -> io::Result<(InitManifestIndex, Vec<String>)> {
    let modules_root = match fs::canonicalize(modules_root) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((InitManifestIndex::default(), Vec::new()));
        }
        Err(error) => return Err(error),
    };
    let mut directories = Vec::new();
    for (index, entry) in fs::read_dir(&modules_root)?.take(1025).enumerate() {
        let entry = entry?;
        if index >= 1024 {
            return Err(invalid("too many module directories"));
        }
        if !entry.file_type()?.is_dir() {
            continue;
        }
        directories.push(entry.path());
    }
    directories.sort();
    let mut index = InitManifestIndex::default();
    let mut warnings = Vec::new();
    for root in directories {
        let Some(id) = root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || id == "."
            || id == ".."
            || disabled.iter().any(|s| s == id)
            || !enabled(&root)
        {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&root) else {
            continue;
        };
        if canonical.parent() != Some(modules_root.as_path()) {
            warnings.push(format!("{id}: module directory escapes modules root"));
            continue;
        }
        let manifest = canonical.join("zn_modules.txt");
        if !marker(&manifest) {
            continue;
        }
        let entries = (|| -> io::Result<Vec<(String, String, bool)>> {
            let manifest = canonical_file(&manifest, false)?;
            if !manifest.starts_with(&canonical) {
                return Err(invalid("native manifest escapes module"));
            }
            let content = String::from_utf8(read_bounded(&manifest, MAX_BYTES)?)
                .map_err(|_| invalid("native manifest is not UTF-8"))?;
            parse_manifest(&content)
        })();
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                warnings.push(format!("{id}: {error}"));
                continue;
            }
        };
        for (selector, _, _) in entries {
            if let Some(path) = selector.strip_prefix("path=") {
                index.paths.insert(PathBuf::from(path));
                if let Ok(resolved) = fs::canonicalize(path) {
                    index.paths.insert(resolved);
                }
            } else if let Some(name) = selector.strip_prefix("name=") {
                index.names.insert(name.to_owned());
            }
        }
    }
    Ok((index, warnings))
}

pub fn select_modules_for_init(
    modules_root: &Path,
    executable: &Path,
    disabled: &[String],
) -> io::Result<(Vec<(PathBuf, bool)>, Vec<String>)> {
    let modules_root = fs::canonicalize(modules_root)?;
    let mut directories = Vec::new();
    for (index, entry) in fs::read_dir(&modules_root)?.take(1025).enumerate() {
        let entry = entry?;
        if index >= 1024 {
            return Err(invalid("too many module directories"));
        }
        if !entry.file_type()?.is_dir() {
            continue;
        }
        directories.push(entry.path());
    }
    directories.sort();
    let identity = elf_identity(executable, true)?;
    let mut libraries = BTreeMap::new();
    let mut warnings = Vec::new();
    for root in directories {
        let Some(id) = root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || id == "."
            || id == ".."
            || disabled.iter().any(|s| s == id)
            || !enabled(&root)
        {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(&root) else {
            continue;
        };
        if canonical.parent() != Some(modules_root.as_path()) {
            warnings.push(format!("{id}: module directory escapes modules root"));
            continue;
        }
        let manifest = canonical.join("zn_modules.txt");
        if !marker(&manifest) {
            continue;
        }
        let entries = (|| -> io::Result<Vec<(String, String, bool)>> {
            let manifest = canonical_file(&manifest, false)?;
            if !manifest.starts_with(&canonical) {
                return Err(invalid("native manifest escapes module"));
            }
            let content = String::from_utf8(read_bounded(&manifest, MAX_BYTES)?)
                .map_err(|_| invalid("native manifest is not UTF-8"))?;
            parse_manifest(&content)
        })();
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                warnings.push(format!("{id}: {error}"));
                continue;
            }
        };
        for (selector, library, companion) in entries {
            let matches = if let Some(path) = selector.strip_prefix("path=") {
                Path::new(path) == executable
                    || fs::canonicalize(path).ok().is_some_and(|p| p == executable)
            } else {
                executable.file_name().and_then(|s| s.to_str()) == selector.strip_prefix("name=")
            };
            if !matches {
                continue;
            }
            let library = match module_library(&canonical, Path::new(&library)) {
                Ok(path) => path,
                Err(error) => {
                    warnings.push(format!("{id}: {error}"));
                    continue;
                }
            };
            match elf_identity(&library, false) {
                Ok(lib_identity) if lib_identity == identity => {}
                Ok((2, 183)) | Ok((1, 40)) => {
                    // Multi-ABI zn_modules.txt manifests may list both ARM64 and ARM32 entries.
                    continue;
                }
                Ok(_) => {
                    warnings.push(format!("{id}: unsupported ELF architecture for {}", library.display()));
                    continue;
                }
                Err(error) => {
                    warnings.push(format!("{id}: {error}"));
                    continue;
                }
            }
            if libraries.len() >= MAX_MODULES && !libraries.contains_key(&library) {
                warnings.push(format!("{id}: native module limit ({MAX_MODULES}) reached"));
                break;
            }
            *libraries.entry(library).or_insert(false) |= companion;
        }
    }
    Ok((libraries.into_iter().collect(), warnings))
}

pub fn select_modules(
    modules_root: &Path,
    executable: &Path,
    disabled: &[String],
) -> io::Result<Vec<(PathBuf, bool)>> {
    let modules_root = fs::canonicalize(modules_root)?;
    let mut directories = Vec::new();
    for (index, entry) in fs::read_dir(&modules_root)?.take(1025).enumerate() {
        let entry = entry?;
        if index >= 1024 {
            return Err(invalid("too many module directories"));
        }
        if !entry.file_type()?.is_dir() {
            continue;
        }
        directories.push(entry.path());
    }
    directories.sort();
    let identity = elf_identity(executable, true)?;
    let mut libraries = BTreeMap::new();
    for root in directories {
        let Some(id) = root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || id == "."
            || id == ".."
            || disabled.iter().any(|s| s == id)
            || !enabled(&root)
        {
            continue;
        }
        let canonical = fs::canonicalize(&root)?;
        if canonical.parent() != Some(modules_root.as_path()) {
            return Err(invalid("module directory escapes modules root"));
        }
        let manifest = canonical.join("zn_modules.txt");
        if !marker(&manifest) {
            continue;
        }
        let manifest = canonical_file(&manifest, false)?;
        if !manifest.starts_with(&canonical) {
            return Err(invalid("native manifest escapes module"));
        }
        let content = String::from_utf8(read_bounded(&manifest, MAX_BYTES)?)
            .map_err(|_| invalid("native manifest is not UTF-8"))?;
        for (selector, library, companion) in parse_manifest(&content)? {
            let matches = if let Some(path) = selector.strip_prefix("path=") {
                fs::canonicalize(path).ok().is_some_and(|p| p == executable)
            } else {
                executable.file_name().and_then(|s| s.to_str()) == selector.strip_prefix("name=")
            };
            if !matches {
                continue;
            }
            let library = module_library(&canonical, Path::new(&library))?;
            if elf_identity(&library, false)? != identity {
                return Err(invalid(
                    "matching native module has the wrong ELF architecture",
                ));
            }
            *libraries.entry(library).or_insert(false) |= companion;
            if libraries.len() > MAX_MODULES {
                return Err(invalid("too many matching native libraries"));
            }
        }
    }
    Ok(libraries.into_iter().collect())
}

pub fn open_record(root: &Path, library: &Path) -> io::Result<(ModuleRecord, File)> {
    let path = module_library(root, library)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o6022 != 0 {
        return Err(invalid(
            "opened native library identity or permissions changed",
        ));
    }
    Ok((
        ModuleRecord {
            root: root.to_owned(),
            library: path,
            fd: file.as_raw_fd(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            has_companion: false,
        },
        file,
    ))
}

fn push_text(out: &mut Vec<u8>, value: &Path) -> io::Result<()> {
    let text = text_path(value)?;
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

impl Bootstrap {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = b"FGNATIVE\x02".to_vec();
        out.push(self.role);
        out.extend_from_slice(&self.control_fd.to_le_bytes());
        out.extend_from_slice(&self.executable_dev.to_le_bytes());
        out.extend_from_slice(&self.executable_ino.to_le_bytes());
        push_text(&mut out, &self.executable)?;
        push_text(&mut out, &self.companion)?;
        push_text(&mut out, &self.modules_root)?;
        if self.modules.len() > MAX_MODULES {
            return Err(invalid("too many bootstrap records"));
        }
        out.extend_from_slice(&(self.modules.len() as u32).to_le_bytes());
        for module in &self.modules {
            push_text(&mut out, &module.root)?;
            push_text(&mut out, &module.library)?;
            out.extend_from_slice(&module.fd.to_le_bytes());
            out.extend_from_slice(&module.dev.to_le_bytes());
            out.extend_from_slice(&module.ino.to_le_bytes());
            out.push(u8::from(module.has_companion));
        }
        if out.len() > MAX_BYTES {
            return Err(invalid("bootstrap exceeds limit"));
        }
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> io::Result<Self> {
        fn take<const N: usize>(bytes: &mut &[u8]) -> io::Result<[u8; N]> {
            if bytes.len() < N {
                return Err(invalid("truncated bootstrap"));
            }
            let (field, rest) = bytes.split_at(N);
            *bytes = rest;
            Ok(field.try_into().unwrap())
        }
        fn path(bytes: &mut &[u8]) -> io::Result<PathBuf> {
            let count = u32::from_le_bytes(take(bytes)?) as usize;
            if count > 4096 || bytes.len() < count {
                return Err(invalid("invalid bootstrap path length"));
            }
            let (text, rest) = bytes.split_at(count);
            *bytes = rest;
            let path = PathBuf::from(
                std::str::from_utf8(text).map_err(|_| invalid("bootstrap path is not UTF-8"))?,
            );
            text_path(&path)?;
            if !path.is_absolute()
                || path
                    .components()
                    .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
            {
                return Err(invalid("noncanonical bootstrap path"));
            }
            Ok(path)
        }
        if bytes.len() > MAX_BYTES || take::<9>(&mut bytes)? != *b"FGNATIVE\x02" {
            return Err(invalid("invalid native bootstrap magic or size"));
        }
        let role = take::<1>(&mut bytes)?[0];
        if !matches!(role, ROLE_HOST | ROLE_COMPANION | ROLE_INIT_HOST) {
            return Err(invalid("invalid native bootstrap role"));
        }
        let control_fd = i32::from_le_bytes(take(&mut bytes)?);
        let executable_dev = u64::from_le_bytes(take(&mut bytes)?);
        let executable_ino = u64::from_le_bytes(take(&mut bytes)?);
        let executable = path(&mut bytes)?;
        let companion = path(&mut bytes)?;
        let modules_root = path(&mut bytes)?;
        let count = u32::from_le_bytes(take(&mut bytes)?) as usize;
        if count > MAX_MODULES
            || role == ROLE_COMPANION && (count != 1 || !(3..=1_048_576).contains(&control_fd))
            || matches!(role, ROLE_HOST | ROLE_INIT_HOST) && control_fd != -1
        {
            return Err(invalid("invalid bootstrap descriptor or module count"));
        }
        let mut modules = Vec::new();
        let mut fds = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for _ in 0..count {
            let root = path(&mut bytes)?;
            let library = path(&mut bytes)?;
            let fd = i32::from_le_bytes(take(&mut bytes)?);
            let dev = u64::from_le_bytes(take(&mut bytes)?);
            let ino = u64::from_le_bytes(take(&mut bytes)?);
            let has_companion = match take::<1>(&mut bytes)?[0] {
                0 => false,
                1 => true,
                _ => return Err(invalid("invalid native companion flag")),
            };
            if root.parent() != Some(modules_root.as_path())
                || !library.starts_with(&root)
                || fd < 3
                || fd > 1_048_576
                || fd == control_fd
                || !fds.insert(fd)
                || !paths.insert(library.clone())
            {
                return Err(invalid("invalid or duplicate native module record"));
            }
            modules.push(ModuleRecord {
                root,
                library,
                fd,
                dev,
                ino,
                has_companion,
            });
        }
        if !bytes.is_empty() {
            return Err(invalid("trailing bootstrap data"));
        }
        Ok(Self {
            role,
            executable,
            executable_dev,
            executable_ino,
            companion,
            modules_root,
            control_fd,
            modules,
        })
    }

    pub fn validate(&self, role: u8) -> io::Result<()> {
        if self.role != role {
            return Err(invalid("native bootstrap role mismatch"));
        }
        if role == ROLE_INIT_HOST {
            let metadata = fs::metadata("/proc/self/exe")?;
            if metadata.dev() != self.executable_dev || metadata.ino() != self.executable_ino {
                return Err(invalid("native executable identity mismatch"));
            }
            for module in &self.modules {
                let mut st: libc::stat = unsafe { core::mem::zeroed() };
                if unsafe { libc::fstat(module.fd, &mut st) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32
                    || st.st_dev as u64 != module.dev
                    || st.st_ino as u64 != module.ino
                {
                    return Err(invalid("native library descriptor identity mismatch"));
                }
            }
            return Ok(());
        }
        require_root()?;
        let current = fs::canonicalize("/proc/self/exe")?;
        let metadata = fs::metadata(&current)?;
        if current != self.executable
            || metadata.dev() != self.executable_dev
            || metadata.ino() != self.executable_ino
        {
            return Err(invalid("native executable identity mismatch"));
        }
        if role == ROLE_HOST && owned_executable(&self.modules_root, &current)? != current {
            return Err(invalid("native executable ownership changed"));
        }
        if fs::canonicalize(&self.modules_root)? != self.modules_root {
            return Err(invalid("noncanonical modules root"));
        }
        canonical_file(&self.companion, true)?;
        for module in &self.modules {
            if fs::canonicalize(&module.root)? != module.root
                || !enabled(&module.root)
                || module_library(&module.root, &module.library)? != module.library
            {
                return Err(invalid("native module no longer enabled or confined"));
            }
            let path = fs::canonicalize(format!("/proc/self/fd/{}", module.fd))?;
            let metadata = fs::metadata(&path)?;
            if path != module.library
                || metadata.dev() != module.dev
                || metadata.ino() != module.ino
            {
                return Err(invalid("native library descriptor identity mismatch"));
            }
        }
        Ok(())
    }
}

pub fn sealed_bootstrap(data: &Bootstrap) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            b"flygisk-native\0".as_ptr().cast::<libc::c_char>(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        ) as RawFd
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&data.encode()?)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

pub fn read_bootstrap(fd: RawFd) -> io::Result<Bootstrap> {
    if !(3..=1_048_576).contains(&fd) {
        return Err(invalid("invalid bootstrap descriptor"));
    }
    let file = File::from(duplicate_fd(fd)?);
    let metadata = file.metadata()?;
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.len() > MAX_BYTES as u64
        || seals < 0
        || seals & required != required
    {
        return Err(invalid("bootstrap must be a root-owned sealed memfd"));
    }
    use std::os::unix::fs::FileExt;
    let mut bytes = vec![0; metadata.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    Bootstrap::decode(&bytes)
}

pub fn duplicate_fd(fd: RawFd) -> io::Result<OwnedFd> {
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(copy) })
    }
}

pub fn cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0
        || unsafe {
            libc::fcntl(
                fd,
                libc::F_SETFD,
                if enabled {
                    flags | libc::FD_CLOEXEC
                } else {
                    flags & !libc::FD_CLOEXEC
                },
            )
        } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub unsafe fn load_library(record: &ModuleRecord) -> io::Result<*mut c_void> {
    let name = CString::new(record.library.as_os_str().as_encoded_bytes())
        .map_err(|_| invalid("NUL in library path"))?;
    #[cfg(target_os = "android")]
    let handle = {
        #[repr(C)]
        struct Ext {
            flags: u64,
            reserved: *mut c_void,
            size: usize,
            relro: c_int,
            library: c_int,
            offset: i64,
            namespace: *mut c_void,
        }
        #[link(name = "android")]
        extern "C" {
            fn android_dlopen_ext(
                name: *const c_char,
                flags: c_int,
                ext: *const Ext,
            ) -> *mut c_void;
        }
        let ext = Ext {
            flags: 0x10,
            reserved: core::ptr::null_mut(),
            size: 0,
            relro: -1,
            library: record.fd,
            offset: 0,
            namespace: core::ptr::null_mut(),
        };
        android_dlopen_ext(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL, &ext)
    };
    #[cfg(not(target_os = "android"))]
    let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
    if handle.is_null() {
        return Err(io::Error::other("could not load native module library"));
    }
    Ok(handle)
}

pub fn executable_pointer(address: usize) -> bool {
    #[cfg(target_arch = "arm")]
    let address = address & !1;
    flygisk_plt::maps::self_maps().ok().is_some_and(|maps| {
        maps.iter()
            .any(|m| m.contains(address) && m.protection & libc::PROT_EXEC != 0)
    })
}

pub unsafe fn module_export<T: Copy>(
    handle: *mut c_void,
    name: &[u8],
    record: &ModuleRecord,
) -> io::Result<T> {
    let pointer = libc::dlsym(handle, name.as_ptr().cast());
    if pointer.is_null() {
        return Err(invalid("native module export is missing"));
    }
    let address = pointer as usize;
    let end = address
        .checked_add(core::mem::size_of::<T>())
        .ok_or_else(|| invalid("native export range overflow"))?;
    let maps = flygisk_plt::maps::self_maps()?;
    if !maps.iter().any(|m| {
        m.protection & libc::PROT_READ != 0
            && m.start <= address
            && end <= m.end
            && m.matches_file(record.dev as _, record.ino as _)
    }) {
        return Err(invalid(
            "native module export does not belong to its library",
        ));
    }
    Ok(core::ptr::read_unaligned(pointer.cast::<T>()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::atomic::{AtomicU64, Ordering},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static COUNT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "flygisk-native-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn bootstrap() -> Bootstrap {
        Bootstrap {
            role: ROLE_HOST,
            executable: "/module/bin/probe".into(),
            executable_dev: 1,
            executable_ino: 2,
            companion: "/module/bin/flygiskd".into(),
            modules_root: "/modules".into(),
            control_fd: -1,
            modules: vec![ModuleRecord {
                root: "/modules/test".into(),
                library: "/modules/test/native/lib.so".into(),
                fd: 7,
                dev: 1,
                ino: 3,
                has_companion: true,
            }],
        }
    }
    #[test]
    fn native_abi_sizes_match_both_pointer_models() {
        let pointer = core::mem::size_of::<*mut c_void>();
        assert_eq!(core::mem::size_of::<NativeApi>(), 10 * pointer);
        assert_eq!(core::mem::size_of::<NativeModule>(), 2 * pointer);
        assert_eq!(core::mem::offset_of!(NativeModule, on_loaded), pointer);
        assert_eq!(core::mem::size_of::<CompanionModule>(), 3 * pointer);
        assert_eq!(
            core::mem::offset_of!(CompanionModule, on_connected),
            2 * pointer
        );
    }
    #[test]
    fn root_requires_both_real_and_effective_identity() {
        assert!(root_identity(0, 0).is_ok());
        for pair in [(1000, 0), (0, 1000), (1000, 1000)] {
            assert!(root_identity(pair.0, pair.1).is_err());
        }
    }
    #[test]
    fn manifest_accepts_scopes_and_rejects_malformed_records() {
        assert_eq!(
            parse_manifest(
                "# comment\nname=probe native/module.so\npath=/module/probe companion /modules/a/module.so\nname=other native/other.so companion\n"
            )
            .unwrap(),
            vec![
                ("name=probe".into(), "native/module.so".into(), false),
                ("path=/module/probe".into(), "/modules/a/module.so".into(), true),
                ("name=other".into(), "native/other.so".into(), true),
            ]
        );
        for input in [
            "name= lib.so",
            "name=../probe lib.so",
            "path=relative lib.so",
            "unknown=x lib.so",
            "name=probe lib.so extra",
            "name=probe companion",
            "name=probe companion companion",
            "name=probe companion lib.so extra",
            "name=probe lib\0.so",
        ] {
            assert!(parse_manifest(input).is_err(), "{input:?}");
        }
        assert!(parse_manifest(&"x".repeat(MAX_BYTES + 1)).is_err());
    }
    #[test]
    fn library_rejects_parent_escape_external_absolute_and_symlink() {
        let temp = Temp::new();
        let root = temp.0.join("module");
        fs::create_dir(&root).unwrap();
        let outside = temp.0.join("outside.so");
        fs::write(&outside, b"not loaded").unwrap();
        symlink(&outside, root.join("link.so")).unwrap();
        for path in [
            Path::new("../outside.so"),
            outside.as_path(),
            Path::new("link.so"),
        ] {
            assert!(module_library(&root, path).is_err());
        }
        fs::write(root.join("own.so"), b"own").unwrap();
        assert_eq!(
            module_library(&root, Path::new("own.so")).unwrap(),
            root.join("own.so")
        );
    }
    #[test]
    fn rejects_non_executable_directory_and_special_modes() {
        let temp = Temp::new();
        let file = temp.0.join("probe");
        fs::write(&file, b"file").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(canonical_file(&file, true).is_err());
        assert!(canonical_file(&temp.0, true).is_err());
        for mode in [0o4755, 0o2755] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert!(canonical_file(&file, true).is_err());
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(canonical_file(&file, true).is_ok());
        assert!(elf_identity(&file, true).is_err());
        assert!(canonical_file(Path::new("relative"), true).is_err());
    }
    #[test]
    fn disabled_and_removed_markers_include_dangling_links() {
        let temp = Temp::new();
        assert!(enabled(&temp.0));
        symlink("missing", temp.0.join("disable")).unwrap();
        assert!(!enabled(&temp.0));
        fs::remove_file(temp.0.join("disable")).unwrap();
        fs::write(temp.0.join("remove"), b"").unwrap();
        assert!(!enabled(&temp.0));
    }
    #[test]
    fn bootstrap_roundtrip_and_rejects_truncation_trailing_and_duplicate_descriptors() {
        let valid = bootstrap();
        let bytes = valid.encode().unwrap();
        assert_eq!(Bootstrap::decode(&bytes).unwrap(), valid);
        for end in 0..bytes.len() {
            assert!(Bootstrap::decode(&bytes[..end]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Bootstrap::decode(&extra).is_err());
        let mut bad = valid.clone();
        bad.modules.push(bad.modules[0].clone());
        assert!(Bootstrap::decode(&bad.encode().unwrap()).is_err());
        bad = valid.clone();
        bad.modules[0].library = "/outside/lib.so".into();
        assert!(Bootstrap::decode(&bad.encode().unwrap()).is_err());
        bad = valid;
        bad.control_fd = 7;
        assert!(Bootstrap::decode(&bad.encode().unwrap()).is_err());
    }
    #[test]
    fn bootstrap_preserves_and_validates_companion_declarations() {
        for declared in [false, true] {
            let mut data = bootstrap();
            data.modules[0].has_companion = declared;
            let mut bytes = data.encode().unwrap();
            assert_eq!(Bootstrap::decode(&bytes).unwrap(), data);
            *bytes.last_mut().unwrap() = 2;
            assert!(Bootstrap::decode(&bytes).is_err());
            bytes = data.encode().unwrap();
            bytes[8] = 1;
            assert!(Bootstrap::decode(&bytes).is_err());
        }
    }
    #[test]
    fn bootstrap_rejects_wrong_role_count_and_oversized_input() {
        let mut data = bootstrap();
        data.role = ROLE_INIT_HOST;
        assert_eq!(Bootstrap::decode(&data.encode().unwrap()).unwrap(), data);
        data.role = 4;
        assert!(Bootstrap::decode(&data.encode().unwrap()).is_err());
        data.role = ROLE_COMPANION;
        data.control_fd = -1;
        assert!(Bootstrap::decode(&data.encode().unwrap()).is_err());
        data.control_fd = 1_048_577;
        assert!(Bootstrap::decode(&data.encode().unwrap()).is_err());
        assert!(Bootstrap::decode(&vec![0; MAX_BYTES + 1]).is_err());
    }
    #[test]
    fn init_manifest_index_collects_enabled_rules_and_skips_malformed_modules() {
        let temp = Temp::new();
        let modules = temp.0.join("modules");
        let good = modules.join("good");
        let bad = modules.join("bad");
        let disabled = modules.join("off");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&bad).unwrap();
        fs::create_dir_all(&disabled).unwrap();
        fs::write(
            good.join("zn_modules.txt"),
            "name=rss_hwm_reset companion lib64.so\npath=/system/bin/drmserver lib32.so companion\n",
        )
        .unwrap();
        fs::write(bad.join("zn_modules.txt"), "invalid-line\n").unwrap();
        fs::write(disabled.join("zn_modules.txt"), "name=ignored lib.so\n").unwrap();
        fs::write(disabled.join("disable"), b"").unwrap();
        let (index, warnings) = collect_init_rules(&modules, &[]).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(index.matches_executable(Path::new("/system/bin/rss_hwm_reset")));
        assert!(index.matches_executable(Path::new("/system/bin/drmserver")));
        assert!(!index.matches_executable(Path::new("/system/bin/ignored")));
        assert!(!index.matches_executable(Path::new("/system/bin/other")));
        let (filtered, _) = collect_init_rules(&modules, &["good".into()]).unwrap();
        assert!(filtered.is_empty());
    }
    #[test]
    fn bootstrap_fd_is_immutable_and_nonroot_owner_is_rejected() {
        let file = sealed_bootstrap(&bootstrap()).unwrap();
        let required =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } & required,
            required
        );
        assert!(unsafe { libc::write(file.as_raw_fd(), b"x".as_ptr().cast(), 1) } < 0);
        if unsafe { libc::geteuid() } != 0 {
            assert!(read_bootstrap(file.as_raw_fd()).is_err());
        }
        assert!(read_bootstrap(0).is_err());
    }
    #[test]
    fn selection_matches_name_and_path_once_and_honors_disable_config() {
        let temp = Temp::new();
        let executable = temp.0.join("probe");
        fs::copy("/proc/self/exe", &executable).unwrap();
        let modules = temp.0.join("modules");
        let root = modules.join("test");
        fs::create_dir_all(&root).unwrap();
        fs::copy("/proc/self/exe", root.join("module.so")).unwrap();
        fs::write(
            root.join("zn_modules.txt"),
            format!(
                "name=probe module.so\npath={} companion module.so\n",
                executable.display()
            ),
        )
        .unwrap();
        assert_eq!(
            select_modules(&modules, &executable, &[]).unwrap(),
            [(root.join("module.so"), true)]
        );
        assert_eq!(
            select_modules_for_init(&modules, &executable, &[]).unwrap(),
            (vec![(root.join("module.so"), true)], vec![])
        );
        fs::write(root.join("zn_modules.txt"), "name=probe module.so\n").unwrap();
        assert_eq!(
            select_modules(&modules, &executable, &[]).unwrap(),
            [(root.join("module.so"), false)]
        );
        assert!(select_modules(&modules, &executable, &["test".into()])
            .unwrap()
            .is_empty());
        fs::write(root.join("disable"), b"").unwrap();
        assert!(select_modules(&modules, &executable, &[])
            .unwrap()
            .is_empty());
    }
    #[test]
    fn executable_must_belong_to_real_module_even_when_owner_is_disabled() {
        let temp = Temp::new();
        let root = temp.0.join("modules");
        let owner = root.join("test");
        fs::create_dir_all(owner.join("bin")).unwrap();
        fs::write(owner.join("module.prop"), b"id=test\n").unwrap();
        let executable = owner.join("bin/probe");
        fs::copy("/proc/self/exe", &executable).unwrap();
        assert_eq!(owned_executable(&root, &executable).unwrap(), executable);
        fs::write(owner.join("disable"), b"").unwrap();
        assert!(owned_executable(&root, &executable).is_ok());
        assert!(owned_executable(&root, Path::new("/proc/self/exe")).is_err());
        let outside = temp.0.join("outside");
        fs::copy("/proc/self/exe", &outside).unwrap();
        assert!(owned_executable(&root, &outside).is_err());
        symlink(&outside, owner.join("escape")).unwrap();
        assert!(owned_executable(&root, &owner.join("escape")).is_err());
        symlink(&owner, root.join("alias")).unwrap();
        assert_eq!(
            owned_executable(&root, &root.join("alias/bin/probe")).unwrap(),
            executable
        );
        fs::copy("/proc/self/exe", root.join("loose")).unwrap();
        assert!(owned_executable(&root, &root.join("loose")).is_err());
    }
}
