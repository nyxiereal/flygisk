use crate::ksu::KsuState;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const PARTITIONS: [&str; 6] = ["system", "vendor", "product", "system_ext", "odm", "oem"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Directory {
        source: PathBuf,
        opaque: bool,
        children: BTreeMap<String, Node>,
    },
    File(PathBuf),
    Symlink {
        source: PathBuf,
        target: PathBuf,
    },
    Whiteout,
}

#[derive(Debug, Clone)]
pub struct MountPlan {
    pub modules: Vec<String>,
    pub partitions: BTreeMap<String, Node>,
    pub targets: BTreeMap<String, PathBuf>,
}

#[derive(Debug, Default)]
pub struct MountReport {
    pub modules: Vec<String>,
    pub mounted: Vec<PathBuf>,
}

pub fn merge_node(current: &mut Node, incoming: Node) {
    match (current, incoming) {
        (
            Node::Directory {
                source,
                opaque,
                children,
            },
            Node::Directory {
                source: new_source,
                opaque: new_opaque,
                children: new_children,
            },
        ) => {
            *source = new_source;
            if new_opaque {
                children.clear();
                *opaque = true;
            }
            for (name, node) in new_children {
                if let Some(old) = children.get_mut(&name) {
                    merge_node(old, node);
                } else {
                    children.insert(name, node);
                }
            }
        }
        (current, incoming) => *current = incoming,
    }
}

fn scan_node(path: &Path) -> io::Result<Node> {
    let metadata = fs::symlink_metadata(path)?;
    let ty = metadata.file_type();
    if ty.is_symlink() {
        Ok(Node::Symlink {
            source: path.to_owned(),
            target: fs::read_link(path)?,
        })
    } else if ty.is_dir() {
        let mut children = BTreeMap::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("module filename is not UTF-8"))?;
            if name != ".replace" {
                children.insert(name, scan_node(&entry.path())?);
            }
        }
        Ok(Node::Directory {
            source: path.to_owned(),
            opaque: path.join(".replace").exists() || has_opaque_xattr(path),
            children,
        })
    } else if ty.is_char_device() && metadata.rdev() == 0 {
        Ok(Node::Whiteout)
    } else if ty.is_file() {
        Ok(Node::File(path.to_owned()))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported module file {}", path.display()),
        ))
    }
}

pub fn enabled_modules(root: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut modules = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if ["disable", "remove"]
            .iter()
            .any(|name| path.join(name).exists())
        {
            continue;
        }
        let id = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("module id is not UTF-8"))?;
        modules.push((id, path));
    }
    modules.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(modules)
}

pub fn plan(modules_root: &Path) -> io::Result<MountPlan> {
    plan_at(modules_root, Path::new("/"))
}

pub fn plan_at(modules_root: &Path, target_root: &Path) -> io::Result<MountPlan> {
    let mut result = MountPlan {
        modules: Vec::new(),
        partitions: BTreeMap::new(),
        targets: BTreeMap::new(),
    };
    for partition in PARTITIONS {
        let direct = target_root.join(partition);
        let nested = target_root.join("system").join(partition);
        let target = if partition == "system" || direct.is_dir() {
            direct
        } else {
            nested
        };
        let target = fs::canonicalize(&target).unwrap_or(target);
        result.targets.insert(partition.to_owned(), target);
    }
    for (id, path) in enabled_modules(modules_root)? {
        if path.join("skip_mount").exists() {
            continue;
        }
        let mut nodes = BTreeMap::new();
        if path.join("system").is_dir() {
            let mut system = scan_node(&path.join("system"))?;
            if let Node::Directory { children, .. } = &mut system {
                for partition in &PARTITIONS[1..] {
                    if target_root.join(partition).is_dir() {
                        if let Some(node) = children.remove(*partition) {
                            nodes.insert((*partition).to_owned(), node);
                        }
                    }
                }
            }
            nodes.insert("system".to_owned(), system);
        }
        for partition in &PARTITIONS[1..] {
            let src = path.join(partition);
            if let Ok(meta) = fs::symlink_metadata(&src) {
                if meta.file_type().is_symlink() {
                    // KernelSU modules commonly symlink `<partition> -> system/<partition>`.
                    if let Ok(target) = fs::read_link(&src) {
                        let expected = Path::new("system").join(partition);
                        if target == expected
                            || target == Path::new("./system").join(partition)
                            || fs::canonicalize(&src).ok()
                                == fs::canonicalize(path.join(&expected)).ok()
                        {
                            continue;
                        }
                    }
                }
                let incoming = scan_node(&src)?;
                if let Some(old) = nodes.get_mut(*partition) {
                    merge_node(old, incoming);
                } else {
                    nodes.insert((*partition).to_owned(), incoming);
                }
            }
        }
        if nodes.is_empty() {
            continue;
        }
        result.modules.push(id);
        for (partition, node) in nodes {
            if !matches!(node, Node::Directory { .. }) {
                return Err(io::Error::other(format!(
                    "module partition {partition} must be a directory"
                )));
            }
            if let Some(old) = result.partitions.get_mut(&partition) {
                merge_node(old, node);
            } else {
                result.partitions.insert(partition, node);
            }
        }
    }
    Ok(result)
}

fn cpath(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(Into::into)
}

fn has_opaque_xattr(path: &Path) -> bool {
    let Ok(c_path) = cpath(path) else {
        return false;
    };
    let mut buf = [0u8; 4];
    let n = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            c"trusted.overlay.opaque".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    n == 1 && buf[0] == b'y'
}

fn mount_call(
    source: Option<&Path>,
    target: &Path,
    ty: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let src = source.map(cpath).transpose()?;
    let target = cpath(target)?;
    let ty = ty.map(CString::new).transpose()?;
    let data = data.map(CString::new).transpose()?;
    let result = unsafe {
        libc::mount(
            src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            target.as_ptr(),
            ty.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            flags,
            data.as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn detach(path: &Path) -> io::Result<()> {
    let path = cpath(path)?;
    if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn selinux_label(path: &Path) -> io::Result<Vec<u8>> {
    let path = cpath(path)?;
    let name = c"security.selinux";
    let mut buffer = vec![0u8; 4096];
    let n = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(n as usize);
    Ok(buffer)
}

pub fn set_selinux_label(path: &Path, label: &[u8]) -> io::Result<()> {
    let path = cpath(path)?;
    if unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            c"security.selinux".as_ptr(),
            label.as_ptr().cast(),
            label.len(),
            0,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn copy_metadata(source: &Path, destination: &Path, fallback: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    let destination_c = cpath(destination)?;
    if unsafe { libc::lchown(destination_c.as_ptr(), metadata.uid(), metadata.gid()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if !metadata.file_type().is_symlink() {
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(metadata.mode() & 0o7777),
        )?;
    }
    let label = selinux_label(source)
        .or_else(|_| selinux_label(fallback))
        .unwrap_or_else(|_| b"u:object_r:system_file:s0\0".to_vec());
    set_selinux_label(destination, &label)
}

fn mirror(
    source: &Path,
    destination: &Path,
    target: &Path,
    registrations: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(source)?, destination)?;
        copy_metadata(source, destination, source)?;
    } else {
        if meta.is_dir() {
            fs::create_dir(destination)?;
        } else if meta.is_file() {
            fs::File::create(destination)?;
        } else {
            return Err(io::Error::other(format!(
                "cannot mirror {}",
                source.display()
            )));
        }
        mount_call(
            Some(source),
            destination,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        registrations.insert(target.to_owned());
    }
    Ok(())
}

fn stage(
    node: &Node,
    real: &Path,
    output: &Path,
    target: &Path,
    registrations: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    match node {
        Node::Whiteout => Ok(()),
        Node::File(source) => {
            let parent = real.parent().unwrap_or(real);
            let label = selinux_label(real)
                .or_else(|_| selinux_label(parent))
                .unwrap_or_else(|_| b"u:object_r:system_file:s0\0".to_vec());
            if selinux_label(source).ok().as_deref() != Some(label.as_slice()) {
                set_selinux_label(source, &label)?;
            }
            fs::File::create(output)?;
            // A bind mount preserves the module file's ownership, mode and label.
            mount_call(Some(source), output, None, libc::MS_BIND, None)?;
            registrations.insert(target.to_owned());
            Ok(())
        }
        Node::Symlink {
            source,
            target: link,
        } => {
            std::os::unix::fs::symlink(link, output)?;
            copy_metadata(source, output, real.parent().unwrap_or(real))
        }
        Node::Directory {
            source,
            opaque,
            children,
        } => {
            fs::create_dir(output)?;
            if !opaque && fs::symlink_metadata(real).is_ok_and(|m| m.is_dir()) {
                for entry in fs::read_dir(real)? {
                    let entry = entry?;
                    if !children.contains_key(entry.file_name().to_string_lossy().as_ref()) {
                        mirror(
                            &entry.path(),
                            &output.join(entry.file_name()),
                            &target.join(entry.file_name()),
                            registrations,
                        )?;
                    }
                }
            }
            for (name, child) in children {
                stage(
                    child,
                    &real.join(name),
                    &output.join(name),
                    &target.join(name),
                    registrations,
                )?;
            }
            copy_metadata(
                if fs::symlink_metadata(real).is_ok_and(|m| m.is_dir()) {
                    real
                } else {
                    source
                },
                output,
                real.parent().unwrap_or(real),
            )
        }
    }
}

struct WorkMount(PathBuf);
impl Drop for WorkMount {
    fn drop(&mut self) {
        let _ = detach(&self.0);
        let _ = fs::remove_dir(&self.0);
    }
}

fn register_mounts(
    targets: &BTreeSet<PathBuf>,
    mut add: impl FnMut(&Path) -> io::Result<bool>,
    mut remove: impl FnMut(&Path) -> io::Result<()>,
    notify: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut created = Vec::new();
    let result = (|| {
        for target in targets {
            if add(target)? {
                created.push(target);
            }
        }
        notify()
    })();
    if result.is_err() {
        for target in created.into_iter().rev() {
            let _ = remove(target);
        }
    }
    result
}

pub fn execute(plan: &MountPlan, workdir: &Path, ksu: &KsuState) -> io::Result<MountReport> {
    if plan.partitions.is_empty() {
        return Ok(MountReport {
            modules: plan.modules.clone(),
            mounted: Vec::new(),
        });
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mount requires root",
        ));
    }
    // create_dir rejects an existing path, including a symlink or an earlier staging mount.
    fs::create_dir(workdir)?;
    if let Err(error) = mount_call(
        Some(Path::new("flygisk")),
        workdir,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0700"),
    ) {
        let _ = fs::remove_dir(workdir);
        return Err(error);
    }
    let _work = WorkMount(workdir.to_owned());
    mount_call(None, workdir, None, libc::MS_PRIVATE | libc::MS_REC, None)?;
    let mut registrations = BTreeSet::new();
    for (partition, node) in &plan.partitions {
        let target = &plan.targets[partition];
        if !target.is_dir() {
            return Err(io::Error::other(format!(
                "partition {} is unavailable",
                target.display()
            )));
        }
        stage(
            node,
            target,
            &workdir.join(partition),
            target,
            &mut registrations,
        )?;
        registrations.insert(target.to_owned());
    }
    let mut mounted = Vec::new();
    let mut partitions: Vec<_> = plan.partitions.keys().collect();
    // Publish parents first so a later /system bind does not cover /system/vendor.
    partitions.sort_by_key(|partition| plan.targets[*partition].components().count());
    let operation = (|| {
        for partition in partitions {
            let target = &plan.targets[partition];
            mount_call(
                Some(&workdir.join(partition)),
                target,
                None,
                libc::MS_BIND | libc::MS_REC,
                None,
            )?;
            mounted.push(target.clone());
        }
        register_mounts(
            &registrations,
            |path| ksu.add_try_umount_owned(path),
            |path| ksu.del_try_umount(path),
            || ksu.notify_module_mounted(),
        )
    })();
    if let Err(error) = operation {
        for target in mounted.iter().rev() {
            let _ = detach(target);
        }
        return Err(error);
    }
    Ok(MountReport {
        modules: plan.modules.clone(),
        mounted,
    })
}

pub fn mount_modules(
    modules_root: &Path,
    workdir: &Path,
    ksu: &KsuState,
) -> io::Result<MountReport> {
    execute(&plan(modules_root)?, workdir, ksu)
}

pub fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_rollback_preserves_entries_owned_by_earlier_operations() {
        let targets = ["a-existing", "b-new", "c-later"]
            .map(PathBuf::from)
            .into_iter()
            .collect();
        for fail_during_add in [false, true] {
            let mut removed = Vec::new();
            let result = register_mounts(
                &targets,
                |path| match path.to_str().unwrap() {
                    "b-new" => Ok(true),
                    "c-later" if fail_during_add => Err(io::Error::other("add failed")),
                    _ => Ok(false),
                },
                |path| {
                    removed.push(path.to_owned());
                    Ok(())
                },
                || Err(io::Error::other("notify failed")),
            );
            assert!(result.is_err());
            assert_eq!(removed, [PathBuf::from("b-new")]);
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "flygisk-mount-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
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
    fn dir(opaque: bool, children: &[(&str, Node)]) -> Node {
        Node::Directory {
            source: PathBuf::from("/module"),
            opaque,
            children: children
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        }
    }
    fn file(name: &str) -> Node {
        Node::File(name.into())
    }

    #[test]
    fn merging_preserves_siblings_and_last_file_wins() {
        let mut node = dir(false, &[("a", file("old")), ("b", file("keep"))]);
        merge_node(&mut node, dir(false, &[("a", file("new"))]));
        if let Node::Directory { children, .. } = node {
            assert_eq!(children["a"], file("new"));
            assert_eq!(children["b"], file("keep"));
        } else {
            panic!();
        }
    }

    #[test]
    fn replace_clears_earlier_children_and_remains_opaque() {
        let mut node = dir(false, &[("old", file("old"))]);
        merge_node(&mut node, dir(true, &[("new", file("new"))]));
        merge_node(&mut node, dir(false, &[("later", file("later"))]));
        if let Node::Directory {
            opaque, children, ..
        } = node
        {
            assert!(opaque);
            assert!(!children.contains_key("old"));
            assert_eq!(children.len(), 2);
        } else {
            panic!();
        }
    }

    #[test]
    fn whiteout_overrides_file_and_can_be_replaced() {
        let mut node = file("a");
        merge_node(&mut node, Node::Whiteout);
        assert_eq!(node, Node::Whiteout);
        merge_node(&mut node, file("b"));
        assert_eq!(node, file("b"));
    }

    #[test]
    fn plan_skips_disabled_and_splits_system_vendor() {
        let temp = Temp::new();
        let modules = temp.0.join("modules");
        let real = temp.0.join("root");
        fs::create_dir_all(real.join("system")).unwrap();
        fs::create_dir_all(real.join("vendor")).unwrap();
        for id in ["a", "b", "disabled", "skip"] {
            fs::create_dir_all(modules.join(id).join("system/vendor/etc")).unwrap();
            fs::write(modules.join(id).join("system/vendor/etc/test"), id).unwrap();
        }
        fs::write(modules.join("disabled/disable"), "").unwrap();
        fs::write(modules.join("skip/skip_mount"), "").unwrap();
        fs::write(modules.join("a/system/vendor/etc/.replace"), "").unwrap();
        let plan = plan_at(&modules, &real).unwrap();
        assert_eq!(plan.modules, ["a", "b"]);
        let Node::Directory { children, .. } = &plan.partitions["vendor"] else {
            panic!();
        };
        let Node::Directory {
            children, opaque, ..
        } = &children["etc"]
        else {
            panic!();
        };
        assert!(*opaque);
        assert_eq!(children.len(), 1);
        assert_eq!(
            children["test"],
            Node::File(modules.join("b/system/vendor/etc/test"))
        );
    }

    #[test]
    fn module_id_cannot_traverse_paths() {
        assert!(valid_module_id("test-module_1.2"));
        assert!(!valid_module_id("../etc"));
        assert!(!valid_module_id(".."));
    }

    #[test]
    fn canonicalizes_partition_symlinks_and_merges_both_module_layouts() {
        let temp = Temp::new();
        let root = temp.0.join("root");
        let modules = temp.0.join("modules");
        fs::create_dir_all(root.join("system/vendor/etc")).unwrap();
        std::os::unix::fs::symlink("system/vendor", root.join("vendor")).unwrap();
        fs::create_dir_all(modules.join("a/system/vendor/etc")).unwrap();
        fs::create_dir_all(modules.join("a/vendor/etc")).unwrap();
        fs::write(modules.join("a/system/vendor/etc/first"), "1").unwrap();
        fs::write(modules.join("a/vendor/etc/second"), "2").unwrap();
        let plan = plan_at(&modules, &root).unwrap();
        assert_eq!(plan.targets["vendor"], root.join("system/vendor"));
        let Node::Directory { children, .. } = &plan.partitions["vendor"] else {
            panic!()
        };
        let Node::Directory { children, .. } = &children["etc"] else {
            panic!()
        };
        assert!(children.contains_key("first"));
        assert!(children.contains_key("second"));
    }
}
