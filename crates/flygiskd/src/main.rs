mod boot;
mod companion;
mod control;
mod daemon;
mod init_attach;
mod json;
mod modules;

use flygisk_abi::config::{FlygiskConfig, CONFIG_PATH, MODULES_ROOT};
use flygisk_ksu::{ksu, mount, nomount, KsuState};
use std::io;
use std::path::Path;

fn run() -> io::Result<Option<String>> {
    let mut args: Vec<_> = std::env::args().collect();
    let executable = Path::new(&args.remove(0))
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    if executable == "flygisk-ctl" {
        args.insert(0, "ctl".into());
    }
    if matches!(executable.as_str(), "flygisk-cp" | "flygisk-cp32")
        && args.first().is_none_or(|a| !matches!(a.as_str(), "companion" | "native-companion" | "native-run"))
    {
        args.insert(0, "companion".into());
    }
    match args.first().map(String::as_str) {
        Some("daemon") if args.len() == 1 => { daemon::run()?; Ok(None) }
        Some("companion") if args.len() == 3 && args[1] == "--abi" => {
            let abi = args[2].parse().map_err(|_| io::Error::other("invalid ABI"))?;
            companion::run(abi)?; Ok(None)
        }
        Some("native-run") => { flygisk_native_launcher::native_run(&args[1..])?; Ok(None) }
        Some("native-companion") => { flygisk_native_launcher::native_companion(&args[1..])?; Ok(None) }
        Some("init-tracer") => {
            if args.len() != 5 || args[1] != "--control-fd" || args[3] != "--parent-pid" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: flygiskd init-tracer --control-fd N --parent-pid PID",
                ));
            }
            let control_fd: i32 = args[2]
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid control fd"))?;
            let parent_pid: i32 = args[4]
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid parent pid"))?;
            flygisk_native_common::require_root()?;
            flygisk_ptracer::init_attach::run_init_tracer(
                parent_pid,
                control_fd,
                Path::new(MODULES_ROOT),
                Path::new(CONFIG_PATH),
            )?;
            Ok(None)
        }
        Some("ctl") => daemon::ctl(&args[1..]).map(Some),
        Some("boot") => boot::command(&args[1..]).map(Some),
        Some("mount") => {
            if args[1..].iter().any(|a| a != "--force" && a != "--dry-run") { return Err(io::Error::other("mount accepts --force and --dry-run")); }
            let force = args.iter().any(|a| a == "--force");
            let config = FlygiskConfig::load(Path::new(CONFIG_PATH));
            let metamodule = ksu::active_metamodule();
            if metamodule.as_deref() == Some("nomount") {
                let root = Path::new(MODULES_ROOT);
                let dry_run = args.iter().any(|a| a == "--dry-run");
                if dry_run {
                    return Ok(Some(json::object(&[
                        ("backend", json::string("nomount")),
                        ("dry_run", "true".into()),
                        ("modules", json::array(nomount::modules(root)?.iter().map(|(id, _)| json::string(id)))),
                    ])));
                }
                // NoMount initializes after this boot hook and owns metamount.sh.
                if !force {
                    return Ok(Some(json::object(&[
                        ("mounted", "false".into()),
                        ("backend", json::string("nomount")),
                        ("delegated", "true".into()),
                        ("reason", json::string("NoMount owns module redirection through metamount.sh")),
                    ])));
                }
                let state = nomount::NoMountState::detect(root, metamodule.as_deref());
                if !state.enabled || !state.available {
                    return Err(io::Error::other(state.error.unwrap_or_else(|| "NoMount is unavailable".into())));
                }
                let modules = nomount::execute(root)?;
                return Ok(Some(json::object(&[
                    ("mounted", "false".into()),
                    ("redirected", "true".into()),
                    ("backend", json::string("nomount")),
                    ("modules", json::array(modules.iter().map(|id| json::string(id)))),
                ])));
            }
            if !force && (metamodule.as_deref().is_some_and(|id| id != "flygisk") || !config.auto_mount_fallback) {
                return Ok(Some(json::object(&[("mounted", "false".into()), ("reason", json::string("another metamodule is active or automatic mounting is disabled"))])));
            }
            if !force {
                let root = flygisk_ksu::root::RootState::detect(&KsuState::detect());
                if matches!(root.kind, flygisk_ksu::root::RootKind::APatch | flygisk_ksu::root::RootKind::Magisk) {
                    return Ok(Some(json::object(&[
                        ("mounted", "false".into()), ("delegated", "true".into()),
                        ("backend", json::string(root.kind.as_str())),
                        ("reason", json::string("the root manager owns module mounting")),
                    ])));
                }
            }
            let plan = mount::plan(Path::new(MODULES_ROOT))?;
            if args.iter().any(|a| a == "--dry-run") {
                return Ok(Some(json::object(&[("dry_run", "true".into()), ("modules", json::array(plan.modules.iter().map(|s| json::string(s)))),
                    ("partitions", json::array(plan.partitions.keys().map(|s| json::string(s))))])));
            }
            let workdir = format!("/dev/.flygisk_mnt_{}", std::process::id());
            let report = mount::execute(&plan, Path::new(&workdir), &KsuState::detect())?;
            Ok(Some(json::object(&[("mounted", "true".into()), ("modules", json::array(report.modules.iter().map(|s| json::string(s)))),
                ("targets", json::array(report.mounted.iter().map(|p| json::string(&p.to_string_lossy()))))])))
        }
        Some("--version" | "version") => Ok(Some(json::object(&[("version", json::string(env!("CARGO_PKG_VERSION")))]))),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "usage: flygiskd native-run /absolute/executable [args...] | native-companion --bootstrap-fd N | daemon | companion --abi 64|32 | mount [--force] [--dry-run] | ctl <command> [args] | boot <command> [args]")),
    }
}

fn main() {
    match run() {
        Ok(Some(output)) => println!("{output}"),
        Ok(None) => {}
        Err(error) => {
            println!("{}", json::error(&error.to_string()));
            std::process::exit(1);
        }
    }
}
