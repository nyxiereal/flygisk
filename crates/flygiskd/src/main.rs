mod companion;
mod control;
mod daemon;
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
        && args.first().is_none_or(|a| a != "companion")
    {
        args.insert(0, "companion".into());
    }
    match args.first().map(String::as_str) {
        Some("daemon") if args.len() == 1 => { daemon::run()?; Ok(None) }
        Some("companion") if args.len() == 3 && args[1] == "--abi" => {
            let abi = args[2].parse().map_err(|_| io::Error::other("invalid ABI"))?;
            companion::run(abi)?; Ok(None)
        }
        Some("ctl") => daemon::ctl(&args[1..]).map(Some),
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
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "usage: flygiskd daemon | companion --abi 64|32 | mount [--force] [--dry-run] | ctl <command> [args]")),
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
