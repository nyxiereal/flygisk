mod cli;
mod server;

use flygisk_api::{ABI_VERSION, Callback, ENTRY_SYMBOL, EntryPoint, ModuleDescriptor, STATUS_OK};
use libloading::Library;
use serde_json::{Value, json};
use std::{hint::black_box, path::Path, process::ExitCode, time::Instant};

type LabResult<T> = Result<T, Box<dyn std::error::Error>>;

struct LoadedModule {
    _library: Library,
    name: String,
    callback: Callback,
}

impl LoadedModule {
    fn load(path: &Path) -> LabResult<Self> {
        let path = path
            .canonicalize()
            .map_err(|error| format!("cannot resolve module {}: {error}", path.display()))?;
        // Only the path explicitly supplied by the caller is loaded, with its native privileges.
        let library = unsafe { Library::new(&path) }
            .map_err(|error| format!("cannot load module {}: {error}", path.display()))?;
        let mut descriptor = ModuleDescriptor::empty();
        {
            // This symbol's signature is part of the trusted module's ABI contract.
            let entry = unsafe { library.get::<EntryPoint>(ENTRY_SYMBOL) }
                .map_err(|error| format!("module entry point is missing: {error}"))?;
            let status =
                unsafe { entry(ABI_VERSION, &mut descriptor, size_of::<ModuleDescriptor>()) };
            if status != STATUS_OK {
                return Err(format!("module negotiation failed with status {status}").into());
            }
        }
        let (name, callback) = descriptor.validate()?;
        Ok(Self {
            _library: library,
            name: name.to_owned(),
            callback,
        })
    }

    fn call(&self, input: u64) -> LabResult<u64> {
        let mut output = 0;
        // The library stays owned by self, and this output remains writable for the call.
        let status = unsafe { (self.callback)(input, &mut output) };
        if status != STATUS_OK {
            return Err(format!("module callback failed with status {status}").into());
        }
        Ok(output)
    }

    fn measure(&self, iterations: u64) -> LabResult<Value> {
        let mut checksum = 0_u64;
        let start = Instant::now();
        for input in 0..iterations {
            let output = self.call(black_box(input))?;
            checksum = checksum.rotate_left(1) ^ black_box(output);
        }
        let elapsed_ns = u64::try_from(start.elapsed().as_nanos())?;
        black_box(checksum);
        Ok(json!({
            "schema_version": 1,
            "module": { "name": self.name, "abi_version": ABI_VERSION },
            "platform": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH },
            "benchmark": {
                "iterations": iterations,
                "elapsed_ns": elapsed_ns,
                "ns_per_call": elapsed_ns as f64 / iterations as f64,
                "checksum": format!("{checksum:016x}")
            },
            "process": { "pid": std::process::id(), "rss_bytes": rss_bytes() },
            "scope": "explicit-process"
        }))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rss_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    // sysconf has no pointer arguments and returns a positive page size or an error.
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    pages.checked_mul(page_size)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn rss_bytes() -> Option<u64> {
    None
}

fn run() -> LabResult<()> {
    use std::io::Write;
    let arguments = std::env::args_os()
        .skip(1)
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| "arguments must be UTF-8")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let config = match cli::parse(arguments)? {
        cli::Command::Help => {
            std::io::stdout().lock().write_all(cli::HELP.as_bytes())?;
            return Ok(());
        }
        cli::Command::Execute(config) => config,
    };
    let module = LoadedModule::load(&config.module)?;
    let report = module.measure(config.iterations)?;
    let report = serde_json::to_vec_pretty(&report)?;
    if config.serve {
        server::serve(config.port, &report)?;
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&report)?;
        stdout.write_all(b"\n")?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("flygisk-lab: {error}");
            ExitCode::FAILURE
        }
    }
}
