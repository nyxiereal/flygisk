use std::path::PathBuf;

pub const DEFAULT_ITERATIONS: u64 = 100_000;
pub const MAX_ITERATIONS: u64 = 10_000_000;
pub const HELP: &str = "flygisk-lab: explicitly load a trusted native test module

Usage:
  flygisk-lab run --module PATH [--iterations N]
  flygisk-lab serve --module PATH [--iterations N] [--port PORT]
  flygisk-lab --help

Iterations default to 100000 and must be 1..=10000000.
Serve binds 127.0.0.1 only; the default port is 8787.
The module runs with the laboratory process's full privileges.
Timing includes callback dispatch, status checks, and checksum work; no warmup.
";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Execute(Config),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub serve: bool,
    pub module: PathBuf,
    pub iterations: u64,
    pub port: u16,
}

pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let arguments: Vec<_> = arguments.into_iter().collect();
    if arguments.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(Command::Help);
    }
    let mut args = arguments.into_iter();
    let serve = match args.next().as_deref() {
        Some("run") => false,
        Some("serve") => true,
        Some(other) => return Err(format!("unknown command: {other}")),
        None => return Err("a run or serve command is required; see --help".into()),
    };
    let mut module = None;
    let mut iterations = None;
    let mut port = None;
    while let Some(flag) = args.next() {
        if !matches!(flag.as_str(), "--module" | "--iterations" | "--port") {
            return Err(format!("unknown option: {flag}"));
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--module" => {
                if module.is_some() || value.is_empty() || value.starts_with("--") {
                    return Err("--module requires one nonempty path".into());
                }
                module = Some(PathBuf::from(value));
            }
            "--iterations" => {
                if iterations.is_some() {
                    return Err("duplicate --iterations".into());
                }
                let count = value
                    .parse::<u64>()
                    .map_err(|_| "invalid iteration count")?;
                if !(1..=MAX_ITERATIONS).contains(&count) {
                    return Err(format!("iterations must be 1..={MAX_ITERATIONS}"));
                }
                iterations = Some(count);
            }
            "--port" => {
                if !serve || port.is_some() {
                    return Err("--port is allowed once with serve".into());
                }
                let number = value.parse::<u16>().map_err(|_| "invalid port")?;
                if number == 0 {
                    return Err("port must be 1..=65535".into());
                }
                port = Some(number);
            }
            _ => return Err(format!("unknown option: {flag}")),
        }
    }
    Ok(Command::Execute(Config {
        serve,
        module: module.ok_or("--module PATH is required")?,
        iterations: iterations.unwrap_or(DEFAULT_ITERATIONS),
        port: port.unwrap_or(8787),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(input: &str) -> Result<Command, String> {
        parse(input.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn parses_defaults_and_limits() {
        let Command::Execute(config) = args("run --module sample.so").unwrap() else {
            panic!()
        };
        assert_eq!(config.iterations, DEFAULT_ITERATIONS);
        assert!(!config.serve);
        assert!(args("run --module sample.so --iterations 1").is_ok());
        assert!(args("serve --module sample.so --iterations 10000000 --port 65535").is_ok());
        for value in ["0", "10000001", "18446744073709551616", "-1", "x"] {
            assert!(args(&format!("run --module sample.so --iterations {value}")).is_err());
        }
    }

    #[test]
    fn rejects_missing_duplicate_and_unknown_arguments() {
        for input in [
            "",
            "other",
            "run",
            "run --module",
            "run --module --iterations 1",
            "run --module a --module b",
            "run --module a --iterations 1 --iterations 2",
            "serve --module a --port 8787 --port 8788",
            "run --module a --unknown b",
            "run --module a --port 8787",
            "serve --module a --port 0",
            "serve --module a --port 65536",
            "run --module a extra",
        ] {
            assert!(args(input).is_err(), "accepted {input}");
        }
        assert_eq!(args("--help").unwrap(), Command::Help);
        assert_eq!(args("serve --help").unwrap(), Command::Help);
    }
}
