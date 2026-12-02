<img src="assets/icon.svg" width="64" height="64" alt="">

# Flygisk Lab

Flygisk Lab is a Rust runtime and versioned C ABI experiment that loads one explicit, trusted native module inside a standalone test process, measures a fixed benchmark loop, and writes or serves the measured report.

## Scope and limits

Flygisk Lab runs inside its own explicit test process (`scope: "explicit-process"`). It does not implement Zygisk, cannot load existing Zygisk modules, and performs no zygote injection, process hooking, stealth, root hiding, detector evasion, or third-party process modification.

Trusted native modules run directly inside the `flygisk-lab` process without a sandbox. Load only modules you built or inspect yourself.

When packaged as a KernelSU or KOWSU module, the root manager runs `customize.sh` and `action.sh` with its own privileges. Those scripts launch `flygisk-lab`, and the sample module still runs only inside that standalone `flygisk-lab` process.

Within that standalone boundary, the project is open to experiments with Rust C ABI layouts, module versioning, calling conventions, serialization, benchmarks, and Android arm64 device runs.

## Rust runtime and module format

The Rust workspace builds two main artifacts:

- `target/release/flygisk-lab`: the standalone CLI runner and HTTP report server.
- `target/release/libflygisk_sample.so`: a sample native module exporting the versioned C ABI symbols expected by the runtime.

At startup, `flygisk-lab` opens the module path you pass on the command line, calls its v1 negotiation entrypoint, checks the returned descriptor, runs the requested iteration count, and emits a JSON report. The entrypoint must already follow the v1 signature. A reported ABI mismatch stops execution before the benchmark callback runs.

## Host commands

Build the release workspace:

```bash
cargo build --release --workspace
```

Run the sample module benchmark and print or write its measured report:

```bash
target/release/flygisk-lab run --module target/release/libflygisk_sample.so --iterations 100000
```

Run the benchmark once and serve the local WebUI and immutable JSON report on port 8787:

```bash
target/release/flygisk-lab serve --module target/release/libflygisk_sample.so --iterations 100000 --port 8787
```

## Android device scripts

The build requires the Android NDK and the `aarch64-linux-android` Rust standard library. Set `ANDROID_HOME` to your SDK directory or `ANDROID_NDK_HOME` to the NDK directory. The script targets Android API 26 and later. With rustup, run `rustup target add aarch64-linux-android`. With Arch's Rust package, install matching `rust-src`; the script uses Cargo's experimental `build-std` mode for this fallback.

For arm64 Android device runs, the repository provides helper scripts:

```bash
scripts/build-android.sh
scripts/test-android.sh <SERIAL>
```

The test script runs the arm64 binary and sample module on the device identified by `<SERIAL>` and writes the measured output to `artifacts/android-arm64/report.json`.

## KernelSU and KOWSU module

You can package the Android arm64 build as a standard KernelSU or KOWSU module with a native WebUI.

Build the Android binaries first, then create the module archive:

```bash
scripts/build-android.sh
scripts/package-ksu.sh
```

`scripts/package-ksu.sh` reads `artifacts/android-arm64/flygisk-lab` and `artifacts/android-arm64/libflygisk_sample.so` and writes `artifacts/android-arm64/flygisk-lab-ksu.zip`.

The module archive contains these files:

- `module.prop`
- `action.sh`
- `customize.sh`
- `skip_mount`
- `bin/flygisk-lab`
- `bin/libflygisk_sample.so`
- `webroot/index.html`
- `webroot/style.css`
- `webroot/app.js`

The zip archive omits `webroot/report.json`. During installation, `customize.sh` checks for ARM64 and Android 8 or later, sets executable permissions, and runs `action.sh` to generate the initial `webroot/report.json`. Each run of `action.sh` executes `flygisk-lab` with `bin/libflygisk_sample.so` for 100,000 iterations, writes the output to a temporary file, and atomically replaces `webroot/report.json`.

The module includes `skip_mount` and installs no boot scripts or background HTTP listener. The WebUI reads only static files and `./report.json`. It never runs privileged shell commands or calls the KernelSU JavaScript bridge.

To install and use the module in Supermanager:

1. Open Modules, choose Install, and select `artifacts/android-arm64/flygisk-lab-ksu.zip`.
2. Reboot if the manager requests it.
3. Tap Open on Flygisk Lab to view the saved report in the native WebUI.
4. Tap Action on Flygisk Lab to generate a new measurement, then tap Open or Reload report to display the updated result.

## Web interface

The same static WebUI runs in both the standalone HTTP server and the native KernelSU or KOWSU module.

The `serve` command exposes the static UI and the report from the completed run on four local paths:

- `/`: `web/index.html`
- `/style.css`: `web/style.css`
- `/app.js`: `web/app.js`
- `/api/report`: measured JSON report for that run

In the packaged module, `scripts/package-ksu.sh` adds `data-report-source="module"` to `webroot/index.html` so `webroot/app.js` reads `./report.json` instead of `/api/report`.

The WebUI uses plain HTML, CSS, and JavaScript with no framework, build step, Node dependency, or external network requests. The Reload report button re-reads the saved report without rerunning the module. In the root manager, use the Action button to generate a new measurement, then open the WebUI or tap Reload report to display it.

The UI and report display measured values from the standalone process only. They make no stealth, root-hiding, detection, or comparative performance claims.

## Report JSON schema

`GET /api/report`, `artifacts/android-arm64/report.json`, and the module's `webroot/report.json` use schema version 1:

```json
{
  "schema_version": 1,
  "module": {
    "name": "string",
    "abi_version": 1
  },
  "platform": {
    "os": "linux",
    "arch": "x86_64"
  },
  "benchmark": {
    "iterations": 100000,
    "elapsed_ns": 1234567,
    "ns_per_call": 12.34567,
    "checksum": "string"
  },
  "process": {
    "pid": 12345,
    "rss_bytes": 4194304
  },
  "scope": "explicit-process"
}
```

`process.rss_bytes` is an integer byte count when the platform exposes process RSS, or `null` when unavailable.

`ns_per_call` divides the measured loop duration by its iteration count. It includes callback dispatch, status checks, checksum updates, and loop overhead. Module loading and report generation are outside the timed interval. The benchmark has no warmup and does not measure isolated callback latency.
