#!/usr/bin/env python3
"""Check repeated device measurements and deterministic module results."""

import json
import math
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive_integer(value):
    return type(value) is int and 0 < value <= 2**64 - 1


def validate(paths):
    if not paths:
        raise ValueError("Pass at least one benchmark report")
    for path in paths:
        report = json.loads(Path(path).read_text())
        require(type(report["schema_version"]) is int and report["schema_version"] == 1, "Unexpected schema")
        require(report["scope"] == "explicit-process", "Unexpected execution scope")
        require(report["platform"] == {"os": "android", "arch": "aarch64"}, "Unexpected target")
        require(type(report["module"]["abi_version"]) is int and report["module"]["abi_version"] == 1, "Unexpected module ABI")
        require(report["module"]["name"] == "flygisk-sample", "Unexpected module name")
        measurement = report["benchmark"]
        require(type(measurement["iterations"]) is int and measurement["iterations"] == 100000, "Wrong iteration count")
        require(positive_integer(measurement["elapsed_ns"]), "Invalid elapsed time")
        cost = measurement["ns_per_call"]
        require(type(cost) in (int, float) and math.isfinite(cost) and cost > 0, "Invalid duration")
        require(math.isclose(cost, measurement["elapsed_ns"] / 100000, rel_tol=1e-6), "Inconsistent duration")
        require(measurement["checksum"] == "47789e3a6f81d627", "Incorrect sample result")
        require(positive_integer(report["process"]["pid"]), "Invalid process ID")
        rss = report["process"]["rss_bytes"]
        require(rss is None or positive_integer(rss), "Invalid memory measurement")
        print(f"{path}: {measurement['ns_per_call']:.2f} ns/call, RSS {rss} bytes")


if __name__ == "__main__":
    validate(sys.argv[1:])
