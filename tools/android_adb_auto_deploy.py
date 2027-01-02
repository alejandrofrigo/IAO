#!/usr/bin/env python3
"""Install and smoke-test the IAOGPT Android APK on an already-authorized ADB device.

ADB authorization is deliberately not bypassed. USB debugging or Wireless
debugging pairing must have been approved on the device by its owner first.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

PACKAGE = "org.iaogpt.edge"
ACTIVITY = f"{PACKAGE}/.MainActivity"


class DeployError(RuntimeError):
    pass


def adb_command(adb: str, *args: str, timeout: int = 90) -> str:
    result = subprocess.run(
        [adb, *args], text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=timeout, check=False,
    )
    if result.returncode:
        raise DeployError(f"adb {' '.join(args)} failed ({result.returncode}):\n{result.stdout}")
    return result.stdout.strip()


def devices(adb: str) -> tuple[list[str], list[str]]:
    output = adb_command(adb, "devices")
    ready, blocked = [], []
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2:
            (ready if fields[1] == "device" else blocked).append(
                fields[0] + ("" if fields[1] == "device" else f" ({fields[1]})")
            )
    return ready, blocked


def select_device(adb: str, serial: str | None, wait_seconds: int) -> str:
    deadline = time.monotonic() + wait_seconds
    while True:
        ready, blocked = devices(adb)
        if serial:
            if serial in ready:
                return serial
            if serial in blocked:
                raise DeployError(
                    f"Device {serial} is not authorized ({blocked}). Unlock it and approve "
                    "the Android debugging/RSA prompt or complete Wireless debugging pairing."
                )
        elif len(ready) == 1:
            return ready[0]
        elif len(ready) > 1:
            raise DeployError(
                "More than one authorized device is connected; pass --serial to avoid "
                f"installing on the wrong phone: {', '.join(ready)}"
            )
        if blocked and not ready:
            raise DeployError(
                "ADB sees a device but it is not authorized: " + ", ".join(blocked) +
                ". Android requires owner approval; this tool will not bypass it."
            )
        if time.monotonic() >= deadline:
            raise DeployError("No authorized ADB device became available before timeout.")
        time.sleep(2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--serial", help="ADB serial; omit when exactly one device is authorized")
    parser.add_argument("--wait-seconds", type=int, default=60)
    parser.add_argument("--logcat-lines", type=int, default=250)
    args = parser.parse_args()

    adb = shutil.which("adb")
    if not adb:
        raise DeployError("adb is not installed or is not on PATH.")
    apk = args.apk.expanduser().resolve()
    if not apk.is_file():
        raise DeployError(f"APK does not exist: {apk}")

    serial = select_device(adb, args.serial, max(0, args.wait_seconds))
    prefix = ["-s", serial]
    details = adb_command(adb, *prefix, "shell", "getprop", "ro.product.cpu.abi")
    print(json.dumps({"device": serial, "abi": details, "apk": str(apk)}, ensure_ascii=False))
    adb_command(adb, *prefix, "install", "-r", str(apk), timeout=180)
    adb_command(adb, *prefix, "shell", "am", "force-stop", PACKAGE)
    adb_command(adb, *prefix, "shell", "am", "start", "-W", "-n", ACTIVITY)
    time.sleep(3)
    pid = adb_command(adb, *prefix, "shell", "pidof", PACKAGE)
    if not pid:
        logs = adb_command(adb, *prefix, "logcat", "-d", "-t", str(args.logcat_lines))
        raise DeployError("APK installed but app process did not remain alive. Recent logcat:\n" + logs)
    print(json.dumps({"installed": True, "launched": True, "pid": pid}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DeployError, subprocess.TimeoutExpired) as exc:
        print(f"ADB_DEPLOY_FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
