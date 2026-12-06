#!/usr/bin/env python3
"""IAO: supervisor de cinco motores con procesos aislados."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".state" / "iao-five-motors"
LOGS = STATE / "logs"
PID_FILE = STATE / "supervisor.pid"
CHILD_FILE = STATE / "children.json"
EVENTS = STATE / "events.jsonl"
CONFIG = STATE / "adapters.json"

STOP = False
MAX_RESTARTS = 3
RESTART_WINDOW = 600
CHECK_INTERVAL = 5


def now():
    return datetime.now(timezone.utc).isoformat()


def event(name, **data):
    STATE.mkdir(parents=True, exist_ok=True)
    record = {"time": now(), "event": name, **data}
    with EVENTS.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(json.dumps(record, ensure_ascii=False), flush=True)


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(temp, path)


def adapters():
    defaults = {
        "PADGE": {
            "command": [
                sys.executable,
                "tools/iao_autonomous_coordinator.py",
                "loop",
            ],
            "enabled": True,
            "group": "PADGE",
        },
        "AUTONOMY_CONTINUOUS": {
            "command": [
                sys.executable,
                "tools/iao_autonomous_worker_supervisor.py",
            ],
            "enabled": True,
            "group": "AUTONOMIA CONTINUA",
        },
        "GUARDIAN": {
            "command": [
                sys.executable,
                "tools/iao_watchdog.py",
                "--daemon",
            ],
            "enabled": True,
            "group": "VIGILANCIA Y RECUPERACION API",
        },
        "NODE_NETWORK": {
            "command": [
                sys.executable,
                "tools/iao_node_network_service.py",
            ],
            "enabled": True,
            "group": "RED DE NODOS",
        },
        "DISTRIBUTED_INTELLIGENCE": {
            "command": [
                sys.executable,
                "tools/iao_federation_worker.py",
            ],
            "enabled": True,
            "group": "DESCUBRIMIENTO Y VERIFICACION FEDERADA",
        },
    }

    configured = load_json(CONFIG, {})
    if not isinstance(configured, dict):
        configured = {}
    motors = configured.get("motors", {})
    if not isinstance(motors, dict):
        motors = {}

    # Add newly supported motors without overwriting operator-specific settings.
    for name, spec in defaults.items():
        motors.setdefault(name, spec)
    configured["schema_version"] = 2
    configured["motors"] = motors
    save_json(CONFIG, configured)
    return motors


def read_children():
    return load_json(CHILD_FILE, {})


def process_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Signal 0 is denied, but the process exists and must not be
        # mistaken for a stale PID (especially before starting a duplicate).
        return True
    except ValueError:
        return False


def status():
    children = read_children()
    all_enabled_running = True
    configured = adapters()
    print("\nIAO — ESTADO DE LOS CINCO MOTORES")
    print("=" * 48)

    for name in (
        "PADGE",
        "AUTONOMY_CONTINUOUS",
        "GUARDIAN",
        "NODE_NETWORK",
        "DISTRIBUTED_INTELLIGENCE",
    ):
        spec = configured.get(name, {})
        child = children.get(name, {})
        pid = child.get("pid")
        alive = bool(pid and process_alive(pid))

        if alive:
            state = "RUNNING"
        elif not spec.get("enabled") or not spec.get("command"):
            state = "NOT_CONFIGURED"
        else:
            state = "STOPPED"

        print(f"{name}: {state}")
        if spec.get("enabled") and spec.get("command") and not alive:
            all_enabled_running = False
        if alive:
            print(f"  PID={pid}")
        elif spec.get("command"):
            print(f"  COMMAND_CONFIGURED=YES")
        else:
            print("  COMMAND_CONFIGURED=NO")

    print("\nLos cinco motores tienen procesos independientes.")
    print("RUNNING indica proceso vivo; no equivale por sí solo a HEALTHY.")
    print(f"EVENTS={EVENTS}")
    print("MOTOR_PROCESS_HEALTH=" + ("PASS" if all_enabled_running else "FAIL"))
    return all_enabled_running


def stop_children():
    children = read_children()

    for name, child in children.items():
        pid = child.get("pid")
        if not pid or not process_alive(pid):
            continue
        try:
            os.killpg(int(pid), signal.SIGTERM)
            event("stop_requested", motor=name, pid=pid)
        except ProcessLookupError:
            pass

    deadline = time.time() + 15
    while time.time() < deadline:
        remaining = [
            (name, child.get("pid"))
            for name, child in children.items()
            if child.get("pid") and process_alive(child["pid"])
        ]
        if not remaining:
            break
        time.sleep(1)

    for name, child in children.items():
        pid = child.get("pid")
        if pid and process_alive(pid):
            try:
                os.killpg(int(pid), signal.SIGKILL)
                event("forced_stop", motor=name, pid=pid)
            except ProcessLookupError:
                pass

    save_json(CHILD_FILE, {})
    event("all_children_stopped")


def launch(name, spec):
    command = spec.get("command")
    if not isinstance(command, list) or not command:
        event("adapter_not_configured", motor=name)
        return None

    if not spec.get("enabled", False):
        event("adapter_disabled", motor=name)
        return None

    executable = command[0]
    if executable == sys.executable:
        if len(command) < 2:
            event("invalid_command", motor=name)
            return None
        target = ROOT / command[1]
        if not target.is_file():
            event("entrypoint_missing", motor=name, path=str(target))
            return None

    log_path = LOGS / f"{name.lower()}.log"
    stream = log_path.open("a", encoding="utf-8")
    stream.write(f"\n--- START {now()} ---\n")
    stream.flush()

    try:
        proc = subprocess.Popen(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    except Exception as exc:
        stream.close()
        event("launch_failed", motor=name, error=type(exc).__name__)
        return None

    child = {
        "pid": proc.pid,
        "started": now(),
        "command": command,
        "log": str(log_path),
    }
    children = read_children()
    children[name] = child
    save_json(CHILD_FILE, children)
    event("motor_started", motor=name, pid=proc.pid)
    return proc


def handle_signal(_signum, _frame):
    global STOP
    STOP = True


def run():
    global STOP
    STATE.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)

    if PID_FILE.exists():
        old_pid = PID_FILE.read_text(errors="replace").strip()
        if old_pid.isdigit() and process_alive(old_pid):
            print(f"Supervisor ya activo: PID={old_pid}")
            return 2

    PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    specs = adapters()
    processes = {}
    restart_history = {name: [] for name in specs}
    fatal_failure = False

    event("supervisor_started", pid=os.getpid())

    try:
        startup_failures = []
        for name, spec in specs.items():
            if spec.get("enabled"):
                proc = launch(name, spec)
                if proc:
                    processes[name] = proc
                else:
                    startup_failures.append(name)

        if startup_failures:
            event("motor_startup_failed", motors=startup_failures)
            return 4
        if not processes:
            event("no_motor_started")
            return 3

        while not STOP:
            for name, proc in list(processes.items()):
                code = proc.poll()
                if code is None:
                    continue

                event("motor_exited", motor=name, exit_code=code)
                history = [
                    t for t in restart_history[name]
                    if time.time() - t < RESTART_WINDOW
                ]
                restart_history[name] = history

                if STOP or len(history) >= MAX_RESTARTS:
                    event("restart_limit_or_stop", motor=name)
                    del processes[name]
                    if not STOP:
                        fatal_failure = True
                        STOP = True
                    continue

                history.append(time.time())
                time.sleep(2)
                replacement = launch(name, specs[name])
                if replacement:
                    processes[name] = replacement
                else:
                    del processes[name]
                    fatal_failure = True
                    STOP = True

            time.sleep(CHECK_INTERVAL)

    finally:
        STOP = True
        stop_children()
        try:
            PID_FILE.unlink()
        except FileNotFoundError:
            pass
        event("supervisor_stopped")

    return 4 if fatal_failure else 0


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "status"

    if command == "status":
        return 0 if status() else 1
    if command == "start":
        return run()
    if command == "stop":
        pid = None
        try:
            raw = PID_FILE.read_text().strip()
            if raw.isdigit():
                pid = int(raw)
        except FileNotFoundError:
            pass

        if pid and pid != os.getpid() and process_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

            deadline = time.time() + 20
            while time.time() < deadline and process_alive(pid):
                time.sleep(1)

            if process_alive(pid):
                print("STOP_FAILED: supervisor sigue activo; no se forzó su terminación")
                return 1

            print("SUPERVISOR_STOPPED")
            return 0

        stop_children()
        try:
            PID_FILE.unlink()
        except FileNotFoundError:
            pass
        print("STALE_CHILDREN_CLEANED")
        return 0

    print("Uso: python tools/iao_five_motor_supervisor.py "
          "{status|start|stop}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
