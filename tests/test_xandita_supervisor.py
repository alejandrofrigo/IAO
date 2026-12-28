from __future__ import annotations

import json

import pytest

from omega.xandita_supervisor import XanditaRuntimeSupervisor, runtime_specs


class FakeClock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class FakeProcess:
    next_pid = 1000

    def __init__(self, command, **kwargs):
        self.command = command
        self.kwargs = kwargs
        self.returncode = None
        self.pid = FakeProcess.next_pid
        FakeProcess.next_pid += 1

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = 0

    def kill(self):
        self.returncode = -9


def test_two_runtime_specs_have_separate_state_and_non_colliding_ports(tmp_path):
    root, specs = runtime_specs({
        "IAO_XANDITA_SUPERVISOR_STATE_DIR": str(tmp_path / "supervisor"),
        "IAO_XANDITA_RUNTIME1_PORT": "42100",
        "IAO_XANDITA_RUNTIME2_PORT": "42102",
    })
    assert root == tmp_path / "supervisor"
    assert specs[0].state_dir != specs[1].state_dir
    assert specs[0].listen_port != specs[1].listen_port
    assert specs[0].listen_port + 1 != specs[1].listen_port


def test_runtime_specs_reject_port_collisions():
    with pytest.raises(ValueError, match="XANDITA_SUPERVISOR_PORT_COLLISION"):
        runtime_specs({
            "IAO_XANDITA_RUNTIME1_PORT": "42100",
            "IAO_XANDITA_RUNTIME2_PORT": "42101",
        })


def test_supervisor_starts_two_separate_processes_with_isolated_state(tmp_path):
    clock = FakeClock()
    created = []

    def fake_popen(command, **kwargs):
        process = FakeProcess(command, **kwargs)
        created.append(process)
        return process

    supervisor = XanditaRuntimeSupervisor(
        environ={"IAO_XANDITA_SUPERVISOR_STATE_DIR": str(tmp_path / "state")},
        popen=fake_popen,
        clock=clock,
        sleeper=clock.sleep,
    )
    supervisor.step()

    assert len(created) == 2
    first_env, second_env = (process.kwargs["env"] for process in created)
    assert first_env["IAO_STATE_DIR"] != second_env["IAO_STATE_DIR"]
    assert first_env["IAO_XANDITA_LISTEN_PORT"] != second_env["IAO_XANDITA_LISTEN_PORT"]
    assert first_env["IAO_LIBP2P_FEDERATION_CONSENT"] == "false"
    assert first_env["IAO_LIBP2P_AUTO_ADMIT_BASIC"] == "false"
    assert created[0].command == created[1].command
    assert created[0].pid != created[1].pid

    status = json.loads((tmp_path / "state" / "supervisor-status.json").read_text())
    assert status["independence_contract"]["separate_processes"] is True
    assert status["independence_contract"]["federation_consent_granted"] is False
    assert [item["process_state"] for item in status["runtimes"]] == ["PROCESS_ALIVE", "PROCESS_ALIVE"]


def test_supervisor_restarts_only_failed_runtime_with_backoff(tmp_path):
    clock = FakeClock()
    created = []

    def fake_popen(command, **kwargs):
        process = FakeProcess(command, **kwargs)
        created.append(process)
        return process

    supervisor = XanditaRuntimeSupervisor(
        environ={"IAO_XANDITA_SUPERVISOR_STATE_DIR": str(tmp_path / "state")},
        popen=fake_popen,
        clock=clock,
        sleeper=clock.sleep,
    )
    supervisor.step()
    runtime_one = supervisor.children["runtime-1"]
    runtime_two = supervisor.children["runtime-2"]
    runtime_one.returncode = 17

    clock.sleep(0.1)
    supervisor.step()
    assert supervisor.children["runtime-2"] is runtime_two
    assert "runtime-1" not in supervisor.children

    clock.sleep(2.0)
    supervisor.step()
    assert supervisor.children["runtime-1"] is not runtime_one
    assert supervisor.children["runtime-2"] is runtime_two
    assert supervisor.restart_count["runtime-1"] == 1
    assert supervisor.restart_count["runtime-2"] == 0
    supervisor.stop()


def test_one_runtime_launch_failure_does_not_block_other_runtime(tmp_path):
    clock = FakeClock()
    created = []
    attempts = {"count": 0}

    def flaky_popen(command, **kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OSError("simulated executable startup failure")
        process = FakeProcess(command, **kwargs)
        created.append(process)
        return process

    supervisor = XanditaRuntimeSupervisor(
        environ={"IAO_XANDITA_SUPERVISOR_STATE_DIR": str(tmp_path / "state")},
        popen=flaky_popen,
        clock=clock,
        sleeper=clock.sleep,
    )
    supervisor.step()
    assert "runtime-1" not in supervisor.children
    assert supervisor.children["runtime-2"] is created[0]
    assert supervisor.restart_count["runtime-1"] == 1

    clock.sleep(2.0)
    supervisor.step()
    assert supervisor.children["runtime-1"] is created[1]
    assert supervisor.children["runtime-2"] is created[0]
    supervisor.stop()
