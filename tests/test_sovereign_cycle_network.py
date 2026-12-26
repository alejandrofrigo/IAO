from omega.sovereign_cycle_network import execute_network_stage


def test_ephemeral_runner_never_attempts_peer_admission():
    result = execute_network_stage(
        {
            "verified_connections": [{
                "peer_id": "peer-1",
                "multiaddr": "/ip4/8.8.8.8/tcp/4001/p2p/peer-1",
            }]
        },
        environ={"IAO_LIBP2P_CONSENT": "true"},
    )
    assert result["status"] == "SKIPPED_EPHEMERAL_RUNTIME"
    assert result["attempted"] == 0
    assert result["durable_replication_verified"] is False


def test_persistent_runtime_allows_basic_auto_admission_without_privileged_consent(tmp_path):
    result = execute_network_stage(
        {"verified_connections": []},
        environ={
            "IAO_P2P_PERSISTENT_RUNTIME": "true",
            "IAO_STATE_DIR": str(tmp_path),
            "IAO_LIBP2P_AUTO_ADMIT_BASIC": "true",
            "IAO_LIBP2P_CONSENT": "false",
        },
    )
    assert result["status"] == "NO_AUTHENTICATED_DISCOVERY_CANDIDATES"
    assert result["attempted"] == 0


def test_live_exchange_requires_explicit_persistent_state_path():
    result = execute_network_stage(
        {"verified_connections": []},
        environ={
            "IAO_P2P_PERSISTENT_RUNTIME": "true",
            "IAO_LIBP2P_CONSENT": "true",
        },
    )
    assert result["status"] == "BLOCKED_PERSISTENT_STATE_REQUIRED"


def test_no_authenticated_connections_never_admits_dht_candidates(tmp_path):
    result = execute_network_stage(
        {"peers": [{"peer_id": "candidate", "multiaddrs": ["/ip4/8.8.8.8/tcp/4001"]}]},
        environ={
            "IAO_P2P_PERSISTENT_RUNTIME": "true",
            "IAO_LIBP2P_CONSENT": "true",
            "IAO_STATE_DIR": str(tmp_path),
        },
    )
    assert result["status"] == "NO_AUTHENTICATED_DISCOVERY_CANDIDATES"
    assert result["admitted"] == 0
    assert result["source_loss_recovery_verified"] is False



def test_persistent_runtime_can_disable_all_local_admission(tmp_path):
    result = execute_network_stage(
        {"verified_connections": []},
        environ={
            "IAO_P2P_PERSISTENT_RUNTIME": "true",
            "IAO_STATE_DIR": str(tmp_path),
            "IAO_LIBP2P_AUTO_ADMIT_BASIC": "false",
            "IAO_LIBP2P_CONSENT": "false",
        },
    )
    assert result["status"] == "BLOCKED_LOCAL_ADMISSION_POLICY_REQUIRED"
    assert result["attempted"] == 0



def test_candidate_batches_rotate_without_global_peer_ceiling():
    from omega.sovereign_cycle_network import _candidate_batch

    candidates = [{"peer_id": f"peer-{index}"} for index in range(11)]
    first, cursor = _candidate_batch(candidates, 4, 0)
    second, cursor = _candidate_batch(candidates, 4, cursor)
    third, cursor = _candidate_batch(candidates, 4, cursor)

    assert [item["peer_id"] for item in first] == [
        "peer-0", "peer-1", "peer-2", "peer-3"
    ]
    assert [item["peer_id"] for item in second] == [
        "peer-4", "peer-5", "peer-6", "peer-7"
    ]
    assert [item["peer_id"] for item in third] == [
        "peer-8", "peer-9", "peer-10", "peer-0"
    ]
    assert cursor == 1


def test_candidate_cursor_survives_process_restart(tmp_path):
    from omega.sovereign_cycle_network import _read_cursor, _write_cursor

    cursor_file = tmp_path / "federation" / "cycle-cursor.json"
    cursor_file.parent.mkdir()
    assert _write_cursor(cursor_file, 7) is True
    assert _read_cursor(cursor_file) == 7
