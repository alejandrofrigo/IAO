from pathlib import Path

from omega.federation_autonomy_policy import basic_federation_admission_enabled

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "tools" / "install_iaogpt_peer_windows.ps1"


def test_windows_bootstrap_requires_explicit_local_network_consent():
    source = INSTALLER.read_text(encoding="utf-8")
    assert "Authorize this computer" in source
    assert "LOCAL_NETWORK_CONSENT_NOT_GRANTED" in source


def test_windows_bootstrap_verifies_downloaded_binary_digest():
    source = INSTALLER.read_text(encoding="utf-8")
    assert "Get-FileHash -Algorithm SHA256" in source
    assert "PEER_BINARY_SHA256_MISMATCH" in source


def test_windows_bootstrap_keeps_storage_and_remote_admission_disabled_by_default():
    source = INSTALLER.read_text(encoding="utf-8")
    assert "IAO_EDGE_STORAGE_CONSENT=false" in source
    assert "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED" in source


def test_windows_bootstrap_uses_user_scoped_persistent_state_and_task():
    source = INSTALLER.read_text(encoding="utf-8")
    assert 'Join-Path $env:LOCALAPPDATA "IAOGPT\\peer-state"' in source
    assert "Register-ScheduledTask" in source
    assert "Start-ScheduledTask" in source


def test_peer_release_workflow_expands_github_commit_and_token_expressions():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert 'VERSION="peer-${GITHUB_SHA}"' in workflow
    assert 'COMMIT="${GITHUB_SHA}"' in workflow
    assert "GH_TOKEN: ${{ github.token }}" in workflow
    assert "VERSION: ${{ steps.package.outputs.version }}" in workflow
    assert '\\${GITHUB_SHA}' not in workflow
    assert '\\${{ github.token }}' not in workflow


def test_termux_bootstrap_requires_local_consent_and_verifies_source_archive():
    source = (ROOT / "tools" / "install_iaogpt_peer_termux.sh").read_text(encoding="utf-8")
    assert "Authorize this device" in source
    assert "TERMUX_ANDROID_AARCH64_REQUIRED" in source
    assert "uname -m" in source
    assert "LOCAL_NETWORK_CONSENT_NOT_GRANTED" in source
    assert "IAOGPT_SOURCE_SHA256_MISMATCH" in source
    assert "iaogpt-peer-portable.zip" in source
    assert "tools/iao_peer_runtime.py" in source
    assert "tools/iao_libp2p_federation_node.py" in source
    assert "sv up iaogpt-peer" in source


def test_termux_bootstrap_uses_full_federation_discovery_and_least_privilege():
    source = (ROOT / "tools" / "install_iaogpt_peer_termux.sh").read_text(encoding="utf-8")
    assert "IAO_LIBP2P_CONSENT=false" in source
    assert "IAO_LIBP2P_FEDERATION_CONSENT=true" in source
    assert "IAO_LIBP2P_AUTO_ADMIT_BASIC=true" in source
    assert "IAO_EDGE_STORAGE_CONSENT=false" in source
    assert "IAO_EDGE_REPLICATION_ENABLED=false" in source
    assert "IAO_LIBP2P_RELAY_HOP_OPT_IN=false" in source
    assert "IAO_REMOTE_TASK_EXECUTION_OPT_IN=false" in source
    assert "IAO_FEDERATED_MEMORY_SYNC=false" in source
    assert "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED" in source


def test_termux_requirements_avoid_optional_media_and_postgres_binary_dependencies():
    requirements = (ROOT / "requirements-termux.txt").read_text(encoding="utf-8")
    assert "libp2p==0.8.3" in requirements
    assert "trio==0.30.0" in requirements
    assert "aioquic==1.9.1" in requirements
    assert "psycopg" not in requirements
    assert "aiortc" not in requirements
    assert "av==" not in requirements


def test_peer_build_and_release_validation_run_for_pull_requests():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "pull_request:" in workflow
    assert "branches: [main]" in workflow
    assert "github.event_name == 'pull_request'" in workflow
    assert "needs: [windows-peer-build, publish-termux]" in workflow
    assert "publish-termux:" in workflow


def test_termux_shell_and_requirements_preflight_are_checked_in_ci():
    workflow = (ROOT / ".github" / "workflows" / "termux-peer-qualification.yml").read_text(encoding="utf-8")
    assert "bash -n tools/install_iaogpt_peer_termux.sh" in workflow
    assert "pip install -r requirements-termux.txt" in workflow
    assert "import iao_libp2p_federation_node" in workflow
    assert "iao_peer_runtime.py" in workflow


def test_peer_distribution_concurrency_isolated_by_branch_ref():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "group: peer-release-distribution-${{ github.ref }}" in workflow
    assert "cancel-in-progress: false" in workflow


def test_termux_release_does_not_wait_for_windows_native_build():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    termux_job = workflow.split("  publish-termux:", 1)[1].split("  publish:", 1)[0]
    assert "needs:" not in termux_job
    assert "iaogpt-peer-portable.zip" in termux_job
    assert "install_iaogpt_peer_termux.sh" in termux_job
    windows_job = workflow.split("  publish:", 1)[1]
    assert "needs: [windows-peer-build, publish-termux]" in windows_job
    assert "gh release upload" in windows_job



def test_basic_admission_is_disabled_without_explicit_local_federation_consent():
    assert basic_federation_admission_enabled({
        "IAO_LIBP2P_AUTO_ADMIT_BASIC": "true",
    }) is False


def test_basic_admission_runs_unattended_after_local_federation_consent():
    assert basic_federation_admission_enabled({
        "IAO_LIBP2P_FEDERATION_CONSENT": "true",
    }) is True


def test_broad_local_consent_also_authorizes_basic_federation_admission():
    assert basic_federation_admission_enabled({
        "IAO_LIBP2P_CONSENT": "true",
    }) is True


def test_explicit_basic_auto_admission_opt_out_is_respected():
    assert basic_federation_admission_enabled({
        "IAO_LIBP2P_FEDERATION_CONSENT": "true",
        "IAO_LIBP2P_AUTO_ADMIT_BASIC": "false",
    }) is False
