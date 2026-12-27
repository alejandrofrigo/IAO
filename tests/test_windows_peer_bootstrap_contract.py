from pathlib import Path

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


def test_termux_bootstrap_requires_consent_and_verifies_android_binary():
    source = (ROOT / "tools" / "install_iaogpt_peer_termux.sh").read_text(encoding="utf-8")
    assert "Authorize this device" in source
    assert "LOCAL_NETWORK_CONSENT_NOT_GRANTED" in source
    assert "ANDROID_PEER_SHA256_MISMATCH" in source
    assert "IAO_EDGE_STORAGE_CONSENT=false" in source
    assert "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED" in source
    assert "sv up iaogpt-peer" in source


def test_android_peer_release_is_built_and_attested_for_termux():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "android-peer-build:" in workflow
    assert "aarch64-linux-android" in workflow
    assert "iaogpt-edge-node-android-aarch64" in workflow
    assert "needs: [windows-peer-build, android-peer-build]" in workflow
    assert "Attest Android peer binary provenance" in workflow
    assert "dist/install_iaogpt_peer_termux.sh" in workflow


def test_peer_build_and_release_validation_run_on_feature_branch_pushes():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert 'branches: ["**"]' in workflow
    assert "github.ref != 'refs/heads/main'" in workflow
    assert "needs: [windows-peer-build, android-peer-build]" in workflow


def test_android_cross_compile_configures_both_cargo_and_native_c_compilers():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "CC_aarch64_linux_android" in workflow
    assert "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" in workflow
    assert "AR_aarch64_linux_android" in workflow


def test_android_release_validates_shell_syntax_and_arm64_elf_architecture():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "bash -n tools/install_iaogpt_peer_termux.sh" in workflow
    assert 'readelf -h dist/iaogpt-edge-node-android-aarch64 | grep -q "Machine:.*AArch64"' in workflow


def test_peer_distribution_concurrency_isolated_by_branch_ref():
    workflow = (ROOT / ".github" / "workflows" / "peer-release-distribution.yml").read_text(encoding="utf-8")
    assert "group: peer-release-distribution-${{ github.ref }}" in workflow
    assert "cancel-in-progress: false" in workflow
