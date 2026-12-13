from pathlib import Path


INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "install_linux_p2p_node.py"


def test_systemd_service_does_not_read_tor_private_directory_as_iaogpt():
    source = INSTALLER.read_text(encoding="utf-8")
    assert "ExecStartPre=/usr/local/libexec/iaogpt-copy-onion-hostname" not in source


def test_root_installer_copies_onion_hostname_before_starting_node():
    source = INSTALLER.read_text(encoding="utf-8")
    copy_hostname = source.index('run(str(HELPER))')
    start_node = source.index('"systemctl", "enable", "--now", "iaogpt-p2p-node.service"')
    assert copy_hostname < start_node
