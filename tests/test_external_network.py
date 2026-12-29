from omega.external_network import ExternalNetwork, build_network, start_external_network


def test_legacy_external_network_is_a_noop_compatibility_boundary(tmp_path):
    worker = build_network(tmp_path)
    assert isinstance(worker, ExternalNetwork)
    assert worker.run_once()["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert worker.inventory_snapshot()["members"] == []
    assert start_external_network(tmp_path) is False


def test_external_network_never_loads_directory_sources(tmp_path):
    report = ExternalNetwork(tmp_path).run_once()
    assert report["sources"] == 0
    assert report["candidates"] == 0
