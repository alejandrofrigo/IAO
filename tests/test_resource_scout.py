import json

from omega.resource_scout import (
    CodebergRegistry, GitHubRegistry, GitLabRegistry, ResourceScout,
)


def test_registry_adapters_normalize_public_project_metadata(monkeypatch):
    from omega import resource_scout
    responses = [
        {"items": [{"full_name": "a/b", "html_url": "https://github.com/a/b",
                    "license": {"spdx_id": "MIT"}, "stargazers_count": 4}]},
        {"data": [{"full_name": "c/d", "html_url": "https://codeberg.org/c/d",
                   "license": "Apache-2.0", "stars_count": 3}]},
        [{"path_with_namespace": "e/f", "web_url": "https://gitlab.com/e/f",
          "license": {"key": "mit"}, "star_count": 2}],
    ]
    monkeypatch.setattr(resource_scout, "_fetch_json", lambda _url: responses.pop(0))
    assert GitHubRegistry().search("p2p")[0]["license"] == "MIT"
    assert CodebergRegistry().search("p2p")[0]["license"] == "Apache-2.0"
    assert GitLabRegistry().search("p2p")[0]["license"] == "mit"


def test_scout_persists_resources_with_provenance_and_no_activation(tmp_path):
    class Source:
        name = "test_registry"
        def search(self, query):
            return [{"project": "owner/project", "url": "https://code.example/owner/project",
                     "description": "public source", "license": None, "updated_at": "2026-12-23"}]
    scout = ResourceScout(tmp_path, [Source()])
    result = scout.run_cycle(({"capability": "p2p_transport", "query": "libp2p"},))
    assert result["added"] == 1
    saved = json.loads((tmp_path / "resources.json").read_text())
    item = next(iter(saved["resources"].values()))
    assert item["capability_need"] == "p2p_transport"
    assert item["license_review"] == "UNKNOWN"
    assert len(item["metadata_sha256"]) == 64
    assert item["provenance_verified"] is False
    assert item["installed"] is False
    assert item["executed"] is False
    assert item["deployed"] is False
    assert item["permissions_granted"] == []


def test_scout_refreshes_same_project_without_trusting_it(tmp_path):
    class Source:
        name = "test_registry"
        def search(self, query):
            return [{"project": "owner/project", "url": "https://code.example/owner/project",
                     "license": "MIT"}]
    scout = ResourceScout(tmp_path, [Source()])
    scout.run_cycle(({"capability": "p2p_transport", "query": "libp2p"},))
    result = scout.run_cycle(({"capability": "p2p_transport", "query": "libp2p"},))
    assert result["refreshed"] == 1
    item = next(iter(json.loads((tmp_path / "resources.json").read_text())["resources"].values()))
    assert item["observations"] == 2
    assert item["status"] == "DISCOVERED_REVIEW_REQUIRED"
    assert item["executed"] is False


def test_registry_failure_does_not_stop_other_sources(tmp_path):
    class Broken:
        name = "broken"
        def search(self, query):
            raise RuntimeError("offline")
    class Working:
        name = "working"
        def search(self, query):
            return [{"project": "x/y", "url": "https://code.example/x/y"}]
    result = ResourceScout(tmp_path, [Broken(), Working()]).run_cycle(
        ({"capability": "storage", "query": "ipfs"},)
    )
    assert result["errors"] == 1
    assert result["added"] == 1


def test_scout_rejects_non_https_and_invalid_registry_records(tmp_path):
    class Source:
        name = "test_registry"
        def search(self, query):
            return [
                {"project": "bad/http", "url": "http://code.example/x"},
                {"project": "", "url": "https://code.example/y"},
                {"project": "missing/url"},
            ]
    result = ResourceScout(tmp_path, [Source()]).run_cycle(
        ({"capability": "p2p_transport", "query": "libp2p"},)
    )
    assert result["results"] == 0
    assert result["inventory_size"] == 0


def test_scout_refuses_symlink_registry(tmp_path):
    import pytest
    target = tmp_path / "outside.json"
    target.write_text('{"schema":"iao.public-resources.v1","resources":{}}')
    (tmp_path / "resources.json").symlink_to(target)
    with pytest.raises(RuntimeError, match="RESOURCE_REGISTRY_SYMLINK_REFUSED"):
        ResourceScout(tmp_path, []).run_cycle()

def test_extended_public_catalog_adapters_normalize_metadata(monkeypatch):
    from omega import resource_scout
    responses = [
        {"objects": [{"package": {"name": "pkg", "links": {"npm": "https://www.npmjs.com/package/pkg"},
                                  "license": "MIT", "date": "2026-12-23",
                                  "keywords": ["p2p"]}}]},
        {"crates": [{"id": "crate", "license": "Apache-2.0",
                     "updated_at": "2026-12-23", "downloads": 12,
                     "keywords": ["network"]}]},
        [{"modelId": "org/model", "lastModified": "2026-12-23",
          "likes": 5, "tags": ["license:apache-2.0", "text-generation"]}],
    ]
    monkeypatch.setattr(resource_scout, "_fetch_json", lambda _url: responses.pop(0))
    npm = resource_scout.NpmRegistry().search("p2p")[0]
    crate = resource_scout.CratesIoRegistry().search("network")[0]
    model = resource_scout.HuggingFaceRegistry().search("language model")[0]
    assert npm["project"] == "pkg" and npm["license"] == "MIT"
    assert crate["url"] == "https://crates.io/crates/crate"
    assert model["url"] == "https://huggingface.co/org/model"
    assert model["license"] == "apache-2.0"

