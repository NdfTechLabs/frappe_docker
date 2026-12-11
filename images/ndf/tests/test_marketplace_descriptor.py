import base64
import json
from types import SimpleNamespace

import pytest

from scripts.marketplace_descriptor import (
    MarketplaceDescriptorFetcher,
    MarketplaceFetchError,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


def make_fetcher(responses):
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if not responses:
            raise AssertionError("Unexpected HTTP request")
        return FakeResponse(responses.pop(0))

    return MarketplaceDescriptorFetcher(
        repository="NdfTechLabs/dt_master",
        ref="develop",
        opener=opener,
    ), calls


def descriptor(app_id="sample_app", source_ref="version-1", version="1.2.3"):
    return {
        "app_id": app_id,
        "source": {
            "repository": f"https://github.com/example/{app_id}",
            "default_ref": source_ref,
        },
        "release": {"version": version},
    }


def test_fetch_uses_app_id_and_source_branch_path_and_records_registry_provenance():
    expected = descriptor()
    raw = json.dumps(expected).encode()
    fetcher, calls = make_fetcher(
        [
            {"sha": "b" * 40},
            {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
                "sha": "a" * 40,
            },
        ]
    )

    result = fetcher.fetch("sample_app", "version-1")

    assert result.descriptor == expected
    assert result.repository == "NdfTechLabs/dt_master"
    assert result.requested_ref == "develop"
    assert result.commit_sha == "b" * 40
    assert result.blob_sha == "a" * 40
    assert result.path == "marketplace/apps/sample_app/version-1/descriptor.json"
    assert "/contents/marketplace/apps/sample_app/version-1/descriptor.json?" in calls[1]
    assert len(result.sha256) == 64


def test_fetch_rejects_descriptor_identity_mismatch():
    raw = json.dumps(descriptor(app_id="other_app")).encode()
    fetcher, _ = make_fetcher(
        [
            {"sha": "b" * 40},
            {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
                "sha": "a" * 40,
            },
        ]
    )

    with pytest.raises(MarketplaceFetchError, match="app_id"):
        fetcher.fetch("sample_app", "version-1")


def test_fetch_rejects_source_branch_mismatch():
    raw = json.dumps(descriptor(source_ref="version-2")).encode()
    fetcher, _ = make_fetcher(
        [
            {"sha": "b" * 40},
            {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
                "sha": "a" * 40,
            },
        ]
    )

    with pytest.raises(MarketplaceFetchError, match="default_ref"):
        fetcher.fetch("sample_app", "version-1")


def test_fetch_rejects_invalid_registry_commit_sha():
    fetcher, _ = make_fetcher([{"sha": "not-a-commit"}])

    with pytest.raises(MarketplaceFetchError, match="commit SHA"):
        fetcher.fetch("sample_app", "version-1")


@pytest.mark.parametrize("source_ref", ["", "../main", "/main", "main/", "bad ref", "a//b"])
def test_fetch_rejects_unsafe_source_ref(source_ref):
    fetcher, _ = make_fetcher([])

    with pytest.raises(MarketplaceFetchError, match="source_ref"):
        fetcher.fetch("sample_app", source_ref)


def test_resolve_compatible_branch_selects_highest_compatible_descriptor_version():
    fetcher, _ = make_fetcher([])
    fetcher.list_source_refs = lambda app_id: ["version-1", "version-2", "develop"]
    versions = {
        "version-1": "1.1.0",
        "version-2": "1.3.0",
        "develop": "2.0.0",
    }
    fetcher.fetch = lambda app_id, source_ref: SimpleNamespace(
        descriptor=descriptor(app_id, source_ref, versions[source_ref])
    )

    assert fetcher.resolve_compatible_branch("sample_app", "^1.0.0") == "version-2"


def test_resolve_compatible_branch_fails_when_no_branch_matches():
    fetcher, _ = make_fetcher([])
    fetcher.list_source_refs = lambda app_id: ["version-2"]
    fetcher.fetch = lambda app_id, source_ref: SimpleNamespace(
        descriptor=descriptor(app_id, source_ref, "2.0.0")
    )

    with pytest.raises(MarketplaceFetchError, match="No published branch"):
        fetcher.resolve_compatible_branch("sample_app", "^1.0.0")


def test_resolve_compatible_branch_rejects_ambiguous_highest_version():
    fetcher, _ = make_fetcher([])
    fetcher.list_source_refs = lambda app_id: ["version-16", "stable"]
    fetcher.fetch = lambda app_id, source_ref: SimpleNamespace(
        descriptor=descriptor(app_id, source_ref, "1.5.0")
    )

    with pytest.raises(MarketplaceFetchError, match="Multiple branches"):
        fetcher.resolve_compatible_branch("sample_app", "^1.0.0")


def test_list_source_refs_discovers_nested_branch_refs():
    fetcher, calls = make_fetcher(
        [
            {"sha": "b" * 40},
            [
                {"type": "dir", "name": "version-1"},
                {"type": "dir", "name": "feature"},
            ],
            [{"type": "file", "name": "descriptor.json"}],
            [{"type": "file", "name": "descriptor.json"}],
        ]
    )

    assert fetcher.list_source_refs("sample_app") == ["feature", "version-1"]
    assert len(calls) == 4
