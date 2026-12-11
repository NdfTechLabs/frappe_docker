import base64
import json
from contextlib import contextmanager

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


def test_fetch_returns_descriptor_and_immutable_provenance():
    descriptor = {
        "app_id": "sample_app",
        "release": {"version": "1.2.3"},
    }
    raw = json.dumps(descriptor).encode()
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

    result = fetcher.fetch("sample_app", "1.2.3")

    assert result.descriptor == descriptor
    assert result.repository == "NdfTechLabs/dt_master"
    assert result.requested_ref == "develop"
    assert result.commit_sha == "b" * 40
    assert result.blob_sha == "a" * 40
    assert result.path == "marketplace/apps/sample_app/1.2.3/descriptor.json"
    assert len(result.sha256) == 64
    assert len(calls) == 2


def test_fetch_rejects_descriptor_identity_mismatch():
    raw = json.dumps(
        {"app_id": "other_app", "release": {"version": "1.2.3"}}
    ).encode()
    fetcher, _ = make_fetcher(
        [
            {"sha": "b" * 40},
            {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
                "sha": "a" * 40,
            }
        ]
    )

    with pytest.raises(MarketplaceFetchError, match="app_id"):
        fetcher.fetch("sample_app", "1.2.3")


def test_fetch_rejects_invalid_registry_commit_sha():
    descriptor = {"app_id": "sample_app", "release": {"version": "1.2.3"}}
    raw = json.dumps(descriptor).encode()
    fetcher, _ = make_fetcher(
        [
            {"sha": "b" * 40},
            {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(raw).decode(),
                "sha": "a" * 40,
            },
            [{"sha": "not-a-commit"}],
        ]
    )

    with pytest.raises(MarketplaceFetchError, match="commit SHA"):
        fetcher.fetch("sample_app", "1.2.3")


def test_resolve_compatible_version_selects_highest_matching_release():
    fetcher, _ = make_fetcher(
        [
            [
                {"type": "dir", "name": "1.1.0"},
                {"type": "dir", "name": "1.3.0"},
                {"type": "dir", "name": "2.0.0"},
                {"type": "file", "name": "README.md"},
            ]
        ]
    )

    assert fetcher.resolve_compatible_version("sample_app", "^1.0.0") == "1.3.0"


def test_resolve_compatible_version_fails_when_no_release_matches():
    fetcher, _ = make_fetcher(
        [{"type": "dir", "name": "2.0.0"}]
    )

    with pytest.raises(MarketplaceFetchError, match="No published release"):
        fetcher.resolve_compatible_version("sample_app", "^1.0.0")
