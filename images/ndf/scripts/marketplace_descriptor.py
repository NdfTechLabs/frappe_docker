"""Fetch immutable Marketplace App Descriptors from the trusted DT Master registry."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from semantic_version import NpmSpec, Version as SemVerVersion


class MarketplaceFetchError(Exception):
    """Raised when a published Marketplace App Descriptor cannot be retrieved."""


@dataclass(frozen=True)
class MarketplaceDescriptor:
    descriptor: dict[str, Any]
    repository: str
    requested_ref: str
    commit_sha: str
    path: str
    blob_sha: str
    sha256: str


class MarketplaceDescriptorFetcher:
    """Read descriptors from one NDF-controlled GitHub marketplace repository."""

    def __init__(
        self,
        repository: str | None = None,
        ref: str | None = None,
        token: str | None = None,
        timeout: int = 20,
        opener: Callable[..., Any] | None = None,
    ):
        self.repository = repository or os.getenv(
            "NDF_MARKETPLACE_REPOSITORY", "NdfTechLabs/dt_master"
        )
        self.ref = ref or os.getenv("NDF_MARKETPLACE_REF", "develop")
        self.token = token or os.getenv("GITHUB_TOKEN")
        self.timeout = timeout
        self.opener = opener or urllib.request.urlopen
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repository):
            raise MarketplaceFetchError("Invalid configured marketplace repository.")
        if not self.ref or self.ref.strip() != self.ref or self.ref.startswith("-"):
            raise MarketplaceFetchError("Invalid configured marketplace ref.")

    def _request_json(self, url: str) -> Any:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "NDF-Marketplace-Descriptor-Consumer",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with self.opener(request, timeout=self.timeout) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise MarketplaceFetchError(
                    f"Marketplace descriptor not found: {url}"
                ) from exc
            if exc.code == 403:
                raise MarketplaceFetchError(
                    "Marketplace request was forbidden or GitHub API rate limit was reached."
                ) from exc
            raise MarketplaceFetchError(
                f"Marketplace request failed with HTTP {exc.code}."
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MarketplaceFetchError(
                f"Marketplace request failed: {exc}"
            ) from exc
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MarketplaceFetchError("Marketplace API returned invalid JSON.") from exc

    def resolve_compatible_version(self, app_id: str, constraint: str) -> str:
        """Select the highest published SemVer release satisfying a dependency range."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", app_id or ""):
            raise MarketplaceFetchError("Invalid Marketplace app_id.")
        try:
            spec = NpmSpec(constraint)
        except (TypeError, ValueError) as exc:
            raise MarketplaceFetchError(
                f"Invalid Marketplace release constraint for {app_id}: {constraint}"
            ) from exc
        owner, name = self.repository.split("/", 1)
        path = f"marketplace/apps/{app_id}"
        url = (
            f"https://api.github.com/repos/{owner}/{name}/contents/{path}"
            f"?ref={urllib.parse.quote(self.ref, safe='')}"
        )
        entries = self._request_json(url)
        if not isinstance(entries, list):
            raise MarketplaceFetchError(
                f"Marketplace release catalogue is unavailable for {app_id}."
            )
        compatible = []
        for item in entries:
            if not isinstance(item, dict) or item.get("type") != "dir":
                continue
            try:
                version = SemVerVersion(item.get("name", ""))
            except ValueError:
                continue
            if version in spec:
                compatible.append(version)
        if not compatible:
            raise MarketplaceFetchError(
                f"No published release of {app_id} satisfies {constraint}."
            )
        return str(max(compatible))

    def fetch(self, app_id: str, release_version: str) -> MarketplaceDescriptor:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", app_id or ""):
            raise MarketplaceFetchError("Invalid Marketplace app_id.")
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?", release_version or ""):
            raise MarketplaceFetchError("Invalid Marketplace release version.")

        path = f"marketplace/apps/{app_id}/{release_version}/descriptor.json"
        encoded_path = urllib.parse.quote(path, safe="/")
        owner, name = self.repository.split("/", 1)
        api_root = f"https://api.github.com/repos/{owner}/{name}"
        contents_url = (
            f"{api_root}/contents/{encoded_path}?ref="
            f"{urllib.parse.quote(self.ref, safe='')}"
        )
        item = self._request_json(contents_url)
        if not isinstance(item, dict) or item.get("type") != "file":
            raise MarketplaceFetchError("Marketplace descriptor response is not a file.")
        if item.get("encoding") != "base64" or not isinstance(item.get("content"), str):
            raise MarketplaceFetchError("Marketplace descriptor has unsupported content encoding.")
        try:
            raw = base64.b64decode(item["content"], validate=False)
            descriptor = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MarketplaceFetchError("Marketplace descriptor content is invalid.") from exc

        if not isinstance(descriptor, dict):
            raise MarketplaceFetchError("Marketplace descriptor must be a JSON object.")
        if descriptor.get("app_id") != app_id:
            raise MarketplaceFetchError("Fetched descriptor app_id does not match the requested app.")
        release = descriptor.get("release")
        if not isinstance(release, dict) or release.get("version") != release_version:
            raise MarketplaceFetchError("Fetched descriptor release version does not match the request.")

        commits_url = (
            f"{api_root}/commits?path={urllib.parse.quote(path, safe='/')}"
            f"&sha={urllib.parse.quote(self.ref, safe='')}&per_page=1"
        )
        commits = self._request_json(commits_url)
        if not isinstance(commits, list) or not commits:
            raise MarketplaceFetchError("Unable to resolve marketplace descriptor commit provenance.")
        commit_sha = commits[0].get("sha") if isinstance(commits[0], dict) else None
        blob_sha = item.get("sha")
        if not isinstance(commit_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", commit_sha):
            raise MarketplaceFetchError("Marketplace returned an invalid descriptor commit SHA.")
        if not isinstance(blob_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", blob_sha):
            raise MarketplaceFetchError("Marketplace returned an invalid descriptor blob SHA.")

        return MarketplaceDescriptor(
            descriptor=descriptor,
            repository=self.repository,
            requested_ref=self.ref,
            commit_sha=commit_sha,
            path=path,
            blob_sha=blob_sha,
            sha256=hashlib.sha256(raw).hexdigest(),
        )
