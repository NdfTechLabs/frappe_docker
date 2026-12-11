"""Fetch rolling Marketplace App Descriptors from the trusted DT Master registry."""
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
    """Read rolling descriptors keyed by app ID and source branch."""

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
        self._registry_commit_sha: str | None = None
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
                raise MarketplaceFetchError(f"Marketplace resource not found: {url}") from exc
            if exc.code == 403:
                raise MarketplaceFetchError(
                    "Marketplace request was forbidden or GitHub API rate limit was reached."
                ) from exc
            raise MarketplaceFetchError(
                f"Marketplace request failed with HTTP {exc.code}."
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MarketplaceFetchError(f"Marketplace request failed: {exc}") from exc
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MarketplaceFetchError("Marketplace API returned invalid JSON.") from exc

    @staticmethod
    def _validate_identity(app_id: str, source_ref: str | None = None) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", app_id or ""):
            raise MarketplaceFetchError("Invalid Marketplace app_id.")
        if source_ref is not None:
            if (
                not source_ref
                or source_ref.strip() != source_ref
                or source_ref.startswith("/")
                or source_ref.endswith("/")
                or "//" in source_ref
                or ".." in source_ref
                or any(char in source_ref for char in ("\\", "~", "^", ":", "?", "*", "[", "]"))
                or any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in source_ref)
                or any(not part or part.startswith(".") or part.endswith(".lock") for part in source_ref.split("/"))
            ):
                raise MarketplaceFetchError("Invalid Marketplace source_ref.")

    def _api_root(self) -> str:
        owner, name = self.repository.split("/", 1)
        return f"https://api.github.com/repos/{owner}/{name}"

    def _resolve_registry_commit(self) -> str:
        if self._registry_commit_sha:
            return self._registry_commit_sha
        ref_url = f"{self._api_root()}/commits/{urllib.parse.quote(self.ref, safe='')}"
        ref_commit = self._request_json(ref_url)
        commit_sha = ref_commit.get("sha") if isinstance(ref_commit, dict) else None
        if not isinstance(commit_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", commit_sha):
            raise MarketplaceFetchError(
                "Unable to resolve configured marketplace ref to a commit SHA."
            )
        self._registry_commit_sha = commit_sha
        return commit_sha

    def fetch(self, app_id: str, source_ref: str) -> MarketplaceDescriptor:
        """Fetch the current descriptor for an app's source branch."""
        self._validate_identity(app_id, source_ref)
        path = f"marketplace/apps/{app_id}/{source_ref}/descriptor.json"
        encoded_path = urllib.parse.quote(path, safe="/")
        commit_sha = self._resolve_registry_commit()
        contents_url = (
            f"{self._api_root()}/contents/{encoded_path}"
            f"?ref={commit_sha}"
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
            raise MarketplaceFetchError("Fetched descriptor app_id does not match the request.")
        source = descriptor.get("source")
        if not isinstance(source, dict) or source.get("default_ref") != source_ref:
            raise MarketplaceFetchError(
                "Fetched descriptor source.default_ref does not match the requested branch."
            )
        release = descriptor.get("release")
        if not isinstance(release, dict):
            raise MarketplaceFetchError("Fetched descriptor has no release metadata.")
        try:
            SemVerVersion(release.get("version", ""))
        except ValueError as exc:
            raise MarketplaceFetchError(
                "Fetched descriptor has an invalid SemVer release.version."
            ) from exc

        blob_sha = item.get("sha")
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

    def list_source_refs(self, app_id: str) -> list[str]:
        """List published branch refs for an app, supporting nested Git refs."""
        self._validate_identity(app_id)
        root = f"marketplace/apps/{app_id}"
        commit_sha = self._resolve_registry_commit()
        refs: list[str] = []

        def walk(path: str, prefix: str = "") -> None:
            url = (
                f"{self._api_root()}/contents/{urllib.parse.quote(path, safe='/')}"
                f"?ref={commit_sha}"
            )
            entries = self._request_json(url)
            if not isinstance(entries, list):
                return
            for item in entries:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                kind = item.get("type")
                if not isinstance(name, str):
                    continue
                relative = f"{prefix}/{name}" if prefix else name
                if kind == "dir":
                    walk(f"{path}/{name}", relative)
                elif kind == "file" and name == "descriptor.json":
                    refs.append(relative.removesuffix("/descriptor.json"))

        walk(root)
        return sorted(set(refs))

    def resolve_compatible_branch(self, app_id: str, constraint: str) -> str:
        """Select the branch whose rolling descriptor has the highest compatible SemVer."""
        self._validate_identity(app_id)
        try:
            spec = NpmSpec(constraint)
        except (TypeError, ValueError) as exc:
            raise MarketplaceFetchError(
                f"Invalid Marketplace release constraint for {app_id}: {constraint}"
            ) from exc

        compatible: list[tuple[SemVerVersion, str]] = []
        for source_ref in self.list_source_refs(app_id):
            try:
                fetched = self.fetch(app_id, source_ref)
                version = SemVerVersion(fetched.descriptor["release"]["version"])
            except MarketplaceFetchError:
                continue
            if version in spec:
                compatible.append((version, source_ref))

        if not compatible:
            raise MarketplaceFetchError(
                f"No published branch of {app_id} has a descriptor satisfying {constraint}."
            )
        highest = max(version for version, _ in compatible)
        matches = sorted(source_ref for version, source_ref in compatible if version == highest)
        if len(matches) > 1:
            raise MarketplaceFetchError(
                f"Multiple branches of {app_id} publish compatible version {highest}: "
                + ", ".join(matches)
                + ". Select a source_ref explicitly in the manifest."
            )
        return matches[0]
