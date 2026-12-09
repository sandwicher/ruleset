"""Concurrent upstream fetcher with retries and primary/mirror fallback."""

from __future__ import annotations

import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

PRIMARY_BASE_URL = "https://ruleset.skk.moe"
MIRROR_BASE_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master"
GITHUB_TREE_API_URL = (
    "https://api.github.com/repos/SukkaLab/ruleset.skk.moe/git/trees/master?recursive=1"
)
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; ruleset-sync/1.0)"
_RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})


def _looks_like_html(content: str, content_type: str = "") -> bool:
    if "text/html" in content_type.lower():
        return True
    prefix = content.lstrip()[:256].lower()
    return prefix.startswith(("<!doctype html", "<html"))


@dataclass(frozen=True)
class FetchResult:
    """Outcome of fetching a single upstream relative path."""

    path: str
    content: str | None
    source_url: str | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Return True if upstream content was retrieved."""
        return self.content is not None


class Fetcher:
    """HTTP fetcher with retries, exponential backoff, and primary/mirror fallback."""

    def __init__(
        self,
        primary_base: str = PRIMARY_BASE_URL,
        mirror_base: str = MIRROR_BASE_URL,
        github_tree_url: str = GITHUB_TREE_API_URL,
        timeout: float = 20.0,
        retries: int = 3,
        backoff: float = 1.0,
        opener: Callable[..., object] | None = None,
    ) -> None:
        self.primary_base = primary_base.rstrip("/")
        self.mirror_base = mirror_base.rstrip("/")
        self.github_tree_url = github_tree_url
        self.timeout = timeout
        self.retries = max(1, retries)
        self.backoff = backoff
        self._opener = opener or urllib.request.urlopen

    def _http_get(
        self,
        url: str,
        extra_headers: dict[str, str] | None = None,
        reject_html: bool = False,
    ) -> str:
        """Perform HTTP GET with retries and exponential backoff."""
        headers = {"User-Agent": DEFAULT_USER_AGENT}
        if extra_headers:
            headers.update(extra_headers)
        last_error: Exception | None = None

        for attempt in range(self.retries):
            request = urllib.request.Request(url, headers=headers)
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    raw = response.read()
                    text = (
                        raw.decode("utf-8", errors="replace")
                        if isinstance(raw, bytes)
                        else str(raw)
                    )
                    resp_headers = getattr(response, "headers", None)
                    content_type = (
                        resp_headers.get("Content-Type", "") if resp_headers else ""
                    )
                    if reject_html and _looks_like_html(text, content_type):
                        raise ValueError(f"Unexpected HTML response from {url}")
                    return text
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code not in _RETRYABLE_HTTP_CODES:
                    raise
                last_error = exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = exc

            if attempt + 1 < self.retries and self.backoff > 0:
                time.sleep(self.backoff * (2**attempt))

        assert last_error is not None
        raise last_error

    def fetch_github_tree(self) -> str:
        """Fetch the recursive repository tree JSON from the GitHub API."""
        headers = {"Accept": "application/vnd.github+json"}
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self._http_get(self.github_tree_url, extra_headers=headers)

    def fetch_index(self) -> tuple[str, str]:
        """Fetch index HTML from primary site, falling back to GitHub tree API."""
        index_url = f"{self.primary_base}/"
        try:
            return "html", self._http_get(index_url)
        except Exception as primary_exc:
            try:
                return "github_tree", self.fetch_github_tree()
            except Exception as tree_exc:
                raise RuntimeError(
                    f"Failed to discover upstream files from primary ({primary_exc}) "
                    f"and GitHub tree API ({tree_exc})"
                ) from tree_exc

    def fetch_file(self, relative_path: str) -> FetchResult:
        """Fetch a single file from primary base, falling back to mirror base."""
        rel = relative_path.lstrip("/")
        errors: list[str] = []
        for base in (self.primary_base, self.mirror_base):
            url = f"{base}/{rel}"
            try:
                content = self._http_get(url, reject_html=True)
                return FetchResult(path=rel, content=content, source_url=url)
            except Exception as exc:
                errors.append(f"{url}: {exc}")
        return FetchResult(path=rel, content=None, error="; ".join(errors))

    def fetch_many(
        self, relative_paths: Sequence[str], max_workers: int = 8
    ) -> dict[str, FetchResult]:
        """Concurrently fetch multiple relative paths."""
        if not relative_paths:
            return {}
        results: dict[str, FetchResult] = {}
        worker_count = max(1, min(max_workers, len(relative_paths)))
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            future_map = {
                executor.submit(self.fetch_file, path): path for path in relative_paths
            }
            for future in as_completed(future_map):
                path = future_map[future]
                try:
                    results[path] = future.result()
                except Exception as exc:
                    results[path] = FetchResult(path=path, content=None, error=str(exc))
        return results
