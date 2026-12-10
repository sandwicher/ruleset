"""Upstream SukkaW/Surge discovery and parsing into unified IR."""

from __future__ import annotations

import json
import re
from pathlib import Path

from scripts.fetcher import Fetcher
from scripts.models import (
    DOMAIN_RULE_TYPES,
    IP_RULE_TYPES,
    RuleEntry,
    RuleSet,
    RuleType,
    deduplicate_entries,
    deduplicate_lines,
    is_placeholder_domain,
)

VALID_CATEGORIES: tuple[str, ...] = ("domainset", "non_ip", "ip")
PATH_PATTERN = re.compile(r"List/(?:domainset|non_ip|ip)/[A-Za-z0-9._-]*[A-Za-z0-9_-]")
_GITHUB_BLOB_PATTERN = re.compile(r"^List/(?:domainset|non_ip|ip)/[^/]+$")
_DEPRECATED_PATTERN = re.compile(r"\bdeprecated\b", re.IGNORECASE)
_INLINE_COMMENT_RE = re.compile(r"\s+(?:#|//).*$")

STRIP_PARAMS: frozenset[str] = frozenset(
    {"extended-matching", "extend-matching", "pre-matching", "force-remote-dns"}
)

_RAW_VALUE_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.URL_REGEX, RuleType.USER_AGENT, RuleType.PROCESS_NAME}
)

_TYPE_MAP: dict[str, RuleType] = {rt.value: rt for rt in RuleType}


def discover_from_html(html: str) -> list[str]:
    """Extract unique sorted ruleset paths from ruleset.skk.moe HTML."""
    return sorted(set(PATH_PATTERN.findall(html)))


def discover_from_github_tree(payload: str) -> list[str]:
    """Extract unique sorted ruleset paths from GitHub recursive tree JSON."""
    data = json.loads(payload)
    paths: set[str] = set()
    for item in data.get("tree", []):
        if item.get("type") == "blob":
            path = item.get("path", "")
            if _GITHUB_BLOB_PATTERN.match(path):
                paths.add(path)
    return sorted(paths)


def discover_paths(fetcher: Fetcher) -> list[str]:
    """Dynamically discover all upstream List/{domainset,non_ip,ip} file paths."""
    kind, payload = fetcher.fetch_index()
    if kind == "html":
        paths = discover_from_html(payload)
        if paths:
            return paths
        tree_payload = fetcher.fetch_github_tree()
        return discover_from_github_tree(tree_payload)
    return discover_from_github_tree(payload)


def is_deprecated_content(content: str) -> bool:
    """Return True if leading header comments mark the file as deprecated."""
    checked = 0
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", "//", ";")):
            if _DEPRECATED_PATTERN.search(stripped):
                return True
            checked += 1
            if checked >= 25:
                break
        else:
            break
    return False


def _strip_inline_comment(text: str) -> str:
    """Strip inline # or // comments preceded by whitespace."""
    return _INLINE_COMMENT_RE.sub("", text).strip()


def _is_stripped_param(param: str) -> bool:
    lowered = param.strip().lower()
    return lowered in STRIP_PARAMS or lowered.startswith("update-interval=")


def parse_domainset(content: str, name: str, source_path: str) -> RuleSet:
    """Parse an upstream List/domainset/* file into IR entries."""
    if is_deprecated_content(content):
        return RuleSet(
            category="domainset",
            name=name,
            source_path=source_path,
            deprecated=True,
        )

    raw_entries: list[RuleEntry] = []
    skipped_placeholder = 0

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        token = _strip_inline_comment(stripped)
        if not token:
            continue
        if is_placeholder_domain(token):
            skipped_placeholder += 1
            continue
        if token.startswith("."):
            entry = RuleEntry(RuleType.DOMAIN_SUFFIX, token[1:])
        else:
            entry = RuleEntry(RuleType.DOMAIN, token)
        if not entry.value:
            continue
        raw_entries.append(entry)

    entries, dedup_removed = deduplicate_entries(raw_entries)
    surge_lines = [
        f".{entry.value}" if entry.rule_type == RuleType.DOMAIN_SUFFIX else entry.value
        for entry in entries
    ]
    return RuleSet(
        category="domainset",
        name=name,
        source_path=source_path,
        entries=entries,
        surge_lines=surge_lines,
        skipped_placeholder=skipped_placeholder,
        dedup_removed=dedup_removed,
    )


def parse_ruleset(
    content: str, category: str, name: str, source_path: str
) -> RuleSet:
    """Parse an upstream List/non_ip/* or List/ip/* file into IR entries."""
    if is_deprecated_content(content):
        return RuleSet(
            category=category,
            name=name,
            source_path=source_path,
            deprecated=True,
        )

    raw_entries: list[RuleEntry] = []
    raw_surge_lines: list[str] = []
    skipped_placeholder = 0
    skipped_unsupported: dict[str, int] = {}
    surge_skipped: dict[str, int] = {}

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        if "," not in stripped:
            skipped_unsupported["MALFORMED"] = (
                skipped_unsupported.get("MALFORMED", 0) + 1
            )
            surge_skipped["MALFORMED"] = surge_skipped.get("MALFORMED", 0) + 1
            continue

        raw_type, rest = stripped.split(",", 1)
        type_key = raw_type.strip().upper()
        rule_type = _TYPE_MAP.get(type_key)
        if rule_type is None:
            skipped_unsupported[type_key] = skipped_unsupported.get(type_key, 0) + 1
            if surge_body := rest.strip():
                raw_surge_lines.append(f"{type_key},{surge_body}")
            continue

        body = rest.strip()
        if rule_type not in _RAW_VALUE_TYPES:
            body = _strip_inline_comment(body)
        if not body:
            continue

        if rule_type in DOMAIN_RULE_TYPES:
            raw_segments = [seg.strip() for seg in body.split(",")]
            if is_placeholder_domain(raw_segments[0]):
                skipped_placeholder += 1
                continue
            domain_val = raw_segments[0].lower()
            if rule_type in {RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX}:
                domain_val = domain_val.lstrip(".")
            if not domain_val:
                continue
            surge_segments = [domain_val, *(seg for seg in raw_segments[1:] if seg)]
            surge_line = f"{rule_type.value},{','.join(surge_segments)}"
        elif rule_type in _RAW_VALUE_TYPES:
            surge_line = f"{rule_type.value},{body}"
        else:
            ip_segments = [seg.strip() for seg in body.split(",") if seg.strip()]
            if not ip_segments:
                continue
            surge_line = f"{rule_type.value},{','.join(ip_segments)}"

        raw_surge_lines.append(surge_line)

        segments = [seg.strip() for seg in body.split(",")]
        no_resolve = False

        # Pop known Surge/IP trailing modifiers from the right so commas inside
        # patterns such as URL-REGEX (`{1,3}`) remain intact.
        while len(segments) > 1:
            tail = segments[-1].lower()
            if tail == "no-resolve":
                if rule_type in IP_RULE_TYPES:
                    no_resolve = True
                segments.pop()
            elif _is_stripped_param(tail):
                segments.pop()
            else:
                break

        if len(segments) > 1 and rule_type not in _RAW_VALUE_TYPES:
            skipped_unsupported["UNKNOWN_PARAM"] = (
                skipped_unsupported.get("UNKNOWN_PARAM", 0) + 1
            )
            continue

        value = ",".join(segments).strip()
        if not value:
            continue

        entry = RuleEntry(rule_type, value, no_resolve=no_resolve)
        if not entry.value:
            continue
        raw_entries.append(entry)

    entries, dedup_removed = deduplicate_entries(raw_entries)
    surge_lines, _ = deduplicate_lines(raw_surge_lines)
    return RuleSet(
        category=category,
        name=name,
        source_path=source_path,
        entries=entries,
        surge_lines=surge_lines,
        skipped_placeholder=skipped_placeholder,
        skipped_unsupported=skipped_unsupported,
        surge_skipped=surge_skipped,
        dedup_removed=dedup_removed,
    )


def parse_source(source_path: str, content: str) -> RuleSet:
    """Parse an upstream file given its relative path (List/<category>/<file>)."""
    parts = Path(source_path).parts
    if len(parts) != 3 or parts[0] != "List" or parts[1] not in VALID_CATEGORIES:
        raise ValueError(f"Unexpected upstream path: {source_path}")
    category = parts[1]
    name = Path(parts[2]).stem
    if category == "domainset":
        return parse_domainset(content, name=name, source_path=source_path)
    return parse_ruleset(content, category=category, name=name, source_path=source_path)
