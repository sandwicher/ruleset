"""Multi-client emitters (Surge, Loon, Quantumult X, Clash/mihomo, sing-box) consuming unified IR."""

from __future__ import annotations

import ipaddress
import json
import re
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass

from scripts.models import RuleEntry, RuleSet, RuleType, deduplicate_lines


@dataclass(frozen=True)
class EmitResult:
    """Formatted output content and per-client statistics."""

    content: str
    emitted_count: int
    filtered_counts: dict[str, int]


def _record_filtered(counts: dict[str, int], rule_type: RuleType) -> None:
    """Increment filtered counter for a skipped rule type."""
    key = rule_type.value
    counts[key] = counts.get(key, 0) + 1


def _normalize_filtered_counts(counts: dict[str, int]) -> dict[str, int]:
    """Return sorted filtered counts containing only positive entries."""
    return {k: counts[k] for k in sorted(counts) if counts[k] > 0}


class BaseEmitter(ABC):
    """Abstract base class for client-specific rule emitters."""

    client_id: str
    supports_bundle: bool = False

    @abstractmethod
    def output_extension(self, category: str) -> str:
        """Return output file extension for the given category."""

    @abstractmethod
    def emit(
        self,
        name: str,
        category: str,
        entries: Sequence[RuleEntry],
        source_desc: str,
        upstream_skipped: dict[str, int] | None = None,
    ) -> EmitResult:
        """Render deterministic, timestamp-free ruleset content from IR entries."""

    def emit_ruleset(self, ruleset: RuleSet, source_desc: str) -> EmitResult:
        """Render ruleset content for this client from a parsed RuleSet."""
        return self.emit(
            name=ruleset.name,
            category=ruleset.category,
            entries=ruleset.entries,
            source_desc=source_desc,
            upstream_skipped=ruleset.skipped_unsupported,
        )


class LineEmitter(BaseEmitter):
    """Abstract base class for line-oriented text ruleset emitters."""

    display_name: str

    def output_extension(self, category: str) -> str:
        """Return output file extension for the given category."""
        return ".list"

    @abstractmethod
    def format_entry(self, entry: RuleEntry, category: str) -> str | None:
        """Format a single IR entry for this client, or return None to skip."""

    def _build_emit_result(
        self,
        name: str,
        source_desc: str,
        lines: Sequence[str],
        filtered: dict[str, int],
    ) -> EmitResult:
        """Render deterministic, timestamp-free ruleset content from formatted lines."""
        sorted_filtered = _normalize_filtered_counts(filtered)
        total_filtered = sum(sorted_filtered.values())
        if total_filtered > 0:
            breakdown = ", ".join(f"{k}: {v}" for k, v in sorted_filtered.items())
            filtered_line = f"# Filtered: {total_filtered} ({breakdown})"
        else:
            filtered_line = "# Filtered: 0"

        header = [
            f"# Name: {name}",
            f"# Target: {self.display_name}",
            f"# Source: {source_desc}",
            f"# Rules: {len(lines)}",
            filtered_line,
        ]
        content = "\n".join([*header, *lines]) + "\n"
        return EmitResult(
            content=content,
            emitted_count=len(lines),
            filtered_counts=sorted_filtered,
        )

    def emit(
        self,
        name: str,
        category: str,
        entries: Sequence[RuleEntry],
        source_desc: str,
        upstream_skipped: dict[str, int] | None = None,
    ) -> EmitResult:
        """Render deterministic, timestamp-free ruleset content from IR entries."""
        filtered: dict[str, int] = dict(upstream_skipped or {})
        lines: list[str] = []
        seen_lines: set[str] = set()

        for entry in entries:
            formatted = self.format_entry(entry, category)
            if formatted is None:
                _record_filtered(filtered, entry.rule_type)
            elif formatted not in seen_lines:
                seen_lines.add(formatted)
                lines.append(formatted)

        return self._build_emit_result(
            name=name,
            source_desc=source_desc,
            lines=lines,
            filtered=filtered,
        )


def _format_surge_like(entry: RuleEntry, supported: set[RuleType]) -> str | None:
    if entry.rule_type not in supported:
        return None
    base = f"{entry.rule_type.value},{entry.value}"
    if entry.no_resolve:
        return f"{base},no-resolve"
    return base


class SurgeEmitter(LineEmitter):
    """Emitter for Surge native domainset (.conf) and ruleset (.list) files."""

    client_id = "surge"
    display_name = "Surge"
    supports_bundle = False

    _SUPPORTED_RULES: set[RuleType] = set(RuleType)

    def output_extension(self, category: str) -> str:
        return ".conf" if category == "domainset" else ".list"

    def format_entry(self, entry: RuleEntry, category: str) -> str | None:
        if category == "domainset":
            if entry.rule_type == RuleType.DOMAIN_SUFFIX:
                return f".{entry.value}"
            if entry.rule_type == RuleType.DOMAIN:
                return entry.value
            return None
        return _format_surge_like(entry, self._SUPPORTED_RULES)

    def emit_native(
        self,
        name: str,
        category: str,
        lines: Sequence[str],
        source_desc: str,
        upstream_skipped: dict[str, int] | None = None,
    ) -> EmitResult:
        """Render cleaned native Surge lines directly without IR filtering."""
        non_empty = [line for line in lines if line]
        unique_lines, _ = deduplicate_lines(non_empty)
        return self._build_emit_result(
            name=name,
            source_desc=source_desc,
            lines=unique_lines,
            filtered=dict(upstream_skipped or {}),
        )

    def emit_ruleset(self, ruleset: RuleSet, source_desc: str) -> EmitResult:
        """Render native cleaned Surge lines for parsed RuleSet."""
        return self.emit_native(
            name=ruleset.name,
            category=ruleset.category,
            lines=ruleset.surge_lines,
            source_desc=source_desc,
            upstream_skipped=ruleset.surge_skipped,
        )


class LoonEmitter(LineEmitter):
    """Emitter for Loon ruleset (.list) files."""

    client_id = "loon"
    display_name = "Loon"
    supports_bundle = True

    _SUPPORTED_RULES: set[RuleType] = {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.USER_AGENT,
        RuleType.IP_CIDR,
        RuleType.IP_CIDR6,
        RuleType.IP_ASN,
    }

    def format_entry(self, entry: RuleEntry, category: str) -> str | None:
        return _format_surge_like(entry, self._SUPPORTED_RULES)


class QuantumultXEmitter(LineEmitter):
    """Emitter for Quantumult X filter (.list) files."""

    client_id = "qx"
    display_name = "Quantumult X"
    supports_bundle = True

    _TYPE_PREFIX: dict[RuleType, str] = {
        RuleType.DOMAIN: "host",
        RuleType.DOMAIN_SUFFIX: "host-suffix",
        RuleType.DOMAIN_KEYWORD: "host-keyword",
        RuleType.DOMAIN_WILDCARD: "host-wildcard",
        RuleType.USER_AGENT: "user-agent",
        RuleType.IP_CIDR: "ip-cidr",
        RuleType.IP_CIDR6: "ip6-cidr",
        RuleType.IP_ASN: "ip-asn",
    }

    def format_entry(self, entry: RuleEntry, category: str) -> str | None:
        prefix = self._TYPE_PREFIX.get(entry.rule_type)
        if prefix is None:
            return None
        return f"{prefix},{entry.value},PROXY"


class ClashEmitter(LineEmitter):
    """Emitter for Clash (mihomo) rule-provider (.list) files."""

    client_id = "clash"
    display_name = "Clash (mihomo)"
    supports_bundle = False

    _CLASSICAL_RULES: set[RuleType] = {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.DOMAIN_WILDCARD,
        RuleType.IP_CIDR,
        RuleType.IP_CIDR6,
    }

    def format_entry(self, entry: RuleEntry, category: str) -> str | None:
        if category == "domainset":
            if entry.rule_type == RuleType.DOMAIN_SUFFIX:
                return f"+.{entry.value}"
            if entry.rule_type == RuleType.DOMAIN:
                return entry.value
            return None
        if category == "ip":
            if entry.rule_type in {RuleType.IP_CIDR, RuleType.IP_CIDR6}:
                return entry.value
            return None
        if entry.rule_type in {RuleType.IP_CIDR, RuleType.IP_CIDR6}:
            return f"{entry.rule_type.value},{entry.value},no-resolve"
        return _format_surge_like(entry, self._CLASSICAL_RULES)


_REGEX_SPECIAL_CHARS: frozenset[str] = frozenset(".^$+{}|()\\]")


def _parse_glob_char_class(pattern: str, start: int) -> tuple[str, int] | None:
    """Parse a glob `[...]` class starting at `start` into a Go RE2 class."""
    n = len(pattern)
    body_start = start + 1
    negate = ""
    if body_start < n and pattern[body_start] in {"!", "^"}:
        negate = "^"
        body_start += 1
    j = body_start
    if j < n and pattern[j] == "]":
        j += 1
    while j < n and pattern[j] != "]":
        j += 1
    if j >= n:
        return None
    escaped_inner = (
        pattern[body_start:j].replace("\\", "\\\\").replace("[", "\\[")
    )
    if escaped_inner.startswith("]"):
        escaped_inner = "\\" + escaped_inner
    candidate = f"[{negate}{escaped_inner}]"
    try:
        re.compile(candidate)
    except re.error:
        return None
    return candidate, j + 1


def _wildcard_to_domain_regex(pattern: str) -> str:
    """Convert a Surge DOMAIN-WILDCARD pattern into a Go RE2-compatible regex."""
    parts = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            parts.append(".*")
            i += 1
        elif ch == "?":
            parts.append(".")
            i += 1
        elif ch == "[":
            parsed = _parse_glob_char_class(pattern, i)
            if parsed is not None:
                regex_class, i = parsed
                parts.append(regex_class)
            else:
                parts.append(r"\[")
                i += 1
        elif ch in _REGEX_SPECIAL_CHARS:
            parts.append(f"\\{ch}")
            i += 1
        else:
            parts.append(ch)
            i += 1
    parts.append("$")
    return "".join(parts)


def _has_wildcard_meta(pattern: str) -> bool:
    """Return True if a DOMAIN-WILDCARD pattern contains glob metacharacters."""
    return any(ch in pattern for ch in "*?[")


def _normalize_ip_cidr(value: str) -> str:
    """Normalize IP/CIDR strings (including canonical RFC 5952 IPv6 compression)."""
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def _is_covered_by_suffix(domain: str, suffixes: set[str]) -> bool:
    """Return True if domain equals or is a subdomain of any suffix in suffixes."""
    if domain in suffixes:
        return True
    idx = domain.find(".")
    while idx != -1:
        if domain[idx + 1 :] in suffixes:
            return True
        idx = domain.find(".", idx + 1)
    return False


class SingBoxEmitter(BaseEmitter):
    """Emitter for sing-box source rule-set (.json, version 2) files."""

    client_id = "sing-box"
    supports_bundle = True
    RULE_SET_VERSION = 2

    _FIELD_ORDER: tuple[str, ...] = (
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
    )
    _DOMAINSET_RULES: frozenset[RuleType] = frozenset(
        {RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX}
    )
    _IP_RULES: frozenset[RuleType] = frozenset(
        {RuleType.IP_CIDR, RuleType.IP_CIDR6}
    )
    _NON_IP_RULES: frozenset[RuleType] = frozenset(
        {
            RuleType.DOMAIN,
            RuleType.DOMAIN_SUFFIX,
            RuleType.DOMAIN_KEYWORD,
            RuleType.DOMAIN_WILDCARD,
        }
    )
    _SIMPLE_FIELD_MAP: dict[RuleType, str] = {
        RuleType.DOMAIN: "domain",
        RuleType.DOMAIN_SUFFIX: "domain_suffix",
        RuleType.DOMAIN_KEYWORD: "domain_keyword",
    }

    def output_extension(self, category: str) -> str:
        return ".json"

    def _classify_entry(self, entry: RuleEntry, category: str) -> tuple[str, str] | None:
        allowed = (
            self._DOMAINSET_RULES
            if category == "domainset"
            else self._IP_RULES
            if category == "ip"
            else self._NON_IP_RULES
        )
        if entry.rule_type not in allowed:
            return None
        if entry.rule_type == RuleType.DOMAIN_WILDCARD:
            if not _has_wildcard_meta(entry.value) and not entry.value.startswith("."):
                return ("domain", entry.value)
            return ("domain_regex", _wildcard_to_domain_regex(entry.value))
        if entry.rule_type in {RuleType.IP_CIDR, RuleType.IP_CIDR6}:
            return ("ip_cidr", _normalize_ip_cidr(entry.value))
        return (self._SIMPLE_FIELD_MAP[entry.rule_type], entry.value)

    def emit(
        self,
        name: str,
        category: str,
        entries: Sequence[RuleEntry],
        source_desc: str,
        upstream_skipped: dict[str, int] | None = None,
    ) -> EmitResult:
        """Render deterministic pure-JSON sing-box source rule-set content."""
        filtered: dict[str, int] = dict(upstream_skipped or {})
        buckets: dict[str, list[str]] = {field: [] for field in self._FIELD_ORDER}
        seen: dict[str, set[str]] = {field: set() for field in self._FIELD_ORDER}

        for entry in entries:
            classified = self._classify_entry(entry, category)
            if classified is None:
                _record_filtered(filtered, entry.rule_type)
                continue
            field, value = classified
            if value not in seen[field]:
                seen[field].add(value)
                buckets[field].append(value)

        if buckets["domain"] and seen["domain_suffix"]:
            buckets["domain"] = [
                d
                for d in buckets["domain"]
                if not _is_covered_by_suffix(d, seen["domain_suffix"])
            ]

        sorted_filtered = _normalize_filtered_counts(filtered)
        rule_obj = {field: buckets[field] for field in self._FIELD_ORDER if buckets[field]}
        emitted_count = sum(len(values) for values in rule_obj.values())
        payload = {
            "version": self.RULE_SET_VERSION,
            "rules": [rule_obj] if rule_obj else [],
        }
        content = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        return EmitResult(
            content=content,
            emitted_count=emitted_count,
            filtered_counts=sorted_filtered,
        )


EMITTERS: list[BaseEmitter] = [
    SurgeEmitter(),
    LoonEmitter(),
    QuantumultXEmitter(),
    ClashEmitter(),
    SingBoxEmitter(),
]
