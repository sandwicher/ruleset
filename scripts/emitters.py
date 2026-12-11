"""Multi-client emitters (Surge, Loon, Quantumult X, Clash/mihomo) consuming unified IR."""

from __future__ import annotations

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


class BaseEmitter(ABC):
    """Abstract base class for client-specific rule emitters."""

    client_id: str
    display_name: str
    supports_bundle: bool = False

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
        sorted_filtered = {k: filtered[k] for k in sorted(filtered) if filtered[k] > 0}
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
                key = entry.rule_type.value
                filtered[key] = filtered.get(key, 0) + 1
            elif formatted not in seen_lines:
                seen_lines.add(formatted)
                lines.append(formatted)

        return self._build_emit_result(
            name=name,
            source_desc=source_desc,
            lines=lines,
            filtered=filtered,
        )

    def emit_ruleset(self, ruleset: RuleSet, source_desc: str) -> EmitResult:
        """Render ruleset content for this client from a parsed RuleSet."""
        return self.emit(
            name=ruleset.name,
            category=ruleset.category,
            entries=ruleset.entries,
            source_desc=source_desc,
            upstream_skipped=ruleset.skipped_unsupported,
        )


def _format_surge_like(entry: RuleEntry, supported: set[RuleType]) -> str | None:
    if entry.rule_type not in supported:
        return None
    base = f"{entry.rule_type.value},{entry.value}"
    if entry.no_resolve:
        return f"{base},no-resolve"
    return base


class SurgeEmitter(BaseEmitter):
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


class LoonEmitter(BaseEmitter):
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


class QuantumultXEmitter(BaseEmitter):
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


class ClashEmitter(BaseEmitter):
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


EMITTERS: list[BaseEmitter] = [
    SurgeEmitter(),
    LoonEmitter(),
    QuantumultXEmitter(),
    ClashEmitter(),
]
