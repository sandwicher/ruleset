"""Unified intermediate representation (IR) models and cleaning utilities."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum


class RuleType(str, Enum):
    """Supported intermediate representation rule types."""

    DOMAIN = "DOMAIN"
    DOMAIN_SUFFIX = "DOMAIN-SUFFIX"
    DOMAIN_KEYWORD = "DOMAIN-KEYWORD"
    DOMAIN_WILDCARD = "DOMAIN-WILDCARD"
    USER_AGENT = "USER-AGENT"
    URL_REGEX = "URL-REGEX"
    PROCESS_NAME = "PROCESS-NAME"
    IP_CIDR = "IP-CIDR"
    IP_CIDR6 = "IP-CIDR6"
    IP_ASN = "IP-ASN"


IP_RULE_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.IP_CIDR, RuleType.IP_CIDR6, RuleType.IP_ASN}
)

DOMAIN_RULE_TYPES: frozenset[RuleType] = frozenset(
    {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.DOMAIN_WILDCARD,
    }
)

# Matches Sukka's canary/placeholder domains across observed leetspeak variants.
_PLACEHOLDER_PATTERN = re.compile(
    r"^[7t]h[1i][5s][._-]ru[1l][3e][5s][3e]t[._-][1i][5s][._-]"
    r"m[4a]d[3e][._-]by[._-][5s]ukk[4a]w(?:[._-]ruleset)?\.skk\.moe$",
    re.IGNORECASE,
)


def is_placeholder_domain(domain: str) -> bool:
    """Return True if domain is a Sukka placeholder/canary verification domain."""
    normalized = domain.strip().lstrip(".")
    return bool(_PLACEHOLDER_PATTERN.match(normalized))


@dataclass(frozen=True)
class RuleEntry:
    """Normalized single rule in the unified IR."""

    rule_type: RuleType
    value: str
    no_resolve: bool = False

    def __post_init__(self) -> None:
        cleaned = self.value.strip()
        if self.rule_type in DOMAIN_RULE_TYPES:
            cleaned = cleaned.lower()
        if self.rule_type in {RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX}:
            cleaned = cleaned.lstrip(".")
        object.__setattr__(self, "value", cleaned)
        if self.rule_type not in IP_RULE_TYPES:
            object.__setattr__(self, "no_resolve", False)


@dataclass
class RuleSet:
    """Parsed ruleset along with cleaning and filtering statistics."""

    category: str
    name: str
    source_path: str
    entries: list[RuleEntry] = field(default_factory=list)
    surge_lines: list[str] = field(default_factory=list)
    deprecated: bool = False
    skipped_placeholder: int = 0
    skipped_unsupported: dict[str, int] = field(default_factory=dict)
    surge_skipped: dict[str, int] = field(default_factory=dict)
    dedup_removed: int = 0


def deduplicate_lines(lines: Iterable[str]) -> tuple[list[str], int]:
    """Deduplicate raw rule lines while preserving first-seen order."""
    seen: set[str] = set()
    unique: list[str] = []
    removed = 0
    for line in lines:
        if line in seen:
            removed += 1
            continue
        seen.add(line)
        unique.append(line)
    return unique, removed


def deduplicate_entries(entries: Iterable[RuleEntry]) -> tuple[list[RuleEntry], int]:
    """Deduplicate entries while preserving first-seen order."""
    seen: set[RuleEntry] = set()
    unique: list[RuleEntry] = []
    removed = 0
    for entry in entries:
        if entry in seen:
            removed += 1
            continue
        seen.add(entry)
        unique.append(entry)
    return unique, removed


def merge_entries(*entry_groups: Iterable[RuleEntry]) -> tuple[list[RuleEntry], int]:
    """Flatten multiple entry groups in order and deduplicate."""
    combined: list[RuleEntry] = []
    for group in entry_groups:
        combined.extend(group)
    return deduplicate_entries(combined)
