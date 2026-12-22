"""Main build entrypoint for upstream ruleset synchronization and conversion."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from scripts.emitters import EMITTERS, BaseEmitter, EmitResult
from scripts.fetcher import PRIMARY_BASE_URL, Fetcher
from scripts.models import RuleEntry, RuleSet, merge_entries
from scripts.parser import VALID_CATEGORIES, discover_paths, parse_source


@dataclass
class BuildStats:
    """Summary counters for a build run."""

    discovered: int = 0
    fetched: int = 0
    fetch_failed: int = 0
    skipped_deprecated: int = 0
    skipped_empty: int = 0
    skipped_client_empty: int = 0
    written: int = 0
    unchanged: int = 0
    bundled: int = 0
    failed_paths: list[str] = field(default_factory=list)


def _write_if_changed(path: Path, content: str, dry_run: bool) -> bool:
    """Write content only when changed. Return True if content changed (or new)."""
    if path.exists():
        existing = path.read_text(encoding="utf-8")
        if existing == content:
            return False
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return True


def _remove_stale_file(path: Path, dry_run: bool) -> None:
    if not dry_run and path.exists():
        path.unlink()


def _merge_skipped_counts(
    first: dict[str, int], second: dict[str, int]
) -> dict[str, int]:
    merged = dict(first)
    for key, count in second.items():
        merged[key] = merged.get(key, 0) + count
    return merged


def _write_emit_result(
    emitter: BaseEmitter,
    name: str,
    category: str,
    emit_result: EmitResult,
    output_dir: Path,
    dry_run: bool,
    stats: BuildStats,
) -> bool:
    ext = emitter.output_extension(category)
    target_path = output_dir / emitter.client_id / category / f"{name}{ext}"
    if emit_result.emitted_count == 0:
        print(
            f"[skip] {emitter.client_id}/{category}/{name}{ext}: "
            "0 valid rules after filtering"
        )
        stats.skipped_client_empty += 1
        _remove_stale_file(target_path, dry_run=dry_run)
        return False

    if _write_if_changed(target_path, emit_result.content, dry_run=dry_run):
        stats.written += 1
    else:
        stats.unchanged += 1
    return True


def _emit_for_client(
    emitter: BaseEmitter,
    name: str,
    category: str,
    entries: Sequence[RuleEntry],
    source_desc: str,
    upstream_skipped: dict[str, int],
    output_dir: Path,
    dry_run: bool,
    stats: BuildStats,
) -> bool:
    emit_result = emitter.emit(
        name=name,
        category=category,
        entries=entries,
        source_desc=source_desc,
        upstream_skipped=upstream_skipped,
    )
    return _write_emit_result(
        emitter=emitter,
        name=name,
        category=category,
        emit_result=emit_result,
        output_dir=output_dir,
        dry_run=dry_run,
        stats=stats,
    )


def build(
    output_dir: Path = Path("dist"),
    dry_run: bool = False,
    workers: int = 8,
    fetcher: Fetcher | None = None,
) -> BuildStats:
    """Discover, fetch, parse, deduplicate, and emit rulesets for all clients."""
    client = fetcher or Fetcher()
    stats = BuildStats()

    paths = discover_paths(client)
    stats.discovered = len(paths)
    if not paths:
        raise RuntimeError("No upstream ruleset paths discovered")

    print(f"[discover] Found {len(paths)} upstream ruleset files")
    fetch_results = client.fetch_many(paths, max_workers=workers)

    parsed_by_cat: dict[str, dict[str, RuleSet]] = {cat: {} for cat in VALID_CATEGORIES}
    confirmed_inactive_bundle_names: set[str] = set()

    for path in sorted(paths):
        res = fetch_results.get(path)
        if res is None or not res.ok:
            stats.fetch_failed += 1
            stats.failed_paths.append(path)
            err_msg = res.error if res else "missing fetch result"
            print(
                f"[warn] Failed to fetch {path} from primary & mirror "
                f"(keeping existing dist files if any): {err_msg}",
                file=sys.stderr,
            )
            continue

        stats.fetched += 1
        assert res.content is not None
        ruleset = parse_source(path, res.content)

        if ruleset.deprecated:
            print(f"[skip] {path}: deprecated upstream ruleset")
            stats.skipped_deprecated += 1
            if ruleset.category in {"domainset", "non_ip"}:
                confirmed_inactive_bundle_names.add(ruleset.name)
            for emitter in EMITTERS:
                ext = emitter.output_extension(ruleset.category)
                _remove_stale_file(
                    output_dir / emitter.client_id / ruleset.category / f"{ruleset.name}{ext}",
                    dry_run=dry_run,
                )
            continue

        if not ruleset.entries and not ruleset.surge_lines:
            print(f"[skip] {path}: 0 valid rules")
            stats.skipped_empty += 1
            if ruleset.category in {"domainset", "non_ip"}:
                confirmed_inactive_bundle_names.add(ruleset.name)
            for emitter in EMITTERS:
                ext = emitter.output_extension(ruleset.category)
                _remove_stale_file(
                    output_dir / emitter.client_id / ruleset.category / f"{ruleset.name}{ext}",
                    dry_run=dry_run,
                )
            continue

        if ruleset.entries:
            parsed_by_cat[ruleset.category][ruleset.name] = ruleset
        elif ruleset.category in {"domainset", "non_ip"}:
            confirmed_inactive_bundle_names.add(ruleset.name)

        source_desc = f"{PRIMARY_BASE_URL}/{path}"

        for emitter in EMITTERS:
            emit_result = emitter.emit_ruleset(ruleset, source_desc)
            _write_emit_result(
                emitter=emitter,
                name=ruleset.name,
                category=ruleset.category,
                emit_result=emit_result,
                output_dir=output_dir,
                dry_run=dry_run,
                stats=stats,
            )

    if stats.fetched == 0:
        raise RuntimeError("All upstream file fetches failed; aborting build")

    if not dry_run:
        for emitter in EMITTERS:
            for category in VALID_CATEGORIES:
                (output_dir / emitter.client_id / category).mkdir(
                    parents=True, exist_ok=True
                )
            if emitter.supports_bundle:
                (output_dir / emitter.client_id / "bundle").mkdir(
                    parents=True, exist_ok=True
                )

    overlap_names = sorted(
        set(parsed_by_cat["domainset"]) & set(parsed_by_cat["non_ip"])
    )
    for name in overlap_names:
        ds = parsed_by_cat["domainset"][name]
        ni = parsed_by_cat["non_ip"][name]
        merged_entries, _ = merge_entries(ds.entries, ni.entries)
        merged_skipped = _merge_skipped_counts(
            ds.skipped_unsupported, ni.skipped_unsupported
        )
        source_desc = (
            f"{PRIMARY_BASE_URL}/{ds.source_path} + {PRIMARY_BASE_URL}/{ni.source_path}"
        )

        emitted_any = False
        for emitter in EMITTERS:
            if not emitter.supports_bundle:
                continue
            ok = _emit_for_client(
                emitter=emitter,
                name=name,
                category="bundle",
                entries=merged_entries,
                source_desc=source_desc,
                upstream_skipped=merged_skipped,
                output_dir=output_dir,
                dry_run=dry_run,
                stats=stats,
            )
            emitted_any = emitted_any or ok
        if emitted_any:
            stats.bundled += 1

    stale_bundle_names = sorted(confirmed_inactive_bundle_names - set(overlap_names))
    for name in stale_bundle_names:
        for emitter in EMITTERS:
            if not emitter.supports_bundle:
                continue
            ext = emitter.output_extension("bundle")
            _remove_stale_file(
                output_dir / emitter.client_id / "bundle" / f"{name}{ext}",
                dry_run=dry_run,
            )

    mode_label = "DRY-RUN" if dry_run else "BUILD"
    write_label = "would_write" if dry_run else "written"
    print(
        f"[{mode_label}] discovered={stats.discovered} fetched={stats.fetched} "
        f"fetch_failed={stats.fetch_failed} deprecated={stats.skipped_deprecated} "
        f"empty={stats.skipped_empty} client_empty={stats.skipped_client_empty} "
        f"bundles={stats.bundled} {write_label}={stats.written} unchanged={stats.unchanged}"
    )
    return stats


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch and convert SukkaW/Surge rulesets for Surge, Loon, Quantumult X, Clash (mihomo), and sing-box."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run discovery, fetch, and conversion without writing files to disk.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dist"),
        help="Output directory (default: dist).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Concurrent fetch workers (default: 8).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        build(
            output_dir=args.output_dir,
            dry_run=args.dry_run,
            workers=args.workers,
        )
    except Exception as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
