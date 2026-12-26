"""Command line. Exit codes: 0 ran, nothing matched; 1 ran, at least one asset matched; 2 usage; 3 input unreadable."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, inventory, kev, matcher, report


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kev-exposure-check",
        description="Match an asset inventory against the CISA Known Exploited Vulnerabilities catalog. "
                    "Reads files only; scans nothing.",
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--kev", metavar="FILE", help="KEV catalog JSON file (offline)")
    src.add_argument("--fetch", action="store_true", help="download the official CISA KEV JSON (the only network use)")
    p.add_argument("--save-kev", metavar="FILE", help="with --fetch: also write the downloaded catalog to FILE")
    p.add_argument("--inventory", "-i", metavar="FILE", action="append", required=True,
                   help="asset inventory: .csv (asset,vendor,product,version), JSON, or CycloneDX SBOM JSON; repeatable")
    p.add_argument("--fuzzy", action="store_true", help="also report FUZZY matches (off by default)")
    p.add_argument("--aliases", metavar="FILE", help='JSON object {"your vendor spelling": "catalog vendor spelling"}')
    p.add_argument("--as-of", metavar="YYYY-MM-DD", help="mark CVEs whose KEV due date is before this date")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE instead of stdout")
    p.add_argument("--exit-zero", action="store_true", help="exit 0 even when assets matched")
    p.add_argument("--version", action="version", version=f"kev-exposure-check {__version__}")
    return p


def _load_aliases(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    from .normalize import norm_vendor

    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise kev.KevError(f"aliases file unreadable: {exc}") from exc
    if not isinstance(raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        raise kev.KevError("aliases file must be a JSON object of strings")
    return {norm_vendor(k): norm_vendor(v) for k, v in raw.items()}


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.save_kev and not args.fetch:
        print("error: --save-kev needs --fetch", file=sys.stderr)
        return 2
    as_of = None
    if args.as_of:
        try:
            as_of = report.parse_date(args.as_of)
        except ValueError:
            print("error: --as-of must be YYYY-MM-DD", file=sys.stderr)
            return 2
    try:
        data = kev.fetch_official() if args.fetch else kev.read_file(args.kev)
        meta, entries = kev.parse(data)
        if args.save_kev:
            with open(args.save_kev, "wb") as fh:
                fh.write(data)
        aliases = _load_aliases(args.aliases)
        assets, skipped = [], []
        for path in args.inventory:
            a, s = inventory.read(path)
            assets += a
            skipped += s
    except (kev.KevError, inventory.InventoryError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    index = matcher.Index(entries, aliases)
    results = [matcher.match_asset(a, index, args.fuzzy) for a in assets]
    files = [p.replace("\\", "/").rsplit("/", 1)[-1] for p in args.inventory]
    rep = report.build(meta, "fetch" if args.fetch else "file", assets, skipped, results, args.fuzzy, as_of, files)
    text = report.to_json(rep) if args.format == "json" else report.to_markdown(rep)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    if skipped:
        print(f"warning: {len(skipped)} inventory row(s) skipped (see the JSON report)", file=sys.stderr)
    return 0 if args.exit_zero or rep["summary"]["assets_flagged"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
