"""Command line. Exit codes: 0 ran, nothing matched; 1 ran, at least one asset matched; 2 usage; 3 input unreadable."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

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
    p.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    p.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE instead of stdout")
    p.add_argument("--exit-zero", action="store_true", help="exit 0 even when assets matched")
    p.add_argument("--version", action="version", version=f"kev-exposure-check {__version__}")
    return p


def _default_file_mode(target: Path) -> int:
    try:
        st = target.lstat()
    except FileNotFoundError:
        cur = os.umask(0o022)
        os.umask(cur)
        return 0o644 & ~cur
    if stat.S_ISLNK(st.st_mode):
        raise OSError("refusing to write through a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise OSError("refusing to overwrite a non-regular file")
    return stat.S_IMODE(st.st_mode)


def _atomic_write_bytes(path: str, payload: bytes) -> None:
    target = Path(path)
    mode = _default_file_mode(target)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".kev-exposure-check-", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _load_aliases(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    from .normalize import norm_vendor_base

    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        raise kev.KevError(f"aliases file unreadable: {exc}") from exc
    if not isinstance(raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        raise kev.KevError("aliases file must be a JSON object of strings")
    out: dict[str, str] = {}
    for k, v in raw.items():
        nk, nv = norm_vendor_base(k), norm_vendor_base(v)
        if not nk or not nv:
            raise kev.KevError("aliases file contains an empty vendor name after normalization")
        out[nk] = nv
    return out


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
            _atomic_write_bytes(args.save_kev, data)
        aliases = _load_aliases(args.aliases)
        assets, skipped = [], []
        for path in args.inventory:
            a, s = inventory.read(path)
            if not a and not s:
                s = [{"source": inventory.label(path), "line": None, "reason": "there is nothing to check in this file", "cells": []}]
            assets += a
            skipped += s
    except (kev.KevError, inventory.InventoryError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    from .normalize import norm_product

    matchable_assets = []
    for a in assets:
        if any(norm_product(prod) for _, prod in a.all_identities()):
            matchable_assets.append(a)
        else:
            skipped.append({"source": a.source, "line": None, "reason": f"asset '{a.asset}' product has no searchable characters",
                            "cells": [c for c in (a.asset, a.vendor, a.product, a.version) if c]})
    assets = matchable_assets
    index = matcher.Index(entries, aliases)
    results = [matcher.match_asset(a, index, args.fuzzy) for a in assets]
    files = [inventory.label(p) for p in args.inventory]
    rep = report.build(meta, "fetch" if args.fetch else "file", assets, skipped, results, args.fuzzy, as_of, files)
    try:
        if args.format == "json":
            text = report.to_json(rep)
        elif args.format == "sarif":
            text = report.to_sarif(rep)
        else:
            text = report.to_markdown(rep)
        encoded = text.encode("utf-8")  # fail closed on lone surrogates before printing/writing
        if args.output:
            _atomic_write_bytes(args.output, encoded)
        else:
            sys.stdout.write(encoded.decode("utf-8"))
    except (OSError, UnicodeError) as exc:
        print(f"error: could not write output: {exc}", file=sys.stderr)
        return 3
    if skipped:
        print(f"warning: {len(skipped)} inventory row(s) skipped", file=sys.stderr)
    if not rep["complete"]:
        print("INCOMPLETE: not every entry could be read with certainty, so a match may be missing; the Markdown and the JSON report name them",
              file=sys.stderr)
        return 4
    return 0 if args.exit_zero or rep["summary"]["assets_flagged"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
