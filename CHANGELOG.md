# Changelog

## 1.0.0

- Fixed 11 independent-review findings: exit 3 for deeply nested JSON (`RecursionError`), oversized CSV fields (`csv.Error`), non-string KEV optional fields, and lone surrogates; per-CVE SARIF `ransomwareKnown`; Unicode-preserving product tokens and `skipped_rows` recording for unsearchable product names; corrected `examples/adoption.md` recipe 1 (`pip install kev-exposure-check` and accurate heading); tightened `is_catch_all`; user `--aliases` evaluated before built-in aliases without clobbering; cross-identity `vendor_confirmed`; percent-encoded SARIF `artifactLocation.uri`; Markdown `\r`/`<`/`>` sanitization; actual CSV `reader.line_num` in `skipped_rows`; symlink refusal and `0o644 & ~umask` / preserved mode on atomic writes.
- Added `--format sarif` for deterministic SARIF 2.1.0 output (code-scanning integration, no wall-clock time, no host paths).
- Made `--output` and `--save-kev` writes atomic and returned exit 3 on unwritable output paths.
- Showed the `--as-of` reference date in Markdown summaries whenever `(past due)` flags are evaluated.
- Escaped backticks in Markdown inline code spans for inventory and catalog labels.
- Rejected empty vendor alias names after normalization and whitespace-only KEV required fields.
- Handled 4-part CPE 2.2 URIs (`cpe:/a:vendor:product`) and rejected non-list CycloneDX `components`.
- Replaced `os.path.getsize` pre-check with bounded `MAX_BYTES + 1` reads in inventory ingestion.
- Guarded `fetch_official()` with explicit HTTPS check and `http.client.HTTPException` handling.
- Added PEP 561 `py.typed`, `Dockerfile`, and `.dockerignore`.

## 0.1.0

- First release: offline KEV matcher with EXACT, PRODUCT_ONLY and opt-in FUZZY confidence tags; CSV, JSON and CycloneDX
  inventories; Markdown and JSON reports; `--fetch` for the official CISA feed (the only network use).
