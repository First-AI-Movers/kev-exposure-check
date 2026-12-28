# Changelog

## Unreleased

- **Entries that cannot be read no longer disappear behind a clean result.** They are named with their content under "Check these entries", the report
  says INCOMPLETE, and the new exit code 4 is used instead of 0 or 1. This holds for a row without a product, a CSV row with more or fewer cells
  than the header, and a component that is no object, has no name, or stands at a place that is not read. The GitHub Action gives the result INCOMPLETE.
- The main component of an SBOM (`metadata.component`) and its services are read.

## 1.0.0

- Added a GitHub Action (`action.yml`) and a GitLab CI/CD component (`templates/kev-exposure-check.yml`). The check runs isolated from the
  repository under test, and a failed run never reports an older report as its result.
- Fail-closed exit 3 for deeply nested JSON/CycloneDX, oversized CSV headers and fields, CSV files missing a recognized product column, non-string KEV optional fields, and lone surrogates.
- Restricted `--fetch` redirects to `https://www.cisa.gov/` only.
- Derived SARIF `properties.ransomwareKnown` per CVE, added per-asset/CVE `partialFingerprints`, and percent-encoded `artifactLocation.uri`.
- Preserved Unicode alphanumeric product tokens (with Latin accent folding) and recorded unsearchable product names in `skipped_rows`.
- Tightened `is_catch_all`, gave user `--aliases` precedence over built-in aliases while canonicalizing alias targets, coerced `null` optional KEV fields to defaults, and evaluated `vendor_confirmed` across all identities of an asset.
- Sanitized Markdown `\r`/`\n`/`<`/`>`, reported actual CSV `reader.line_num` in `skipped_rows`, and refused symlinks and non-regular files while preserving/applying umask-derived file modes on atomic writes.
- Escaped backslashes, backticks, `*` and `&` in Markdown, so input that already holds a backslash cannot turn into a live link, and
  replaced control characters with spaces.
- Added every property GitHub code scanning requires to SARIF: `$schema`, `fullDescription`, `help` and a `region` (the CSV line, or line 1
  for JSON). JSON report rows carry the same `line`.
- Kept a relative inventory path in reports, so same-named inventories in two folders stay apart; other paths are cut to the file name.
- Followed vendor alias chains to their end, with loops treated as one vendor.
- Matched reordered product names, and names that differ only by "and", "the", "of" or "for", under `--fuzzy`.
- Recorded a nested CycloneDX `components` value that is not a list in `skipped_rows`.
- `examples/adoption.md` installs the tool from a checkout at a reviewed commit, never by a bare package name.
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
