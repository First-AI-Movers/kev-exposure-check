# Changelog

## 1.0.0

- Added a GitHub Action (`action.yml`) and a GitLab CI/CD component (`templates/kev-exposure-check.yml`). The check runs isolated from the
  repository under test, and a failed run never reports an older report as its result.
- Fail-closed exit 3 for deeply nested JSON/CycloneDX, oversized CSV headers and fields, CSV files missing a recognized product column, non-string KEV optional fields, and lone surrogates.
- Restricted `--fetch` redirects to `https://www.cisa.gov/` only.
- Derived SARIF `properties.ransomwareKnown` per CVE, added per-asset/CVE `partialFingerprints`, and percent-encoded `artifactLocation.uri`.
- Preserved Unicode alphanumeric product tokens (with Latin accent folding) and recorded unsearchable product names in `skipped_rows`.
- Tightened `is_catch_all`, gave user `--aliases` precedence over built-in aliases while canonicalizing alias targets, coerced `null` optional KEV fields to defaults, and evaluated `vendor_confirmed` across all identities of an asset.
- Sanitized Markdown `\r`/`\n`/`<`/`>`, reported actual CSV `reader.line_num` in `skipped_rows`, and refused symlinks and non-regular files while preserving/applying umask-derived file modes on atomic writes.
- Listed every asset that did not match but comes near the catalog under "check by hand", in Markdown, JSON (`check_by_hand`,
  `summary.check_by_hand`) and SARIF (`KEV-CHECK-BY-HAND`, run property `checkByHand`), with a warning on standard error.
- Added the `VARIANT` tag: the same product under another name, such as "Windows 10 Pro", "FortiGate 60F", "Google Chrome", `log4j-core` or the
  CPE of the Linux kernel, always with a note that says how the names were matched.
- Refused an inventory without one usable row, read a `cpe` column, and reported columns that are not read.
- Put the surest matches first in Markdown, printed each CVE table once, and showed the latest due date next to the earliest.
- Found matches that were missed: names with a trademark sign, vendors with dotted legal forms (L.L.C., B.V.), catalog entries such as
  "Multiple Firewalls", the product a CycloneDX SBOM describes, and under `--fuzzy` products of a vendor the catalog does not know.
- Refused a CSV file with an unclosed quote and a KEV catalog that is empty or shorter than its own `count`; recorded CSV rows with more
  fields than the header and JSON items whose product is not a plain value.
- Wrote UTF-8 to standard output in every locale and returned exit 3 when it cannot be written.
- Kept bare addresses, `@names` and `_` inert in Markdown, and links and placeholders inert in SARIF messages.
- Warned when SARIF has more results than GitHub code scanning keeps.
- Accepted `--as-of` only as `YYYY-MM-DD`, on every Python version, and refused an empty value.
- Refused `--fetch` redirects to another port, read escaped backslashes and mixed-case prefixes in CPE names.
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
