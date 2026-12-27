# kev-exposure-check

Match your asset inventory against the CISA [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(KEV) catalog and get a short list of "which of my products have a known-exploited vulnerability, how soon is it due, and is it
used by ransomware". Built for small organisations that keep a spreadsheet or an SBOM, not a scanner.

- **Reads files only.** It scans no host and no network. The one optional network use is `--fetch`, which downloads the official
  CISA KEV JSON from one fixed HTTPS URL.
- **Standard library only**, Python 3.10 or newer. No dependencies, no telemetry.
- **Deterministic.** The same inputs give the same bytes (no timestamp in the JSON report).

## Read this first: what a match means

The KEV catalog lists vulnerabilities and the product they affect. It carries **no version ranges**. So a match means "this
product has at least one KEV entry", **not** "the version you run is vulnerable". For each match, check the CVEs against the
vendor's advisory for your version.

**No match, and exit code 0, is not an all-clear.** Inventories and the catalog name the same product differently. When an asset did not match
but its vendor or a similar product is in the catalog, the report lists it under **check by hand**, in every format, and a warning goes to
standard error. Read that list and the skipped rows too. Some things no name comparison can see: a Linux distribution does not match the
kernel (list `Linux,Kernel` as a row of its own), and parts of Windows that CISA files under their own names, such as Win32k or Netlogon,
do not match "Windows". KEV covers only vulnerabilities with known exploitation.

Inside a repository you do not trust, use the installed command `kev-exposure-check`, never `python3 -m kev_exposure_check`. With `-m`,
Python loads modules from the current folder first, so a file such as `json.py` in that repository would run instead.

## Install and run

```sh
pip install .                      # in this folder only, without installing: PYTHONPATH=src python3 -m kev_exposure_check ...
curl -sS -L -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
kev-exposure-check --kev kev.json -i assets.csv                       # Markdown report on stdout
kev-exposure-check --kev kev.json -i assets.csv -i sbom.cdx.json --format json -o report.json
kev-exposure-check --kev kev.json -i assets.csv --format sarif -o results.sarif
kev-exposure-check --fetch --save-kev kev.json -i assets.csv --as-of 2026-12-24
```

### Inventory formats

| Format | Shape |
|---|---|
| CSV (`.csv`) | header `asset,vendor,product,version`; only `product` is required. `supplier`, `publisher`, `manufacturer` read as vendor; `software`, `application` as product; `hostname`, `host` as asset; `cpe` is tried as a second identity. Columns such as `os`, `firmware` and `purl` are not read, and the report says so |
| JSON | a list of objects with those keys, or `{"assets": [...]}` |
| CycloneDX JSON | `metadata.component` and `components[]` (nested too): `name`, `version`, `supplier.name` (else `group`, else `publisher`), and `cpe` (the CPE vendor/product is tried as a second identity); of `purl` only the namespace of Maven and Composer packages |

A row without a product is skipped and listed in the JSON report under `inventory.skipped_rows`, and so is a component whose nested
`components` is not a list, or a CSV row with more fields than the header (it is still matched, but an unquoted comma may have shifted its
columns). A CSV file with an unclosed quote is refused. Only blank CSV lines and
CycloneDX components that are not JSON objects are ignored without a record.

### Paths and SARIF

Reports name an inventory by the path you typed when that is relative and stays below the current folder; any other path is cut to
the file name, so no absolute host path is written. For code scanning, run the tool from the repository root with relative paths.
SARIF has one result per asset and CVE, and one note per name to check by hand and per skipped row; the tool warns above 5,000, because GitHub keeps only the top 5,000 of a run. A CSV match points at its line in the file; JSON gives no line numbers, so those point at line 1.

## How matching works

Names are normalized the same way on both sides: Unicode-preserving, accent-folded, lower-cased, ™ and ℠ dropped, `&` read as "and", `+` as "plus", punctuation removed.
A vendor also loses legal and filler words (Inc, Corporation, Ltd, GmbH, Software, Foundation, Systems, Technologies, Group, ...).
A small built-in vendor alias table covers a few spellings; add your own with `--aliases aliases.json`
(`{"your spelling": "catalog spelling"}`). Aliases are followed to the end of a chain, and names that alias to each other count as
one vendor.

| Tag | Meaning | On by default |
|---|---|---|
| `EXACT` | vendor and product both equal after normalization | yes |
| `VARIANT` | the vendor agrees, and the product is the same under another name; the note always says how: without its edition or version ("Windows 10 Pro"), with the vendor inside the name ("Microsoft Office"), one of the names in a catalog product ("ASA", "Connect Secure"), the same words in another order, or a short built-in list of other names ("FortiGate" runs FortiOS, `log4j-core` is Log4j2) | yes |
| `PRODUCT_ONLY` | product equal; the inventory has no vendor, or a different one (the note says which) | yes |
| `FUZZY` | one product name's words contain the other's, or are the same words in another order or without "and", "the", "of", "for" (a lone short or generic word never counts), or the catalog lists that vendor under a catch-all product such as "Multiple Products" (a vendor-level hit). A vendor the catalog does not know counts as no vendor | no, `--fuzzy` |

When the vendor is known and an `EXACT` or `VARIANT` match exists, a same-named product of another vendor is not reported. Per asset, each
catalog vendor/product pair is reported once with its best tag and all its CVEs, with the KEV `dueDate`,
`knownRansomwareCampaignUse` and the catalog's `requiredAction`. `--as-of YYYY-MM-DD` marks CVEs whose due date is earlier.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ran; no asset matched (or `--exit-zero`). Not an all-clear: see *check by hand* |
| 1 | ran; at least one asset matched |
| 2 | usage error |
| 3 | an input could not be read, is not shaped as expected, or holds no asset or no catalog entry |

## Measured behaviour

Both benchmarks ran against the live KEV catalog of 2026-12-23 (1,867 entries). Neither is part of this repository, and neither says how
exposed an organisation is.

**Realistic names.** 326 inventory entries whose product is in the catalog and 153 whose product is not, written as Windows program lists,
spreadsheets, hardware models, SBOMs, CPE names, Linux packages, network scans and old product names. They were written by an AI model that did
not see the matcher, and nobody has checked the labels a second time. The matcher was tuned on one half; these are the results on the other:

| | Matched | Check by hand | Not mentioned | Matched to a wrong product |
|---|---|---|---|---|
| 162 entries whose product is in the catalog | 87 | 66 | 8 | 1 |
| 80 entries whose product is not in the catalog | 0 | 42 | 38 (correct) | 0 |

So about half of such entries match by themselves, and most of the rest need your eyes. Hardware models are the weakest: the tool knows
that a FortiGate runs FortiOS, but not what a given switch or router model runs.

**Catalog names with noise.** 10,000 assets built from the catalog's own names give recall 1.0 and precision 0.99 without `--fuzzy`, and 0.94
precision with it. (The wrong 1% is one name, "Git for Windows Portable", which that benchmark counts as absent although it is Git.) This shows
the matcher is consistent; it says nothing about names people type, so do not read it as a hit rate.

10,000 assets take about 2.5 seconds and 110 MiB on a busy server.

## Run with Docker

```sh
docker build -t kev-exposure-check .
docker run --rm -v "$PWD:/data:ro" kev-exposure-check --kev /data/kev.json -i /data/assets.csv
```

## Use it as a GitHub Action

```yaml
      - uses: OWNER/kev-exposure-check@FULL_40_CHARACTER_COMMIT_SHA # OWNER is the owner of this repository
        with:
          inventory-path: inventory.csv
          fetch: "true"
          sarif-path: kev-exposure.sarif
```

`fetch: "true"` downloads the official CISA catalog once per run. To stay offline, set `kev-path` to a catalog file
instead. Give paths relative to the repository root, so that code scanning opens the right file. The step fails when an
asset matches (unless `fail-on-match` is `"false"`) and on any input it cannot read. Outputs: `result` (`CLEAN`,
`MATCHED` or `ERROR`), `assets-flagged`, `distinct-cves` and `report-path`. The action needs Python 3.10 or later on the
runner and installs nothing. For GitLab, `templates/kev-exposure-check.yml` is a CI/CD component with
the same settings except `aliases-path`.

## Development

```sh
python -m pip install -e . ruff pytest
ruff check --select E9,F .
python -m pytest -q
```

CI (`.github/workflows/ci.yml`) runs these on Python 3.10 to 3.13. Each action in that workflow is pinned to a
full commit SHA, with its major tag kept as a comment.

## Licence

Apache License 2.0 (see `LICENSE` and `NOTICE`). Copyright 2026 Hernani Holding B.V., published under the First AI Movers brand.
The KEV catalog is distributed by CISA under CC0 1.0 Universal; this project is not endorsed or certified by CISA or DHS.
