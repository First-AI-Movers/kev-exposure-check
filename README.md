# kev-exposure-check

Match your asset inventory against the CISA [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(KEV) catalog and get a short list of "which of my products have a known-exploited vulnerability, how soon is it due, and is it
used by ransomware". Built for small organisations that keep a spreadsheet or an SBOM, not a scanner.

- **Reads files only.** It scans no host and no network. The one optional network use is `--fetch`, which downloads the official
  CISA KEV JSON from one fixed HTTPS URL.
- **Standard library only**, Python 3.10 or newer. No dependencies, no telemetry.
- **Deterministic.** The same inputs give the same bytes (no timestamp in the JSON report).

> **Not reviewed yet (note of 30 December 2026). Do not use this version as your only check.** There is no release of it, and it has not
> passed our review.
>
> **Example:** a row with `Windows` as vendor and `10 Pro` as product gives no match and exit code 0, although the catalog has many entries
> for Microsoft Windows. If you use the exit code in a pipeline, do not read 0 as safe. The same happens with names written without a space or
> without the maker, for example `Share Point`, `MicrosoftExchange` or `SMA 100`. Check such rows by hand in the catalog. A corrected version
> is in work.
>
> - **It can miss products that are in the catalog, without a word.** Examples: a name written in another way, a product in a column or a list that the tool does not know.
> - **A match is not the whole list.** Other catalog entries for the same product can be missing from the report. Look your product up in the KEV catalog yourself.
> - **`-o` and `--save-kev` replace a file without asking.** Never give them the name of your own inventory.
>
> A reviewed version follows. We name no date.

## Read this first: what a match means

The KEV catalog lists vulnerabilities and the product they affect. It carries **no version ranges**. So a match means "this
product has at least one KEV entry", **not** "the version you run is vulnerable". For each match, check the CVEs against the
vendor's advisory for your version. And no match is not a clean bill: your inventory may name a product differently from the
catalog, and KEV covers only vulnerabilities with known exploitation.

## Install and run

```sh
pip install .                      # or run in place: PYTHONPATH=src python3 -m kev_exposure_check ...
curl -sS -L -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
kev-exposure-check --kev kev.json -i assets.csv                       # Markdown report on stdout
kev-exposure-check --kev kev.json -i assets.csv -i sbom.cdx.json --format json -o report.json
kev-exposure-check --kev kev.json -i assets.csv --format sarif -o results.sarif
kev-exposure-check --fetch --save-kev kev.json -i assets.csv --as-of 2026-12-24
```

### Inventory formats

| Format | Shape |
|---|---|
| CSV (`.csv`) | header `asset,vendor,product,version`; only `product` is required. `supplier`, `publisher`, `manufacturer` read as vendor; `software`, `application` as product; `hostname`, `host` as asset |
| JSON | a list of objects with those keys, or `{"assets": [...]}` |
| CycloneDX JSON | `metadata.component`, `components[]` and `services[]` (nested too): `name`, `version`, `supplier.name` (else `group`, else `publisher`), and `cpe` (the CPE vendor/product is tried as a second identity) |

**What cannot be read is named, and the run is incomplete.** A row without a product, a CSV row with more or fewer cells than the header, a component
that is no object or has no name, and components at a place the tool does not read (`pedigree`, `annotations`, `declarations`, `formulation`) are listed
under "Check these entries" with their content. The report then says INCOMPLETE and the exit code is 4, also when other entries match, and so for a file with nothing to check. Only blank CSV
lines and the tools that made an SBOM (`metadata.tools`) are left out without a record.

### Paths and SARIF

Reports name an inventory by the path you typed when that is relative and stays below the current folder; any other path is cut to
the file name, so no absolute host path is written. For code scanning, run the tool from the repository root with relative paths.
SARIF has one result per asset and CVE. A CSV match points at its line in the file; JSON gives no line numbers, so those point at line 1.

## How matching works

Names are normalized the same way on both sides: Unicode-preserving, accent-folded, lower-cased, `&` read as "and", `+` as "plus", punctuation removed.
A vendor also loses legal and filler words (Inc, Corporation, Ltd, GmbH, Software, Foundation, Systems, Technologies, Group, ...).
A small built-in vendor alias table covers a few spellings; add your own with `--aliases aliases.json`
(`{"your spelling": "catalog spelling"}`). Aliases are followed to the end of a chain, and names that alias to each other count as
one vendor.

| Tag | Meaning | On by default |
|---|---|---|
| `EXACT` | vendor and product both equal after normalization | yes |
| `PRODUCT_ONLY` | product equal; the inventory has no vendor, or a different one (the note says which) | yes |
| `FUZZY` | one product name's words contain the other's, or are the same words in another order or without "and", "the", "of", "for" (a lone short or generic word never counts), or the catalog lists that vendor under a catch-all product such as "Multiple Products" (a vendor-level hit) | no, `--fuzzy` |

When the vendor is known and an `EXACT` match exists, a same-named product of another vendor is not reported. Per asset, each
catalog vendor/product pair is reported once with its best tag and all its CVEs, with the KEV `dueDate`,
`knownRansomwareCampaignUse` and the catalog's `requiredAction`. `--as-of YYYY-MM-DD` marks CVEs whose due date is earlier.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ran; no asset matched (or `--exit-zero`) |
| 1 | ran; at least one asset matched |
| 2 | usage error |
| 3 | an input could not be read or is not shaped as expected |
| 4 | ran, but incomplete: some entries need a look, whether or not others matched (`--exit-zero` does not change this) |

## Measured behaviour

A synthetic benchmark against the live KEV catalog (matcher validation on by-construction ground truth, not a real-world exposure
measure): 10,000 assets in about 0.4 s and 80 MiB on a 16-vCPU x86_64 machine; `--fuzzy` is about 0.6 s and 135 MiB and trades
precision (about 0.95 on that benchmark) for reach. The benchmark itself is not part of this repository.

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
