# Developer adoption examples

Copy-paste recipes for matching an asset inventory or CycloneDX SBOM against the CISA KEV catalog in local checks and CI.

## 1. GitHub Code Scanning (SARIF 2.1.0, fetching the official CISA KEV feed)

```yaml
name: kev-exposure-check
on:
  pull_request:
  schedule:
    - cron: "0 7 * * 1"

permissions:
  contents: read
  security-events: write

jobs:
  kev-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5
        with:
          python-version: "3.12"
      # The tool itself, from this repository at a commit you have reviewed. It is not on a package index:
      # never install the bare name, because somebody else could register it.
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          repository: OWNER/kev-exposure-check # the owner of this repository
          ref: FULL_40_CHARACTER_COMMIT_SHA
          path: .kev-exposure-check
          persist-credentials: false
      - run: python -m pip install ./.kev-exposure-check
      - run: |
          kev-exposure-check \
            --fetch \
            --save-kev kev.json \
            -i inventory.csv \
            -i sbom.cdx.json \
            --format sarif \
            --output kev-exposure.sarif \
            --exit-zero
      - uses: github/codeql-action/upload-sarif@v3 # pin to full commit SHA in production
        with:
          sarif_file: kev-exposure.sarif
          category: kev-exposure-check
```

## 2. Pre-commit local check (`.pre-commit-config.yaml`, offline)

```yaml
repos:
  - repo: local
    hooks:
      - id: kev-exposure-check
        name: Check asset inventory against saved CISA KEV catalog
        entry: kev-exposure-check --kev kev.json -i assets.csv -i sbom.cdx.json --format markdown
        language: system
        files: '(assets\.csv|sbom\.cdx\.json)$'
        pass_filenames: false
```

## 3. Docker one-liner

```sh
docker build -t kev-exposure-check .
docker run --rm -v "$PWD:/data:ro" kev-exposure-check \
  --kev /data/kev.json \
  -i /data/assets.csv \
  --as-of 2026-12-24 \
  --format sarif
```

## 4. End-to-end sample command

```sh
curl -sS -L -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
kev-exposure-check --kev kev.json -i assets.csv --as-of 2026-12-24 --format markdown
```

Remember: KEV carries no version ranges. Confirm every match against the vendor advisory for your installed version.
