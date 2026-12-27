# Disclosure review before publication

Reviewed 2026-12-27 on version 1.0.0 (every file under it, including `.github/`, tests and
fixtures). Method: a recursive case-insensitive grep over all files, then a read of each hit. The same grep is repeated by the
owner's pre-publication step on the repository's first commit.

Pattern groups searched: absolute and home paths (`/home/`, `/Users/`, `~/`); internal host name patterns;
internal programme and tool names (the operator's agent platform, its secret
manager, its launcher and session names, its repository name and organisation slug); private issue and PR numbers (`#` followed by
three or more digits); credentials (`ghp_`, `github_pat_`, `xox[bp]-`, `AKIA`, `sk-` followed by ten or more characters, PEM
`BEGIN ... PRIVATE`); email addresses (`@host.tld`); personal names.

| Group | Hits | Disposition |
|---|---|---|
| Absolute and home paths | 0 | none to fix |
| Internal host and network names | 0 | none to fix |
| Internal programme, tool, repository and organisation names | 1 line (the company and brand lines are counted below) | kept: the README's mention of `.github/workflows/ci.yml` (the standard GitHub folder, whose name is also a repository name on the list) |
| Private issue and PR numbers | 0 | none to fix. The first draft was written without any; fixtures use the synthetic id range `CVE-2099-xxxx` |
| Credentials | 0 | none to fix. The tool holds no key, and its own code reads no environment variable (with `--fetch`, Python's standard library honours the usual proxy variables) |
| Email addresses | 0 | none to fix. `pyproject.toml` carries a company name only, no address |
| Personal names | 0 | none to fix |
| Company and brand | 3 lines (`pyproject.toml` author, `NOTICE`, README licence section) | **intended**: the licence holder "Hernani Holding B.V." and the brand "First AI Movers" appear only as the copyright holder, as the licence needs |
| False positives | the word "cell" in 3 files | the helper `_cell` in `report.py`, and table-cell wording in two test files; not a node name |

Other checks:

- Fixtures are synthetic: invented vendors (Examplesoft, Contoso Systems, Fabrikam, Globex, Hooli, Umbrella, Initech, Cafe Works, Nobody Ltd), CVE
  ids in the unassigned `CVE-2099` range, and a `catalogVersion` of `2099.01.01`. No real inventory, host or customer is in the tree.
- `src/kev_exposure_check/normalize.py`, `tests/test_real_names.py` and the README name real vendors and products (such as Microsoft Windows or
  Fortinet FortiOS). They come from the public CISA KEV catalog and public product names, not from any inventory; the CVE ids beside them in the
  tests are invented.
- The tool opens no network connection unless `--fetch` is given, and then only the official CISA KEV URL; a test pins both.
- The only third-party data named is the CISA KEV catalog (CC0 1.0). It is not bundled.
- `SECURITY.md` names GitHub private vulnerability reporting as the channel; the repository owner must enable it at publication.

The internal-name groups were run again on 2026-12-26 with 107 terms from the publisher's version-controlled sources; no
separate list was found.

Open at publication (owner step, not a leak): enable private vulnerability reporting; set the
repository description and topics.
