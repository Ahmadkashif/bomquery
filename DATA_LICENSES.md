# Data licences

The MIT licence in this repo covers the code only.

## CycloneDX bom-examples

- https://github.com/CycloneDX/bom-examples, commit `7d9172d00c88c05a8f1ccb90589d111870fc9d86`
- Licence: Creative Commons Zero v1.0 Universal, from the repo's `LICENSE` file (read 2026-12-31).
- Fetched 2026-12-31 as one GitHub archive.
- In this repo: 11 of the files, unchanged and compressed, in `examples/lists/`.

## GitHub Advisory Database, by way of OSV.dev

- https://github.com/github/advisory-database, licence CC BY 4.0. OSV's data page lists it as "CC-BY 4.0" (https://google.github.io/osv.dev/data/, read 2026-12-31).
- In this repo: four advisories in `examples/advisories/`, shortened to id, CVE, summary, severity, packages and version ranges. Copyright GitHub, Inc. and contributors, used under https://creativecommons.org/licenses/by/4.0/.

## OSV.dev answers

- Documented public API, https://google.github.io/osv.dev/api/ (read 2026-12-31): "Currently there are no limits on the API."
- Fetched 2026-12-31 with `scripts/fetch.py`: which advisories apply to each part named in the example lists, then each advisory once, at most four at a time. Some advisories come from the Go Vulnerability Database (CC BY 4.0).
- In this repo: only counts, in `study/`.

The Maven version order tests use the examples at https://maven.apache.org/pom.html (Apache License 2.0).
