# bomquery

Many companies now collect a parts list for every piece of software they run, but when a flaw is found in a common library, nobody can quickly say which apps contain it. bomquery reads a folder of these lists and answers for every app at once: exposed, not exposed, or cannot tell, and why.

It uses fixed rules. No model is used, and nothing is sent anywhere.

![Four known flaws against nine real apps](demo/screenshot.png)

## Quick start

```sh
uv run bomquery demo                                   # four flaws, nine real apps, under a second
uv run bomquery load my-lists/                         # CycloneDX files, JSON or XML
uv run bomquery ask npm:lodash --below 4.17.12
uv run bomquery ask --advisory GHSA-xxxx.json          # any advisory file from OSV.dev
```

```
EXPOSED      io.dropwizard/dropwizard-parent 1.3.15
             com.fasterxml.jackson.core:jackson-databind 2.9.10
               by way of: io.dropwizard:dropwizard-hibernate > com.fasterxml.jackson.datatype:jackson-datatype-hibernate5 > com.fasterxml.jackson.core:jackson-databind
```

The exit code is 1 when something is exposed, 0 when nothing is, and 2 on an error. `--json` prints everything.

## How it works

1. **Read.** Lists go into one small index. The same list in several formats is kept once.
2. **Identify.** A package identifier (purl) settles which package an entry is. Without one, the group, name, file name or CPE is used, and a match is only ever called "likely".
3. **Compare versions** by the rules of npm, Maven, Go and Composer.
4. **Trace** the shortest way from the app to the part.
5. **Doubt the list.** An empty list, one that stops at the first level, or one without identifiers gives "cannot tell" instead of "not exposed".

## Measured results

The lists are the nine app releases in CycloneDX's own examples: 4,415 parts from npm, Maven, Go and Composer. The answer key is OSV.dev, a separate service, asked about each part. The questions are 1,951 advisories on those packages, including ones that do not apply to the listed version. Two thirds of the packages were kept aside until the rules were frozen. These are the results on them:

| | Found | Missed | Wrong |
|---|---|---|---|
| **Lists as published** | | | |
| bomquery | 1,221 | 0 | 0 |
| Same package, comparing only the numbers in the version | 1,218 | 3 | 0 |
| Text search for the name | 1,221 | 0 | 1,529 |
| **Damaged copies** | | | |
| bomquery | 1,156 | 65 | 19 |
| Exact full name | 803 | 418 | 0 |

One question takes about 0.15 ms, and 2.7 ms at worst.

**How to read this**

- On well-made lists the job is easy once the package is identified. A few lines that compare numbers do almost as well.
- The gain is on badly made lists. I removed every package identifier on purpose and wrote the names in five ways. That damage is synthetic. bomquery found 95%, against 66% for exact names.
- Of the 65 misses, 64 are one Go package, `echo/v4`, whose damaged name was only `v4`.
- bomquery and OSV read the same advisories. This checks the matching, not whether the advisories are right.
- Many advisories spell out every bad version. With those taken away, so that only the version rules are left, all 1,680 answers on both halves still agree.

After the first scoring I saw that one app, the PHP demo, was in the set twice. I removed the repeat and scored again with the same matching rules. The first count was 1,279 found, 0 missed, 0 wrong.

## Limits

- "Exposed" means the bad version is in the list. It does not mean that the flaw can be reached.
- A list describes what was built, not what is running today.
- Reads CycloneDX, not SPDX. Version rules were checked for npm, Maven, Go and Composer. Python versions use the Composer rules, and other package worlds use npm's.
- "Likely" matches need a person to look. A bare name such as `core` can fit several packages.
- The example lists are from 2020 to 2022 and say nothing about those apps today.

## Reproduce

```sh
python scripts/fetch.py                  # about 10 minutes, one archive and OSV's answers
uv run python scripts/study.py dev && uv run python scripts/study.py test && uv run python scripts/ranges_only.py
uv run pytest
```

OSV adds advisories every day, so a new fetch will give different counts. These are from 2026-12-31.

Sources and licences: [DATA_LICENSES.md](DATA_LICENSES.md). The code is MIT.
