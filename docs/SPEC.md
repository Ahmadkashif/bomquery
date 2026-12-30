# bomquery: spec

**User:** the person who is asked "are we affected?" on the day a flaw in a common library is announced, and who has a folder of software parts lists (CycloneDX files) from their own teams and suppliers.

**Core idea:** work out which package each entry really is, then answer one question for every app at once: exposed, not exposed, or cannot tell, with the reason.

## Acceptance criteria

1. It loads a folder of CycloneDX files, JSON and XML, versions 1.1 to 1.7, into one index file. The same app in both formats gives the same parts. A broken file is reported and does not stop the rest.
2. Asked about a package and a version range, or about an advisory file in the OSV format, it names every app that has it, the version, and how the app came to include it (the path from the app down to the part).
3. Version order follows the rules of each package world: npm, Maven, Go, Composer. Pre-releases, `v` prefixes and Maven words such as `Final` and `RC1` are placed correctly.
4. An entry with no package identifier is matched on what it does have (group, name, CPE, file name). Such a match is marked "likely", never "exposed", and says why.
5. It never says "not exposed" when the list cannot support it. A list with no entries, a missing version, or a list too thin to trust gives "cannot tell".
6. Its answers are compared with those of OSV.dev, a separate service, for every advisory on every package in the example lists, on packages not used while building it, next to a plain text search and simpler matching.

## Out of scope

Scanning code, running services, deciding whether a flaw can be reached, SPDX files, and fetching new advisories by itself.
