# Status: done

- Tests: `59 passed` (`uv run pytest`, from a clean copy)
- Demo: `uv run bomquery demo`, under a second, offline, writes `demo/index.html`

| Criterion | Evidence |
|---|---|
| 1 Reads JSON and XML, survives broken files | `test_json_and_xml_*`, `test_broken_files_*`, `test_odd_values_*` |
| 2 Every app, version and way in | `test_finds_every_app_with_the_way_in`, `test_one_advisory_can_name_several_packages` |
| 3 Version order | `test_version_order` (37 cases, including Maven's published ones), `test_ranges` |
| 4 No identifier means "likely" | `test_other_ways_*`, `test_lookalikes_*`, `test_a_match_by_name_*` |
| 5 Cannot tell | `test_says_when_it_cannot_tell` |
| 6 Compared with OSV.dev | `study/test.json`: 1,221 found, 0 missed, 0 wrong |

## Known gaps

- On well-made lists, comparing only version numbers does almost as well (1,218 of 1,221).
- The damaged lists are damaged by a script. No public set of badly made lists with a usable licence was found.
- CycloneDX only, no SPDX.
- One app was counted twice in the first scoring. It was removed, and the matching rules did not change (`study/rules.sha256`).
