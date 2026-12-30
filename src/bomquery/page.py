"""One self-contained page: every app is a crate, and the bad ones are stamped."""
from __future__ import annotations

from html import escape

from .ask import Answer

CSS = """
:root{--card:#cfa36c;--deep:#b98a50;--ink:#23180c;--paper:#f3e6cf;--red:#a3140c;--faint:#5b4123}
*{box-sizing:border-box}body{margin:0;background:var(--card);color:var(--ink);font:16px/1.5 "Liberation Sans Narrow","Arial Narrow","Roboto Condensed",Arial,sans-serif}
main{max-width:1120px;margin:0 auto;padding:38px 24px 70px}
h1{font:700 clamp(34px,6.4vw,66px)/1 "Stencil","Stardos Stencil",Impact,"Liberation Sans Narrow","Arial Narrow",sans-serif;margin:0 0 16px;max-width:22ch}
.lead{font-size:19px;max-width:60ch;margin:0 0 8px}
section{margin-top:44px;border-top:5px solid var(--ink);padding-top:16px}
h2{font-size:26px;line-height:1.15;margin:0 0 4px}.cve{font-size:15px;margin:0 0 16px;color:var(--ink)}
.crates{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.crate{position:relative;min-height:88px;padding:10px 12px;border:2px solid var(--faint);border-width:2px 9px;background:var(--deep)}
.crate b{display:block;font-size:16px;line-height:1.15;overflow-wrap:anywhere}.crate span{font-size:14px}
.crate i{position:absolute;right:8px;bottom:8px;font-style:normal;font-size:14px}
.crate.exposed{background:var(--paper);border-color:var(--red)}
.crate.exposed i{background:var(--red);color:#fff;font-weight:700;font-size:16px;padding:2px 8px;transform:rotate(-4deg)}
.slip{background:var(--paper);margin-top:14px;padding:14px 18px}.slip ul{list-style:none;margin:0;padding:0}.slip li{padding:7px 0;border-top:1px solid #c9b48f}.slip li:first-child{border:0}
.slip em{font-style:normal;color:var(--red);font-weight:700;overflow-wrap:anywhere}.slip li,.slip small{overflow-wrap:anywhere}.slip small{display:block;font-size:14.5px;color:var(--faint)}
.scroll{overflow-x:auto;background:var(--paper);padding:6px 18px}table{border-collapse:collapse;width:100%;font-size:16.5px;font-variant-numeric:tabular-nums}th,td{padding:9px 8px;text-align:right;border-bottom:1px solid #c9b48f}th:first-child,td:first-child{text-align:left;padding-left:0}tr:last-child td{border:0}tr.us{font-weight:700}
footer{margin-top:40px;font-size:14.5px}
@media(max-width:860px){.crates{grid-template-columns:repeat(2,1fr)}main{padding:26px 16px 48px}}
"""


def nice(app: str) -> str:
    return app.rpartition("/")[2]


def crate(a: Answer) -> str:
    bad = a.verdict in ("exposed", "likely")
    versions = sorted({h.version for h in a.hits if h.verdict == a.verdict}, key=str)
    said = a.verdict if bad or a.verdict == "cannot tell" else f"has {', '.join(versions[:2])}, not affected" if a.hits else "not in the list"
    return f'<div class="crate {"exposed" if bad else ""}"><b>{escape(nice(a.app))}</b><span>{escape(a.app_version)}</span><i>{escape(said)}</i></div>'


def question(d: dict, answers: list[Answer]) -> str:
    bad = [a for a in answers if a.verdict in ("exposed", "likely")]
    names = sorted({h.name for a in bad for h in a.hits if h.verdict == a.verdict})
    rows = []
    for a in bad:
        hits = [h for h in a.hits if h.verdict == a.verdict]
        h = min(hits, key=lambda h: (not h.path, len(h.path)))
        more = f", and {len(hits) - 1} more" if len(hits) > 1 else ""
        way = (" &rarr; ".join(escape(x) for x in [nice(a.app), *h.path]) if len(h.path) > 1 else "listed directly under the app") if h.path else "this list does not say what brought it in"
        rows.append(f"<li>{escape(nice(a.app))} {escape(a.app_version)}: <em>{escape(h.name)} {escape(h.version)}</em>{more}<small>{way}</small></li>")
    return f"""<section><h2>{escape(d["summary"])}</h2><p class="cve">{escape(d["aliases"][0])}, {escape(d["database_specific"]["severity"].lower())}. {len(bad)} of {len(answers)} apps exposed{f", under {len(names)} different package names" if len(names) > 1 else ""}.</p>
<div class="crates">{"".join(map(crate, answers))}</div><div class="slip"><ul>{"".join(rows)}</ul></div></section>"""


def page(asked: list[tuple[dict, list[Answer]]], study: dict) -> str:
    def row(name: str, clean: dict, hurt: dict | None, us: bool = False) -> str:
        cells = f"<td>{clean['right']:,}</td><td>{clean['missed']:,}</td><td>{clean['wrong']:,}</td>" if clean else "<td></td>" * 3
        cells += f"<td>{hurt['right']:,}</td><td>{hurt['missed']:,}</td><td>{hurt['wrong']:,}</td>" if hurt else "<td></td>" * 3
        return f"<tr{' class=us' if us else ''}><td>{name}</td>{cells}</tr>"
    w, x = study["as written"], study["damaged"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>bomquery</title><style>{CSS}</style></head><body><main>
<h1>Which crates have the bad part?</h1>
<p class="lead">Nine releases of real apps, each with a published list of the software parts inside it. Four known flaws. For each flaw, the apps that contain the bad version are stamped.</p>
{"".join(question(d, a) for d, a in asked)}
<section><h2>Checked against OSV.dev</h2><p class="lead">{study["exposed_by_osv"]:,} exposures on packages kept aside until the end. In the damaged copies the package identifiers were removed on purpose and the names written in five different ways.</p>
<div class="scroll"><table><thead><tr><th></th><th colspan="3">Lists as published</th><th colspan="3">Damaged copies</th></tr><tr><th></th><th>Found</th><th>Missed</th><th>Wrong</th><th>Found</th><th>Missed</th><th>Wrong</th></tr></thead><tbody>
{row("bomquery", w["bomquery"], x["bomquery"], True)}{row("Text search for the name", w["text search"], None)}{row("Same package, numbers in the version only", w["numbers only"], None)}{row("Exact full name", {}, x["exact name"])}</tbody></table></div></section>
<footer>Lists: CycloneDX bom-examples (CC0). They are old examples and say nothing about these apps today. Advisories: GitHub Advisory Database (CC BY 4.0), by way of OSV.dev. Fixed rules, no model used.</footer></main></body></html>
"""
