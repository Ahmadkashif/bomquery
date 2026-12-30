"""One question, every app: exposed, likely, cannot tell, or not exposed."""
from __future__ import annotations

import re
import sqlite3
from collections import deque
from dataclasses import dataclass, field

from .identity import Package, from_purl, same, short
from .versions import inside, order

RANK = ["exposed", "likely", "cannot tell", "not exposed"]


@dataclass
class Target:
    """A package and the versions that are bad."""
    world: str
    name: str
    ranges: list[list[dict]] = field(default_factory=list)
    versions: frozenset = frozenset()

    def bad(self, version: str) -> bool | None:
        if not self.ranges and not self.versions:
            return True
        if not re.search(r"\d", version or ""):
            return None
        if version in self.versions or version.lstrip("v") in self.versions:
            return True
        return any(inside(self.world, version, e) for e in self.ranges)


@dataclass
class Hit:
    name: str
    version: str
    verdict: str
    why: str
    path: list[str]


@dataclass
class Answer:
    app: str
    app_version: str
    source: str
    copies: int
    verdict: str
    why: str
    hits: list[Hit]


def from_advisory(d: dict) -> list[Target]:
    out = []
    for a in d.get("affected") or []:
        p = a.get("package") or {}
        ranges = [r["events"] for r in a.get("ranges") or [] if r.get("type") in ("SEMVER", "ECOSYSTEM") and r.get("events")]
        if p.get("name") and (ranges or a.get("versions")):
            out.append(Target(p.get("ecosystem", "").partition(":")[0], p["name"], ranges, frozenset(a.get("versions") or [])))
    return out


def from_words(package: str, below: str = "", start: str = "0", upto: str = "") -> Target:
    """A question typed by hand: a package URL, or world:name such as npm:lodash."""
    p = from_purl(package)
    worlds = {"npm": "npm", "maven": "Maven", "go": "Go", "golang": "Go", "composer": "Packagist", "packagist": "Packagist", "pypi": "PyPI"}
    if p:
        world, name, one = p.world, p.name, p.version
    else:
        world, _, name = package.partition(":")
        if world.lower() not in worlds or not name:
            raise ValueError(f"{package}: write the package as npm:lodash, maven:group:name, go:path, composer:vendor/name, or as a package URL")
        world, one = worlds[world.lower()], ""
    for v in filter(None, (below, start, upto)):
        if order(world, v) is None:
            raise ValueError(f"{v}: not a version number")
    if below or upto or start != "0":
        events = [{"introduced": start}] + ([{"fixed": below}] if below else [{"last_affected": upto}] if upto else [])
        return Target(world, name, [events])
    return Target(world, name, versions=frozenset([one]) if one else frozenset())


def path(db: sqlite3.Connection, doc: int, root: str, ref: str) -> list[str]:
    """The shortest chain from the app down to a part, as names, without the app itself."""
    needs: dict[str, list[str]] = {}
    for a, b in db.execute("SELECT a, b FROM needs WHERE list = ?", (doc,)):
        needs.setdefault(a, []).append(b)
    if not needs:
        return []
    below = {b for bs in needs.values() for b in bs}
    first = [root] if root in needs else [a for a in needs if a not in below]
    came: dict[str, str | None] = {a: None for a in first}
    todo = deque(first)
    while todo and ref not in came:
        a = todo.popleft()
        for b in needs.get(a, []):
            if b not in came:
                came[b] = a
                todo.append(b)
    if ref not in came:
        return []
    chain, at = [], ref
    while at is not None:
        chain.append(at)
        at = came[at]
    names = dict(db.execute("SELECT ref, name FROM parts WHERE list = ?", (doc,)))
    return [names[r] for r in reversed(chain) if r in names and r != root]


def ask(db: sqlite3.Connection, targets: list[Target], paths: bool = True) -> list[Answer]:
    hits: dict[int, dict] = {}
    roots = dict(db.execute("SELECT id, root FROM lists"))
    for t in targets:
        for doc, ref, world, name, version, sure in db.execute("SELECT list, ref, world, name, version, sure FROM parts WHERE short = ?", (short(t.name),)):
            match = same(Package(world, name, version, bool(sure)), t.world, t.name)
            if not match:
                continue
            bad = t.bad(version)
            if bad is None:
                verdict, why = "cannot tell", "the list gives no version for it"
            elif not bad:
                verdict, why = "not exposed", "it has a version outside the bad range"
            elif match == "yes":
                verdict, why = "exposed", "same package, bad version"
            else:
                verdict, why = "likely", "the name fits and the version is bad, but there is no package identifier to prove it"
            old = hits.setdefault(doc, {}).get(ref)
            if old is None or RANK.index(verdict) < RANK.index(old.verdict):
                hits[doc][ref] = Hit(name, version, verdict, why, [])
    out = []
    for doc, source, app, version, copies, trust, why in db.execute("SELECT id, source, app, version, copies, trust, why FROM lists ORDER BY id"):
        found = sorted(hits.get(doc, {}).items(), key=lambda x: (RANK.index(x[1].verdict), x[1].name, x[1].version))
        if found:
            verdict, reason = found[0][1].verdict, found[0][1].why
        elif trust == "thin":
            verdict, reason = "cannot tell", why
        else:
            verdict, reason = "not exposed", "not in the list" + (f", but {why}" if trust == "flat" else "")
        if paths:
            for ref, h in found:
                if h.verdict != "not exposed":
                    h.path = path(db, doc, roots[doc], ref)
        out.append(Answer(app, version, source, copies, verdict, reason, [h for _, h in found]))
    return sorted(out, key=lambda a: (RANK.index(a.verdict), a.app.lower(), a.app_version))
