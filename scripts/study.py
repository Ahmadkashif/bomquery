"""Compare the answers with OSV.dev's, on the nine real lists and on damaged copies of them.

    python3 scripts/study.py dev | test
"""
import collections
import functools
import hashlib
import json
import random
import re
import sys
import time
from pathlib import Path

from bomquery.ask import ask, from_advisory
from bomquery.identity import FILE, from_purl, key, short
from bomquery.index import build, gather
from bomquery.read import List, Part, identify

ROOT = Path(__file__).resolve().parent.parent
BOMS = ROOT / "data/bom-examples/SBOM"


def side(world: str, name: str) -> str:
    """A third of the packages were used while building this. The rest were kept for the end."""
    return "dev" if int(hashlib.sha256(key(world, name).encode()).hexdigest(), 16) % 3 == 0 else "test"


def damage(doc: List) -> List:
    """The same list as a careless tool might write it: no package URLs, names written five ways."""
    out = List(doc.source, doc.app, doc.version, doc.root, [], doc.edges, doc.known)
    for p in doc.parts:
        k = p.package
        group, _, name = k.name.rpartition(":" if k.world == "Maven" else "/")
        way = random.Random(k.name + k.version).randrange(5)
        made = [lambda: identify(group, name, k.version), lambda: identify("", k.name, k.version), lambda: identify("", name, k.version),
                lambda: identify("", f"{name}-{k.version}{'.jar' if k.world == 'Maven' else '.tgz'}"), lambda: identify("", f"{k.name}@{k.version}")][way]()
        out.parts.append(Part(p.ref, made.name, made))
    return out


def plain(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def simple_bad(t, version: str) -> bool:
    """The usual shortcut: compare the numbers in the version and nothing else."""
    for events in t.ranges:
        bad = False
        for e in events:
            (k, v), = e.items()
            if k == "introduced" and plain(version) >= plain(v):
                bad = True
            elif k == "fixed" and plain(version) >= plain(v) or k == "last_affected" and plain(version) > plain(v):
                bad = False
        if bad:
            return True
    return False


def score(mine: set, truth: set) -> dict:
    hit = len(mine & truth)
    return {"said": len(mine), "right": hit, "missed": len(truth - mine), "wrong": len(mine - truth), "precision": round(hit / len(mine), 4) if mine else None, "recall": round(hit / len(truth), 4)}


def main(which: str) -> None:
    docs, bad = gather(BOMS)
    docs = [(d, n) for d, n in docs if not d.source.endswith("bom.1.1.xml")]    # the PHP demo again, in a format with no app name
    osv = json.loads((ROOT / "data/osv-answers.json").read_text())
    advisories = [json.loads(f.read_text()) for f in sorted((ROOT / "data/advisories").glob("*.json"))]
    worlds = {"npm", "Maven", "Go", "Packagist"}
    clean = build(docs)
    apps = {d.source: f"{d.app} {d.version}" for d, _ in docs}
    of = {d.source: [(key(p.package.world, p.package.name), p.package) for p in d.parts] for d, _ in docs}
    # the answer key: which list has which bad package, by OSV's own matching of each package URL
    said_by_osv = collections.defaultdict(set)
    for purl, ids in osv.items():
        p = from_purl(purl)
        for i in ids:
            said_by_osv[(key(p.world, p.name), p.version)].add(i)
    truth, asked, mine, likely, text, numbers = set(), 0, set(), set(), set(), set()
    raw = {d.source: (BOMS / d.source).read_text().lower() for d, _ in docs}
    @functools.cache
    def in_text(s: str, word: str) -> bool:
        return bool(re.search(r"(?<![\w-])" + re.escape(word) + r"(?![\w-])", raw[s]))
    broken = build([(damage(d), n) for d, n in docs])
    seconds = []
    wrong_way = collections.Counter()
    for a in advisories:
        targets = [t for t in from_advisory(a) if t.world in worlds and side(t.world, t.name) == which]
        for name in {(t.world, t.name) for t in targets}:
            ts = [t for t in targets if (t.world, t.name) == name]
            k = key(*name)
            have = {s: [p for kk, p in ps if kk == k] for s, ps in of.items()}
            if not any(have.values()):
                continue
            asked += len(have)
            for s, ps in have.items():
                pair = (s, a["id"], k)
                if any(a["id"] in said_by_osv[(k, p.version)] for p in ps):
                    truth.add(pair)
                if in_text(s, short(name[1])):
                    text.add(pair)
                if any(simple_bad(t, p.version) for t in ts for p in ps):
                    numbers.add(pair)
            began = time.perf_counter()
            found = ask(clean, ts, paths=False)
            seconds.append(time.perf_counter() - began)
            mine |= {(r.source, a["id"], k) for r in found if r.verdict == "exposed"}
            likely |= {(r.source, a["id"], k) for r in ask(broken, ts, paths=False) if r.verdict in ("exposed", "likely")}
    exact = set()       # damaged lists, matched on the full name and version only
    for d, _ in docs:
        for p in damage(d).parts:
            for i in said_by_osv.get((f"npm|{p.package.name.lower()}", p.package.version), set()) | said_by_osv.get((f"Maven|{p.package.name}", p.package.version), set()) | said_by_osv.get((f"Go|{p.package.name.lower()}", p.package.version), set()) | said_by_osv.get((f"Packagist|{p.package.name.lower()}", p.package.version), set()):
                exact |= {t for t in truth if t[0] == d.source and t[1] == i and t[2].partition("|")[2] == p.package.name.lower()}
    out = {"half": which, "lists": len(docs), "files": sum(n for _, n in docs), "unreadable": bad, "parts": sum(len(d.parts) for d, _ in docs),
           "advisories": len({x[1] for x in truth}), "questions": asked, "exposed_by_osv": len(truth),
           "as written": {"bomquery": score(mine, truth), "numbers only": score(numbers, truth), "text search": score(text, truth)},
           "damaged": {"bomquery": score(likely, truth), "exact name": score(exact, truth)},
           "slowest_question_ms": round(max(seconds) * 1000, 2), "typical_question_ms": round(sorted(seconds)[len(seconds) // 2] * 1000, 2)}
    (ROOT / f"study/{which}.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))
    lost = collections.Counter(k for _, _, k in truth - likely)
    print("missed in damaged lists, by package:", lost.most_common(12))
    if "-v" in sys.argv or which == "dev":
        for label, group in (("MISSED", truth - mine), ("WRONG", mine - truth), ("damaged missed", truth - likely), ("damaged wrong", likely - truth)):
            print(label, len(group))
            for s, i, k in sorted(group)[:12]:
                print("  ", apps[s], i, k, [p.version for kk, p in of[s] if kk == k])


if __name__ == "__main__":
    main(sys.argv[1])
