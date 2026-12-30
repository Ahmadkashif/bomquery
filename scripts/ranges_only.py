"""The same comparison with OSV's spelled-out version lists taken away, so only the version order rules are left."""
import json
from collections import defaultdict
from pathlib import Path

from bomquery.ask import ask, from_advisory
from bomquery.identity import from_purl, key
from bomquery.index import build, gather

ROOT = Path(__file__).resolve().parent.parent
docs, _ = gather(ROOT / "data/bom-examples/SBOM")
docs = [(d, n) for d, n in docs if not d.source.endswith("bom.1.1.xml")]
db = build(docs)
osv = json.loads((ROOT / "data/osv-answers.json").read_text())
bad = defaultdict(set)
for purl, ids in osv.items():
    p = from_purl(purl)
    for i in ids:
        bad[i].add((key(p.world, p.name), p.version))
truth, mine = set(), set()
for f in sorted((ROOT / "data/advisories").glob("*.json")):
    a = json.loads(f.read_text())
    targets = from_advisory(a)
    for t in targets:
        t.versions = frozenset()
    mine |= {(r.source, a["id"]) for r in ask(db, [t for t in targets if t.ranges], paths=False) if r.verdict == "exposed"}
    truth |= {(d.source, a["id"]) for d, _ in docs if any((key(p.package.world, p.package.name), p.package.version) in bad[a["id"]] for p in d.parts)}
out = {"list_and_advisory_pairs": len(truth), "right": len(mine & truth), "missed": sorted(truth - mine), "wrong": sorted(mine - truth)}
(ROOT / "study/ranges-only.json").write_text(json.dumps(out, indent=1) + "\n")
print({k: v if isinstance(v, int) else (len(v), v[:6]) for k, v in out.items()})
