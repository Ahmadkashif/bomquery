"""Copy the nine real lists (CC0) and four advisories (CC BY 4.0, trimmed) into examples/."""
import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROM = ROOT / "data/bom-examples/SBOM"
LISTS = {"cern-lhc-vdm-editor-e564943/bom.json": "lhc-vdm-editor", "dropwizard-1.3.15/bom.json": "dropwizard-1.3.15", "dropwizard-1.3.15/bom.xml": "dropwizard-1.3.15",
         "juice-shop/v11.1.2/bom.json": "juice-shop-11.1.2", "juice-shop/via_npm/bare/bom.1.4.json": "juice-shop-14.1.1", "keycloak-10.0.2/bom.json": "keycloak-10.0.2",
         "laravel-7.12.0/bom.1.4.xml": "laravel-7.12.0", "laravel-7.12.0/bom.1.4.json": "laravel-7.12.0", "proton-bridge/proton-bridge-v1.6.3.bom.json": "proton-bridge-1.6.3",
         "proton-bridge/proton-bridge-v1.8.0.bom.json": "proton-bridge-1.8.0", "protonmail-webclient-v4-0912dff/bom.json": "protonmail-web-4.0.0-beta.20"}
for src, name in LISTS.items():
    out = ROOT / "examples/lists" / f"{name}{Path(src).suffix}.gz"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(gzip.compress((FROM / src).read_bytes(), 9, mtime=0))
for i in ("GHSA-qppj-fm5r-hxr3", "GHSA-xvch-5gv4-984h", "GHSA-jf85-cpcp-j695", "GHSA-5p34-5m6p-p58g"):
    d = json.loads((ROOT / f"data/advisories/{i}.json").read_text())
    kept = {k: d[k] for k in ("id", "summary", "published", "modified")} | {"aliases": [a for a in d["aliases"] if a.startswith("CVE")], "database_specific": {"severity": d["database_specific"]["severity"]},
            "affected": [{"package": a["package"], "ranges": a.get("ranges", [])} for a in d["affected"]]}
    out = ROOT / "examples/advisories" / f"{i}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(kept, indent=1) + "\n")
