"""Get the public data once: the example lists (one archive) and OSV's answers for every part named in them."""
import hashlib
import io
import json
import re
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
COMMIT = "7d9172d00c88c05a8f1ccb90589d111870fc9d86"
SHA256 = "942c50707c46212ce3dcfaac5e28d3c2edfa67c339db97e50b6e07a387fe18c9"
UA = {"User-Agent": "bomquery/0.1"}


def call(url: str, body: dict | None = None) -> bytes:
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, data, UA | ({"Content-Type": "application/json"} if data else {})), timeout=60) as r:
        return r.read()


def ask_all(purls: list[str], out: Path) -> dict[str, list[str]]:
    """OSV's own answer for each purl. With no version in the purl it returns every advisory for the package."""
    if not out.exists():
        got: dict[str, list[str]] = {}
        ask = [{"package": {"purl": p}} for p in purls]
        while ask:
            more = []
            for i in range(0, len(ask), 500):
                part = ask[i:i + 500]
                for q, r in zip(part, json.loads(call("https://api.osv.dev/v1/querybatch", {"queries": part}))["results"]):
                    got.setdefault(q["package"]["purl"], []).extend(v["id"] for v in r.get("vulns", []))
                    if r.get("next_page_token"):
                        more.append({**q, "page_token": r["next_page_token"]})
                time.sleep(1)
            ask = more
        out.write_text(json.dumps(got, indent=0, sort_keys=True))
    return json.loads(out.read_text())


def main() -> None:
    DATA.mkdir(exist_ok=True)
    archive = DATA / "bom-examples.tar.gz"
    if not archive.exists():
        archive.write_bytes(call(f"https://codeload.github.com/CycloneDX/bom-examples/tar.gz/{COMMIT}"))
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise SystemExit("the archive is not the one this study used")
    boms = DATA / "bom-examples"
    if not boms.exists():
        with tarfile.open(fileobj=io.BytesIO(archive.read_bytes())) as t:
            for m in t.getmembers():
                m.name = m.name.partition("/")[2]
                if m.name:
                    t.extract(m, boms, filter="data")

    purls = sorted({p.split("?")[0].split("#")[0] for f in (boms / "SBOM").rglob("*.json") for p in re.findall(r'"purl"\s*:\s*"([^"]+)"', f.read_text())})
    answers = ask_all(purls, DATA / "osv-answers.json")
    packages = ask_all(sorted({p.rpartition("@")[0] for p in purls}), DATA / "osv-packages.json")
    ids = sorted({v for vs in [*answers.values(), *packages.values()] for v in vs})
    print(f"{len(answers)} parts asked, {sum(map(bool, answers.values()))} with advisories, {len(ids)} advisories", flush=True)
    store = DATA / "advisories"
    store.mkdir(exist_ok=True)
    left = [v for v in ids if not (store / f"{v}.json").exists()]
    with ThreadPoolExecutor(4) as pool:
        for v, body in zip(left, pool.map(lambda v: call(f"https://api.osv.dev/v1/vulns/{v}"), left)):
            (store / f"{v}.json").write_bytes(body)


if __name__ == "__main__":
    main()
