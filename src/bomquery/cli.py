from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from dataclasses import asdict
from pathlib import Path

from .ask import Answer, Target, ask, from_advisory, from_words
from .index import build, gather

ROOT = Path(__file__).resolve().parent.parent.parent


def advisory(path: Path) -> tuple[dict, list[Target]]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        targets = from_advisory(d)
    except (ValueError, AttributeError, TypeError, KeyError) as e:
        raise ValueError(f"{path}: not an advisory in the OSV format ({e})") from None
    if not targets:
        raise ValueError(f"{path}: names no package with a version range")
    return d, targets


def show(answers: list[Answer]) -> None:
    count = {v: sum(a.verdict == v for a in answers) for v in ("exposed", "likely", "cannot tell", "not exposed")}
    print(", ".join(f"{n} {v}" for v, n in count.items() if n) + "\n")
    for a in answers:
        print(f"{a.verdict.upper():<12} {a.app} {a.app_version}".rstrip())
        for h in a.hits[:6] if a.verdict != "not exposed" else a.hits[:1]:
            print(f"{'':<13}{h.name} {h.version or '(no version)'}" + (f"   {h.why}" if h.verdict != "exposed" else ""))
            if h.path:
                print(f"{'':<13}  by way of: {' > '.join(h.path)}")
        if len(a.hits) > 6 and a.verdict != "not exposed":
            print(f"{'':<13}and {len(a.hits) - 6} more")
        if not a.hits:
            print(f"{'':<13}{a.why}")


def load(folder: Path, where: str | Path = ":memory:") -> sqlite3.Connection:
    if not folder.exists():
        raise ValueError(f"{folder}: no such file or folder")
    docs, bad = gather(folder)
    for name, why in bad:
        print(f"skipped {name}: {why}", file=sys.stderr)
    if not docs:
        raise ValueError(f"{folder}: no CycloneDX lists found")
    files, parts = sum(n for _, n in docs), sum(len(d.parts) for d, _ in docs)
    print(f"{len(docs)} lists with {parts:,} parts, from {files} files" + (f" ({files - len(docs)} more held a copy of one of them)" if files > len(docs) else ""), file=sys.stderr)
    return build(docs, where)


def opened(path: Path) -> sqlite3.Connection:
    if path.is_dir():
        return load(path)
    if not path.is_file():
        raise ValueError(f"{path}: no such index or folder")
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        db.execute("SELECT id, root, copies, trust FROM lists LIMIT 1")
    except sqlite3.DatabaseError:
        raise ValueError(f"{path}: not an index made by bomquery load, so it was left alone") from None
    return db


def demo() -> int:
    from .page import page
    began = time.perf_counter()
    db = load(ROOT / "examples/lists")
    loaded = time.perf_counter() - began
    asked = []
    for f in ("GHSA-qppj-fm5r-hxr3", "GHSA-xvch-5gv4-984h", "GHSA-jf85-cpcp-j695", "GHSA-5p34-5m6p-p58g"):
        d, targets = advisory(ROOT / f"examples/advisories/{f}.json")
        began = time.perf_counter()
        answers = ask(db, targets)
        ms = (time.perf_counter() - began) * 1000
        print(f"\n{d['aliases'][0]}: {d['summary']}  ({ms:.0f} ms)")
        show(answers)
        asked.append((d, answers))
    study = json.loads((ROOT / "study/test.json").read_text())
    out = ROOT / "demo/index.html"
    out.parent.mkdir(exist_ok=True)
    out.write_text(page(asked, study), encoding="utf-8")
    print(f"\nLists read in {loaded:.1f} s. Page: {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bomquery", description="Which of your apps contain this part? Ask a folder of software parts lists.")
    sub = p.add_subparsers(dest="what", required=True)
    a = sub.add_parser("load", help="read a folder of CycloneDX files into one index file")
    a.add_argument("folder", type=Path)
    a.add_argument("--index", type=Path, default=Path("bom.index"))
    b = sub.add_parser("ask", help="ask an index, or a folder directly")
    b.add_argument("package", nargs="?", help="npm:lodash, maven:group:name, go:path, composer:vendor/name, or a package URL")
    b.add_argument("--in", dest="where", type=Path, default=Path("bom.index"), help="an index file or a folder (default: bom.index)")
    b.add_argument("--advisory", type=Path, help="an advisory file in the OSV format")
    b.add_argument("--from", dest="start", default="0", help="first bad version")
    b.add_argument("--below", default="", help="first good version")
    b.add_argument("--upto", default="", help="last bad version")
    b.add_argument("--json", action="store_true")
    sub.add_parser("demo", help="ask four questions of nine real lists and write demo/index.html")
    a = p.parse_args(argv)
    try:
        if a.what == "demo":
            return demo()
        if a.what == "load":
            if a.index.exists():
                opened(a.index).close()     # refuses to write over anything that is not an index
            load(a.folder, a.index)
            print(f"index: {a.index}")
            return 0
        if bool(a.package) == bool(a.advisory):
            raise ValueError("give either a package or --advisory")
        if a.below and a.upto:
            raise ValueError("give --below or --upto, not both")
        targets = advisory(a.advisory)[1] if a.advisory else [from_words(a.package, a.below, a.start, a.upto)]
        answers = ask(opened(a.where), targets)
        print(json.dumps([asdict(x) for x in answers], indent=1)) if a.json else show(answers)
        return 1 if any(x.verdict in ("exposed", "likely") for x in answers) else 0
    except (ValueError, OSError, sqlite3.Error) as e:
        print(f"bomquery: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
