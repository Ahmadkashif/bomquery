"""One SQLite file that holds every list, so a question does not read them again."""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from .identity import key, short
from .read import BadList, List, read, trust

SCHEMA = """
CREATE TABLE lists (id INTEGER PRIMARY KEY, source TEXT, app TEXT, version TEXT, root TEXT, copies INT, trust TEXT, why TEXT);
CREATE TABLE parts (list INT, ref TEXT, world TEXT, name TEXT, version TEXT, sure INT, short TEXT);
CREATE TABLE needs (list INT, a TEXT, b TEXT);
"""


def _mark(doc: List) -> str:
    """Lists of one app with the same parts are copies, whatever the format."""
    parts = sorted({(key(p.package.world, p.package.name), p.package.version) for p in doc.parts})
    return hashlib.sha256(repr((doc.app, doc.version, parts)).encode()).hexdigest()


def gather(folder: Path) -> tuple[list[tuple[List, int]], list[tuple[str, str]]]:
    """Every list under a folder with its number of files, and the files that could not be used."""
    files = [folder] if folder.is_file() else sorted(p for p in folder.rglob("*") if p.is_file() and p.name.lower().removesuffix(".gz").endswith((".json", ".xml", ".cdx")))
    found: dict[str, list] = {}
    bad = []
    for f in files:
        name = f.name if folder.is_file() else str(f.relative_to(folder))
        try:
            doc = read(f, name)
        except (BadList, OSError) as e:
            bad.append((name, str(e)))
            continue
        kept = found.setdefault(_mark(doc), [doc, 0])
        kept[1] += 1
        if len(doc.edges) > len(kept[0].edges):
            kept[0] = doc
    return [(d, n) for d, n in found.values()], bad


def build(docs: list[tuple[List, int]], where: str | Path = ":memory:") -> sqlite3.Connection:
    if where != ":memory:":
        Path(where).unlink(missing_ok=True)
    db = sqlite3.connect(where)
    db.executescript(SCHEMA)
    for i, (d, copies) in enumerate(docs, 1):
        db.execute("INSERT INTO lists VALUES (?,?,?,?,?,?,?,?)", (i, d.source, d.app, d.version, d.root, copies, *trust(d)))
        db.executemany("INSERT INTO parts VALUES (?,?,?,?,?,?,?)", [(i, p.ref, p.package.world, p.package.name, p.package.version, p.package.sure, short(p.package.name)) for p in d.parts])
        db.executemany("INSERT INTO needs VALUES (?,?,?)", [(i, a, b) for a, bs in d.edges.items() for b in bs])
    db.executescript("CREATE INDEX parts_short ON parts(short); CREATE INDEX needs_a ON needs(list, a); CREATE INDEX needs_b ON needs(list, b);")
    db.commit()
    return db
