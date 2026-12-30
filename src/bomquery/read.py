"""Read CycloneDX files, JSON or XML, into one plain shape."""
from __future__ import annotations

import gzip
import json
import re
import zlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from .identity import Package, identify


BIGGEST = 200 << 20


class BadList(ValueError):
    pass


@dataclass
class Part:
    ref: str
    shown: str
    package: Package


@dataclass
class List:
    source: str
    app: str
    version: str
    root: str
    parts: list[Part] = field(default_factory=list)
    edges: dict[str, list[str]] = field(default_factory=dict)
    known: frozenset = frozenset()       # refs whose own needs are written down, even if they have none


def _xml(text: str) -> dict:
    """The parts of an XML file this tool uses, in the shape of the JSON format."""
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise BadList("has a DOCTYPE, which these files never need")
    top = ET.fromstring(text)
    if not re.fullmatch(r"\{http://cyclonedx\.org/schema/bom/[\d.]+\}bom", top.tag):
        raise BadList("not a CycloneDX file")
    ns = top.tag[:top.tag.index("}") + 1]

    def one(e) -> dict:
        d = {k: (e.findtext(ns + k) or "").strip() for k in ("group", "name", "version", "purl", "cpe")}
        inner = e.find(ns + "components")
        return d | {"type": e.get("type", ""), "bom-ref": e.get("bom-ref", ""), "components": [one(c) for c in inner] if inner is not None else []}
    main = top.find(f"{ns}metadata/{ns}component")
    listed = top.find(ns + "components")
    needs = next((e for e in top if e.tag.endswith("}dependencies")), None)
    return {"bomFormat": "CycloneDX", "metadata": {"component": one(main) if main is not None else {}},
            "components": [one(c) for c in listed if c.tag == ns + "component"] if listed is not None else [],
            "dependencies": [{"ref": d.get("ref", ""), "dependsOn": [x.get("ref", "") for x in d]} for d in needs] if needs is not None else []}


def read(path: Path, name: str = "") -> List:
    raw = path.read_bytes()
    try:
        if raw[:2] == b"\x1f\x8b":
            with gzip.open(path) as f:
                raw = f.read(BIGGEST + 1)
        if len(raw) > BIGGEST:
            raise BadList(f"is over {BIGGEST >> 20} MB")
        text = raw.decode("utf-8-sig")
        d = _xml(text) if text.lstrip()[:1] == "<" else json.loads(text)
    except BadList:
        raise
    except (ValueError, EOFError, OSError, zlib.error, ET.ParseError, RecursionError) as e:
        raise BadList(f"cannot be read: {e}") from None
    if not isinstance(d, dict) or d.get("bomFormat") != "CycloneDX":
        raise BadList("not a CycloneDX file")

    def said(x: dict, k: str) -> str:
        v = x.get(k)
        return v if isinstance(v, str) else ""
    main = (d.get("metadata") or {}).get("component") or {}
    out = List(name or path.name, "/".join(filter(None, (said(main, "group"), said(main, "name")))) or path.stem, said(main, "version"), said(main, "bom-ref"))
    todo = [c for c in [*reversed(d.get("components") or []), *(main.get("components") or [])] if isinstance(c, dict)]
    seen = set()
    while todo:
        c = todo.pop()
        todo += [x for x in reversed(c.get("components") or []) if isinstance(x, dict)]
        p = identify(said(c, "group"), said(c, "name"), said(c, "version"), said(c, "purl"), said(c, "cpe"))
        ref = said(c, "bom-ref") or f"#{len(out.parts)}"
        if not p.name or (ref, p) in seen:
            continue
        seen.add((ref, p))
        out.parts.append(Part(ref, p.name, p))
    for x in d.get("dependencies") or []:
        if isinstance(x, dict) and said(x, "ref"):
            out.edges.setdefault(x["ref"], []).extend(r for r in x.get("dependsOn") or [] if isinstance(r, str) and r)
    out.known = frozenset(out.edges)
    return out


def trust(doc: List) -> tuple[str, str]:
    """How far to believe a "not in this list": "full", "flat" or "thin", and why."""
    if not doc.parts:
        return "thin", "the list has no parts in it"
    unnamed = sum(not p.package.sure for p in doc.parts)
    if unnamed * 2 > len(doc.parts):
        return "thin", f"{unnamed} of {len(doc.parts)} parts have no package identifier"
    links = sum(map(len, doc.edges.values()))
    if doc.root and doc.root in doc.edges and links:
        direct = set(doc.edges[doc.root])
        if len(doc.parts) <= len(direct) and not any(doc.edges.get(r) for r in direct):
            return "thin", "it stops at the first level, so parts of parts are missing"
    if not links:
        return "flat", "it does not say what needs what, so its depth cannot be checked"
    return "full", "parts of parts are listed"
