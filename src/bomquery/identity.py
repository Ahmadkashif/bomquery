"""Work out which package an entry is, from its identifier or, failing that, from whatever else it says."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

WORLDS = {"npm": "npm", "maven": "Maven", "golang": "Go", "composer": "Packagist", "pypi": "PyPI", "gem": "RubyGems", "nuget": "NuGet", "cargo": "crates.io"}
FILE = re.compile(r"\.(jar|war|ear|aar|tgz|tar\.gz|zip|whl|gem|nupkg|js|dll)$", re.I)
TAIL = re.compile(r"[-_@]v?(\d+(?:\.\d+)*[\w.+-]*)$")


@dataclass(frozen=True)
class Package:
    world: str      # "npm", "Maven", ... or "" when unknown
    name: str       # as the package world writes it: "@babel/core", "org.apache.logging.log4j:log4j-core"
    version: str
    sure: bool      # True only when it came from a package URL


def key(world: str, name: str) -> str:
    """Two spellings of one package give the same key."""
    name = name.strip()
    if world in ("Go", "Packagist", "npm", "PyPI", "NuGet"):
        name = name.lower()
    if world == "PyPI":
        name = re.sub(r"[-_.]+", "-", name)
    return f"{world}|{name}"


def short(name: str) -> str:
    """The last part of a name: what people call it."""
    parts = re.split(r"[/:]", name.lower().strip("/:"))
    if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]):
        parts.pop()
    return parts[-1]


def space(name: str) -> str:
    """Everything before the last part, or nothing."""
    parts = re.split(r"[/:]", name.lower().strip("/:"))
    return "/".join(parts[:-1])


def from_purl(purl: str) -> Package | None:
    m = re.match(r"pkg:/*([\w.+-]+)/([^?#]+)", purl.strip(), re.I)
    if not m:
        return None
    world, path = m[1].lower(), m[2].strip("/")
    cut = path.rfind("@")
    path, version = (path[:cut], unquote(path[cut + 1:])) if cut > 0 else (path, "")
    parts = [unquote(p) for p in path.split("/") if p]
    if not parts:
        return None
    name = f"{'.'.join(parts[:-1])}:{parts[-1]}" if world == "maven" and len(parts) > 1 else "/".join(parts)
    return Package(WORLDS.get(world, world), name, version, True)


def from_cpe(cpe: str) -> tuple[str, str, str] | None:
    """Vendor, product and version out of either way of writing a CPE."""
    if cpe.startswith("cpe:2.3:"):
        f = re.split(r"(?<!\\):", cpe)[3:6]
    elif cpe.startswith("cpe:/"):
        f = (cpe[5:].split(":") + ["", "", ""])[1:4]
    else:
        return None
    if len(f) < 3 or not f[1]:
        return None
    vendor, product, version = (unquote(re.sub(r"\\(.)", r"\1", x)) for x in f)
    return vendor, product, "" if version in "*-" else version


def identify(group: str = "", name: str = "", version: str = "", purl: str = "", cpe: str = "") -> Package:
    found = from_purl(purl) if purl else None
    if found:
        return Package(found.world, found.name, found.version or version, True)
    group, name, version = group.strip(), name.strip(), version.strip()
    if cpe and not name:
        vendor, name, v = from_cpe(cpe) or ("", "", "")
        group, version = group or vendor, version or v
    if FILE.search(name):
        name = FILE.sub("", re.split(r"[\\/]", name)[-1])
        m = TAIL.search(name)
        if m:
            name, version = name[:m.start()], version or m[1]
    elif not version:
        m = re.search(r"(?<=.)(?:@v?(?=\d)|:v?(?=\d+\.\d))([\w.+-]+)$", name)
        if m:
            name, version = name[:m.start()], m[1]
    if not version and cpe:
        version = (from_cpe(cpe) or ("", "", ""))[2]
    if group and not name.lower().startswith(group.lower()):
        name = f"{group}/{name}"
    world = "Go" if re.match(r"(github\.com|golang\.org|gopkg\.in|google\.golang\.org|go\.[\w-]+\.\w+)/", name, re.I) else "npm" if name.startswith("@") and "/" in name else ""
    return Package(world, name, version, False)


def same(part: Package, world: str, name: str) -> str:
    """"yes", "likely" with no package URL to prove it, or "" for no match."""
    if part.sure:
        return "yes" if key(part.world, part.name) == key(world, name) else ""
    if part.world and part.world != world or short(part.name) != short(name):
        return ""
    mine, theirs = space(part.name), space(name)
    if not mine:
        return "likely"
    if world == "Maven":
        a, b = re.split(r"[./]", mine), re.split(r"[./]", theirs)
        return "likely" if a == b or (len(a) == 1 and a[0] in b) else ""
    return "likely" if mine == theirs or mine.lstrip("@") == theirs.lstrip("@") else ""
