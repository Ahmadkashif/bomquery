"""Version order, by the rules of each package world."""
from __future__ import annotations

import re
from functools import cmp_to_key
from itertools import zip_longest

# Maven: words before a release, a release, words after it. Anything else sorts after these, by letter.
MAVEN = {"alpha": -5, "beta": -4, "milestone": -3, "rc": -2, "cr": -2, "snapshot": -1, "": 0, "ga": 0, "final": 0, "release": 0, "sp": 1}
SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
COMPOSER = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "": 4, "stable": 4, "patch": 5, "pl": 5, "p": 5}


def semver(v: str) -> tuple:
    v = v.strip().lstrip("vV=").partition("+")[0]
    main, _, pre = v.partition("-")
    nums = [int(x) if x.isdigit() else 0 for x in main.split(".")]
    nums += [0] * (3 - len(nums))
    marks = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return tuple(nums), not pre, marks


def maven_parts(v: str) -> list:
    """Nested lists, as Maven's own ComparableVersion builds them."""
    v = v.strip().lower()
    root: list = []
    stack, now = [root], root
    i, start, digit = 0, 0, False

    def put(text: str, before_digit: bool = False) -> None:
        now.append(int(text) if text.isdigit() else SHORT.get(text, text) if before_digit else text)

    def trim(items: list) -> None:
        for j in range(len(items) - 1, -1, -1):
            x = items[j]
            if x == 0 or x == [] or (isinstance(x, str) and MAVEN.get(x) == 0):
                del items[j]
            elif not isinstance(x, list):
                break

    def nest() -> None:
        nonlocal now
        fresh: list = []
        now.append(fresh)
        now = fresh
        stack.append(fresh)

    while i < len(v):
        c = v[i]
        if c in ".-_":
            now.append(0) if i == start else put(v[start:i])
            start = i + 1
            if c != "." or v[i + 1:i + 2].isalpha():
                nest()
        elif c.isdigit():
            if not digit and i > start:
                put(v[start:i], True)
                start = i
                nest()
            digit = True
        else:
            if digit and i > start:
                put(v[start:i])
                start = i
                nest()
            digit = False
        i += 1
    if len(v) > start:
        put(v[start:])
    for items in reversed(stack):
        trim(items)
    return root


def maven_cmp(a, b) -> int:
    def word(x: str) -> tuple:
        return (MAVEN[x], "") if x in MAVEN else (2, x)

    def sign(x, y) -> int:
        return (x > y) - (x < y)
    if a is None and b is None:
        return 0
    if a is None:
        return -maven_cmp(b, None)
    if isinstance(a, int):
        return (1 if a else 0) if b is None else sign(a, b) if isinstance(b, int) else 1
    if isinstance(a, str):
        return sign(word(a), (0, "")) if b is None else sign(word(a), word(b)) if isinstance(b, str) else -1
    if b is None:
        return next((c for x in a if (c := maven_cmp(x, None))), 0)
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    return next((c for x, y in zip_longest(a, b) if (c := maven_cmp(x, y))), 0)


MAVEN_KEY = cmp_to_key(maven_cmp)


def composer(v: str) -> tuple:
    v = re.sub(r"^v", "", v.strip().lower()).partition("+")[0]
    m = re.match(r"(\d+(?:\.\d+)*)(?:[._-]?([a-z]+)[.-]?(\d+)?)?", v)
    if not m:
        return ((-1,), 0, 0)
    nums = [int(x) for x in m[1].split(".")]
    return tuple(nums + [0] * (4 - len(nums))), COMPOSER.get(m[2] or "", 4), int(m[3] or 0)


def order(world: str, version: str):
    """Something that sorts versions of one world. None when there is no version to read."""
    if not re.search(r"\d", version or ""):
        return None
    if world == "Maven":
        return MAVEN_KEY(maven_parts(version))
    return composer(version) if world in ("Packagist", "PyPI") else semver(version)


def inside(world: str, version: str, events: list[dict]) -> bool | None:
    """Is a version in an OSV range? None when it cannot be told."""
    here = order(world, version)
    if here is None:
        return None
    first = order(world, "0")
    marks = []
    for e in events:
        (kind, at), = e.items()
        if kind in ("introduced", "fixed", "last_affected"):
            marks.append((None if at == "0" else order(world, at) or first, kind))
    bad = False
    for at, kind in sorted(marks, key=cmp_to_key(lambda a, b: 0 if a[0] is None and b[0] is None else -1 if a[0] is None else 1 if b[0] is None else -1 if a[0] < b[0] else 1 if b[0] < a[0] else 0)):
        if at is not None and (here < at or kind == "last_affected" and not at < here):
            break
        bad = kind == "introduced"
    return bad
