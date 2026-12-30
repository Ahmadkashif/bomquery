import gzip
import json
import socket
import sqlite3
from pathlib import Path

import pytest

from bomquery.ask import ask, from_advisory, from_words
from bomquery.cli import main
from bomquery.identity import from_cpe, from_purl, identify, same
from bomquery.index import build, gather
from bomquery.read import BadList, read
from bomquery.versions import inside, order

ROOT = Path(__file__).resolve().parent.parent
LISTS = ROOT / "examples/lists"


def bom(app="app", parts=(), needs=None, **more):
    d = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": app, "version": "1", "bom-ref": "root"}}, "components": list(parts), **more}
    if needs:
        d["dependencies"] = [{"ref": a, "dependsOn": b} for a, b in needs.items()]
    return d


def npm(name, version, **more):
    return {"type": "library", "name": name, "version": version, "purl": f"pkg:npm/{name}@{version}", "bom-ref": name, **more}


def put(folder, **lists):
    for name, d in lists.items():
        (folder / f"{name}.json").write_text(json.dumps(d))
    docs, bad = gather(folder)
    assert not bad
    return build(docs)


def verdicts(db, *words, **k):
    return {a.app: a for a in ask(db, [from_words(*words, **k)])}


# 1. Reading

def test_json_and_xml_give_the_same_parts():
    docs, bad = gather(LISTS)
    assert not bad and len(docs) == 9 and sum(n for _, n in docs) == 11
    a, b = read(LISTS / "dropwizard-1.3.15.json.gz"), read(LISTS / "dropwizard-1.3.15.xml.gz")
    assert [p.package for p in a.parts] == [p.package for p in b.parts] and a.edges == b.edges and len(a.parts) == 167


def test_broken_files_are_reported_and_the_rest_still_load(tmp_path):
    (tmp_path / "ok.json").write_text(json.dumps(bom(parts=[npm("a", "1.0.0")])))
    for name, text in {"cut.json": '{"bomFormat": "Cyc', "other.json": '{"spdxVersion": "SPDX-2.3"}', "list.json": "[1]", "page.xml": "<html/>", "cut.xml": "<bom",
                       "bomb.xml": '<!DOCTYPE x [<!ENTITY a "aa">]><bom xmlns="http://cyclonedx.org/schema/bom/1.4">&a;</bom>'}.items():
        (tmp_path / name).write_text(text)
    (tmp_path / "cut.json.gz").write_bytes(gzip.compress(b"{}" * 500)[:20])
    docs, bad = gather(tmp_path)
    assert len(docs) == 1 and len(bad) == 7


def test_odd_values_do_not_crash(tmp_path):
    d = bom(parts=[{"name": None}, "text", {"name": "x", "version": 3, "components": [npm("inner", "2.0.0")]}], dependencies=[None, {"ref": "a", "dependsOn": [None, "b"]}])
    (tmp_path / "a.json").write_text(json.dumps(d))
    assert [p.package.name for p in read(tmp_path / "a.json").parts] == ["x", "inner"]
    (tmp_path / "deep.json").write_text("[" * 100_000)
    with pytest.raises(BadList):
        read(tmp_path / "deep.json")


# 2. Who, which version, and by what way

def test_finds_every_app_with_the_way_in(tmp_path):
    db = put(tmp_path, one=bom("one", [npm("a", "1.0.0"), npm("b", "1.0.0"), npm("bad", "1.2.0")], {"root": ["a"], "a": ["b"], "b": ["bad", "a"], "bad": []}),
             two=bom("two", [npm("bad", "1.3.0")], {"root": ["bad"], "bad": []}), three=bom("three", [npm("badge", "1.0.0")], {"root": ["badge"]}))
    got = verdicts(db, "npm:bad", below="1.3.0")
    assert {k: v.verdict for k, v in got.items()} == {"one": "exposed", "two": "not exposed", "three": "cannot tell"}
    assert got["one"].hits[0].path == ["a", "b", "bad"] and got["two"].hits[0].version == "1.3.0"


def test_one_advisory_can_name_several_packages():
    d = json.loads((ROOT / "examples/advisories/GHSA-qppj-fm5r-hxr3.json").read_text())
    docs, _ = gather(LISTS)
    got = [a for a in ask(build(docs), from_advisory(d)) if a.verdict == "exposed"]
    assert len(got) == 4 and {h.name.partition(":")[0].partition("/")[0] for a in got for h in a.hits} >= {"golang.org", "org.eclipse.jetty.http2", "org.apache.tomcat.embed"}


# 3. Version order

MAVEN = """1 < 1.1|1-snapshot < 1|1 < 1-sp|1-foo2 < 1-foo10|1.foo = 1-foo|1-foo < 1-1|1-1 < 1.1|1.ga = 1-ga|1-ga = 1-0|1-0 = 1_0|1_0 = 1.0|1.0 = 1|1-sp > 1-ga|1-sp.1 > 1-ga.1|1-sp-1 < 1-ga-1|1-a1 = 1-alpha-1
1.0-alpha1 = 1.0-ALPHA1|1.7 > 1.K|5.zebra > 5.aardvark|4.1.0.RELEASE = 4.1|1.0.0.RC1 < 1.0.0.Final|2.9.10 < 2.9.10.7|9.4.18.v20190429 < 9.4.27.v20200227""".replace("\n", "|").split("|")
OTHER = ["npm 1.0.0-alpha < 1.0.0-alpha.1", "npm 1.0.0-alpha.1 < 1.0.0-alpha.beta", "npm 1.0.0-beta.2 < 1.0.0-beta.11", "npm 1.0.0-rc.1 < 1.0.0", "npm 1.0.0+a = 1.0.0+b", "npm 1.9.0 < 1.10.0",
         "Go v1.2.3 = 1.2.3", "Go v0.0.0-20190308221718-c2843e01d9a2 < 0.0.0-20200622213623-75b288015ac9", "Go v1.2.3-0.20200101000000-abcdefabcdef < v1.2.3",
         "Packagist v5.4.9 < 5.4.10", "Packagist 1.0.0-beta2 < 1.0.0-RC1", "Packagist 1.0.0-RC1 < 1.0.0", "Packagist 1.0 = 1.0.0.0", "Packagist 1.0.0 < 1.0.0-p1"]


@pytest.mark.parametrize("line", [f"Maven {x}" for x in MAVEN] + OTHER)
def test_version_order(line):
    world, a, sign, b = line.split()
    x, y = order(world, a), order(world, b)
    assert ("<" if x < y else ">" if y < x else "=") == sign


def test_ranges():
    events = [{"introduced": "2.0.0"}, {"fixed": "2.3.1"}, {"introduced": "0"}, {"last_affected": "1.4.0"}]
    want = {"0.1.0": True, "1.4.0": True, "1.4.1": False, "2.0.0-rc.1": False, "2.0.0": True, "2.3.1-beta": True, "2.3.1": False, "": None, "latest": None}
    assert {v: inside("npm", v, events) for v in want} == want
    assert inside("npm", "0.0.0-alpha", [{"introduced": "0"}, {"fixed": "1.0.0"}])


# 4. Identity without an identifier

def test_package_urls():
    assert from_purl("pkg:npm/%40babel/core@7.1.0").name == "@babel/core"
    p = from_purl("pkg:maven/org.apache/log4j-core@2.14.1?type=jar#x")
    assert (p.world, p.name, p.version) == ("Maven", "org.apache:log4j-core", "2.14.1")
    assert from_purl("pkg:npm/@babel/core").version == "" and from_purl("lodash@1") is None
    assert from_cpe("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*") == ("apache", "log4j", "2.14.1") and from_cpe("cpe:/a:apache:log4j") == ("apache", "log4j", "")


@pytest.mark.parametrize("said, version", [
    ({"group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1"}, "2.14.1"), ({"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, "2.14.1"),
    ({"name": "log4j-core-2.14.1.jar"}, "2.14.1"), ({"name": "lib/log4j-core-2.14.1.jar"}, "2.14.1"), ({"name": "org.apache.logging.log4j:log4j-core@2.14.1"}, "2.14.1"), ({"name": "log4j-core"}, "")])
def test_other_ways_to_write_one_name(said, version):
    p = identify(**said)
    assert same(p, "Maven", "org.apache.logging.log4j:log4j-core") == "likely" and p.version == version and not p.sure


def test_lookalikes_do_not_match():
    log4j = ("Maven", "org.apache.logging.log4j:log4j-core")
    assert not same(identify(name="log4j-core-extra-1.0.jar"), *log4j)
    assert not same(identify(group="com.other", name="log4j-core", version="2.14.1"), *log4j)
    assert not same(identify(name="log4j-core", version="1", purl="pkg:npm/log4j-core@1"), *log4j)


def test_a_match_by_name_is_only_likely(tmp_path):
    db = put(tmp_path, a=bom("a", [{"name": "bad", "version": "1.0.0"}, npm("x", "1.0.0")], {"root": ["x"], "x": ["y"]}))
    got = verdicts(db, "npm:bad", below="2.0.0")["a"]
    assert got.verdict == "likely" and "no package identifier" in got.why


# 5. Cannot tell

def test_says_when_it_cannot_tell(tmp_path):
    db = put(tmp_path, empty=bom("empty"), vague=bom("vague", [{"name": "thing"}, {"name": "other"}]), noversion=bom("noversion", [npm("x", "1.0.0"), {"name": "bad", "purl": "pkg:npm/bad"}]),
             shallow=bom("shallow", [npm("x", "1.0.0"), npm("y", "1.0.0")], {"root": ["x", "y"]}), deep=bom("deep", [npm("x", "1.0.0"), npm("y", "1.0.0")], {"root": ["x"], "x": ["y"]}),
             flat=bom("flat", [npm("x", "1.0.0")]))
    got = verdicts(db, "npm:bad", below="2.0.0")
    assert {k: v.verdict for k, v in got.items()} == {"empty": "cannot tell", "vague": "cannot tell", "noversion": "cannot tell", "shallow": "cannot tell", "deep": "not exposed", "flat": "not exposed"}
    assert "first level" in got["shallow"].why and "depth cannot be checked" in got["flat"].why


# Command line

def test_load_then_ask(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["load", str(LISTS)]) == 0
    assert main(["ask", "npm:lodash", "--below", "4.17.12"]) == 1
    assert "2 exposed, 7 not exposed" in capsys.readouterr().out
    assert main(["ask", "npm:lodash", "--below", "0.0.1"]) == 0
    capsys.readouterr()
    assert main(["ask", "pkg:npm/lodash@4.17.19", "--json"]) == 1
    assert sum(a["verdict"] == "exposed" for a in json.loads(capsys.readouterr().out)) == 2


def test_bad_input_is_explained(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "note.txt").write_text("my notes")
    (tmp_path / "adv.json").write_text('{"id": "x"}')
    (tmp_path / "empty").mkdir()
    for args in (["ask", "npm:lodash"], ["ask", "lodash", "--in", str(LISTS)], ["ask"], ["ask", "npm:a", "--below", "new", "--in", str(LISTS)], ["ask", "npm:a", "--in", "note.txt"],
                 ["ask", "--advisory", "adv.json", "--in", str(LISTS)], ["load", "empty"], ["load", "nowhere"], ["load", str(LISTS), "--index", "note.txt"]):
        assert main(args) == 2, args
        assert "bomquery: " in capsys.readouterr().err
    assert (tmp_path / "note.txt").read_text() == "my notes"


def test_load_replaces_only_its_own_index(tmp_path, capsys):
    mine, other = tmp_path / "bom.index", tmp_path / "shop.db"
    db = sqlite3.connect(other)
    db.executescript("CREATE TABLE orders (id); INSERT INTO orders VALUES (1);")
    db.close()
    before = other.read_bytes()
    assert main(["load", str(LISTS), "--index", str(other)]) == 2 and other.read_bytes() == before
    assert main(["load", str(LISTS), "--index", str(mine)]) == 0 and main(["load", str(LISTS), "--index", str(mine)]) == 0


def test_demo_offline(monkeypatch, capsys):
    def no(*a, **k):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", no)
    assert main(["demo"]) == 0
    html = (ROOT / "demo/index.html").read_text()
    assert "http" not in html.replace("jetty.http2", "").replace("http2-", "").replace("dropwizard-http2", "") and "<script" not in html


def test_text_from_a_list_is_escaped(tmp_path):
    from bomquery.page import question
    d = {"summary": "x", "aliases": ["CVE"], "database_specific": {"severity": "HIGH"}}
    assert "<img" not in question(d, ask(put(tmp_path, a=bom("<img src=x>", [npm("bad", "1.0.0")])), [from_words("npm:bad")]))


# 6. The published comparison

def test_study():
    d = json.loads((ROOT / "study/test.json").read_text())
    assert d["lists"] == 9 and d["exposed_by_osv"] > 1000 and {"bomquery", "numbers only", "text search"} == set(d["as written"])
