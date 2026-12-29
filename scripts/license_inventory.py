"""Offline license drift gate. Python 3.11+. Network only on explicit refresh."""
import argparse
import hashlib
import io
import json
import re
import subprocess
import tarfile
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

DB = Path("compliance")
LEDGER = DB / "licenses.tsv"
SEAL = DB / "inputs.json"
VENDOR = ("chain/vendor/", "fl/flchain_fl/_substrate/")
SIMPLE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
MARKER = re.compile(r"(?im)^\s*(?:[#/*;! -]+)?(?:copyright\b|SPDX-License-Identifier:|licensed under |adapted from |ported from |permission is hereby granted|modified by Syngrad)")
EXT = {".py", ".rs", ".js", ".ts", ".go", ".c", ".cpp", ".h", ".sh", ".lean", ".proto", ".ps1", ".cu", ".java", ".css"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def classify(value):
    # Only simple permissive declarations and unambiguous alternatives.
    parts = re.split(r'\s+OR\s+|\s*/\s*', value)
    if all(p in SIMPLE for p in parts):
        return "standard"
    if value == "UNKNOWN":
        return "unknown"
    return "review"


def packages(files):
    rows = defaultdict(set)
    checksums = {}
    for p in files:
        if p.name in {"Cargo.lock", "uv.lock"}:
            for a in tomllib.loads(p.read_text())["package"]:
                src = a.get("source")
                if p.name == "Cargo.lock":
                    if not src:
                        continue
                    require(src == "registry+https://github.com/rust-lang/crates.io-index", f"Review Cargo source {src}")
                    key = ("cargo", a["name"], a["version"])
                    checksums[key] = a["checksum"]
                else:
                    if src == {"editable": "."} and a["name"] == "flchain-fl":
                        continue
                    require(src == {"registry": "https://pypi.org/simple"}, f"Review uv source {src}")
                    key = ("pypi", a["name"], a["version"])
                rows[key].add(str(p))
        elif p.suffix == ".lock":
            for line in p.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or re.fullmatch(r"--hash=sha256:[0-9a-f]{64}\s*\\?", line):
                    continue
                m = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)(?:\s+--hash=sha256:[a-f0-9]{64})*\s*\\?", line)
                require(m, f"Unrecognized pin in {p}: {line[:60]}")
                name = re.sub("[-_.]+", "-", m[1].lower())
                rows["pypi", name, m[2]].add(str(p))
        elif p.name == "Cargo.toml" and str(p).startswith("chain/vendor/"):
            a = tomllib.loads(p.read_text())["package"]
            rows["vendored", a["name"], a["version"]].add(str(p))
    rows["vendored", "substrate-interface", "1.8.1"].add("fl/flchain_fl/_substrate/README.md")
    return rows, checksums


def get(url):
    with urlopen(url, timeout=45) as resp:
        raw = resp.read(40_000_001)
    require(len(raw) <= 40_000_000, "Registry result too large")
    return raw


def declaration(info):
    return " ".join((info.get("license_expression") or info.get("license")
                     or " | ".join(x for x in info.get("classifiers", []) if x.startswith("License ::"))
                     or "UNKNOWN").split())[:140]


def lookup(key, checksums):
    eco, name, version = key
    require(re.fullmatch(r"[\w.+!-]+", name) and re.fullmatch(r"[\w.+!-]+", version), "Invalid registry coordinate")
    if eco == "cargo":
        raw = get(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
        require(sha(raw) == checksums[key], f"Crate checksum mismatch: {name}")
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            f = tar.extractfile(f"{name}-{version}/Cargo.toml")
            return tomllib.loads(f.read().decode())["package"].get("license") or "UNKNOWN"
    if eco == "vendored":
        if name == "substrate-interface":
            return "Apache-2.0"
        return tomllib.loads(Path(f"chain/vendor/{name}/Cargo.toml").read_text())["package"]["license"]
    if "+" in version:
        return "UNKNOWN"  # Local wheel builds need separate artifact review
    return declaration(json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))["info"])


def read_ledger():
    data = {}
    for line in LEDGER.read_text().splitlines():
        e, name, v, value = line.split("\t")
        key = e, name, v
        require(key not in data and value.strip(), f"Invalid or duplicate row {key}")
        data[key] = value
    return data


def inputs(files):
    result = {}
    for p in files:
        s = p.as_posix()
        if p.is_symlink():
            raise ValueError(f"Review symlink {s}")
        if (s.startswith(VENDOR) or p.name in {"pyproject.toml", "Cargo.toml", "lakefile.toml",
                "package.json", "package-lock.json", "go.mod", "go.sum", "requirements.txt"}
                or p.name.upper().startswith(("LICENSE", "NOTICE", "COPYING"))
                or p.suffix in {".lock", ".in", ".whl", ".zip", ".gz", ".so", ".wasm", ".dll"}
                or s in {"compliance/evidence.tsv", "compliance/review.tsv", "compliance/history.tar.gz", str(LEDGER), "THIRD_PARTY_NOTICES.md", "compliance/vendor-notices.txt"}):
            result[s] = sha(p.read_bytes().replace(b"\r\n", b"\n") if p.suffix not in
                            {".gz", ".whl", ".zip", ".so", ".wasm", ".dll"} else p.read_bytes())
        elif (p.suffix in EXT or p.name.startswith("Dockerfile")):
            markers = [line.strip() for line in p.read_text(encoding="utf8").splitlines() if MARKER.match(line)]
            if markers:
                result[s] = sha("\n".join(markers).encode())
    return result


def compare(expected, actual):
    changes = [str(k) for k in set(expected) | set(actual) if expected.get(k) != actual.get(k)]
    require(not changes, "License review required for: " + ", ".join(sorted(changes)[:30]))


def build_inputs(files):
    """Pointers for manual review of tooling outside registry locks."""
    refs = []
    for p in files:
        if str(p).startswith(".github/workflows/"):
            pattern = r"^\s*(?:-\s*)?uses:\s*([^\s#]+)"
        elif p.name.startswith("Dockerfile"):
            pattern = r"^FROM\s+(\S+)"
        else:
            continue
        for ref in re.findall(pattern, p.read_text(), re.M):
            refs.append(f"{p}\t{ref}")
    return "\n".join(sorted(set(refs))) + "\n"


def check_review(data):
    """A refresh cannot approve a new exception or change its declaration."""
    queue = {}
    decisions = {}
    for row in (DB / "review.tsv").read_text().splitlines():
        e, n, v, value, disposition = row.split("\t")
        key = e, n, v
        require(disposition.startswith(("pending:", "reviewed:")) and len(disposition.split(":", 1)[1]) >= 8,
                f"Explain disposition for {key}")
        require(key not in queue, f"Duplicate review {key}")
        queue[key] = value
        decisions[key] = disposition
    compare({k: v for k, v in data.items() if classify(v) != "standard"}, queue)

    return decisions


def check_evidence(decisions, checksums):
    seen = set()
    policy = Path("docs/DEPENDENCY_DECISIONS.md").read_text()
    for row in (DB / "evidence.tsv").read_text().splitlines():
        e, n, v, digest, url, kind, location, terms, rule = row.split("\t")
        key = e, n, v
        require(key in decisions and key not in seen, f"Unexpected evidence: {key}")
        seen.add(key)
        require(re.fullmatch("[a-f0-9]{64}", digest) and location and terms, f"Incomplete evidence: {key}")
        require(url.startswith(("https://static.crates.io/", "https://files.pythonhosted.org/",
                                "https://download-r2.pytorch.org/", "https://download.pytorch.org/")),
                f"Review evidence origin: {key}")
        if e == "cargo":
            require(digest == checksums[key], f"Crate evidence mismatch: {key}")
        if e == "vendored":
            require(digest in Path("chain/vendor/README.md").read_text(), f"Vendor hash mismatch: {key}")
        if e in {"cargo", "vendored"}:
            require(url == f"https://static.crates.io/crates/{n}/{n}-{v}.crate" and kind == "Cargo.toml",
                    f"Wrong source archive: {key}")
        require(f"### {rule}\n" in policy, f"Missing policy: {key}")
        state = "pending" if rule == "unresolved" else "reviewed"
        require(decisions[key] == f"{state}:docs/DEPENDENCY_DECISIONS.md#{rule}",
                f"Evidence disposition mismatch: {key}")
        require((terms == "UNKNOWN") == (state == "pending"), f"Invalid decision: {key}")
    require(seen == set(decisions), f"Missing evidence: {set(decisions) - seen}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="fetch declarations for new pins and propose a new baseline")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    files = [Path(s) for s in subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0") if s]
    rows, checksums = packages(files)
    data = read_ledger()
    if args.refresh:
        for k in sorted(rows):
            if k not in data or k[0] == "vendored":
                data[k] = lookup(k, checksums)
        LEDGER.write_text("".join("\t".join((*k, data[k])) + "\n" for k in sorted(rows)))
        data = read_ledger()
    compare(dict.fromkeys(rows, True), dict.fromkeys(data, True))
    for p in ("fl/LICENSE", "privacy/python/LICENSE"):
        require(Path(p).read_text() == Path("LICENSE").read_text(), f"License mismatch: {p}")
    require(tomllib.loads(Path("chain/node/Cargo.toml").read_text())["package"]["license"] == "GPL-3.0-or-later", "Node license changed")
    refs = DB / "build-inputs.tsv"
    if args.refresh:
        refs.write_text(build_inputs(files))
    require(refs.read_text() == build_inputs(files), "Review workflow actions and image sources")
    decisions = check_review(data)
    check_evidence(decisions, checksums)
    actual = inputs(files)
    if args.refresh:
        SEAL.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")
        print("Review the diff and document all nonstandard licenses before committing.")
    compare(json.loads(SEAL.read_text()), actual)
    counts = Counter(classify(v) for v in data.values())
    print(f"{len(files)} tracked paths, {len(actual)} protected inputs, {len(data)} coordinates: {dict(counts)}")
    print("Inventory consistent. Unresolved items remain subject to release review.")
    print("Intake decisions:", dict(Counter(v.split(":")[0] for v in decisions.values())))
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        components, review = [], []
        for (e, n, v), license_text in sorted(data.items()):
            state = classify(license_text)
            where = ", ".join(sorted(rows[e, n, v]))
            url = f"pkg:{e if e != 'vendored' else 'generic'}/{n}@{quote(v, safe='')}"
            components.append({"type": "library", "name": n, "version": v, "purl": url, "bom-ref": url,
                               "licenses": [{"license": {"name": license_text}}],
                               "properties": [{"name": "syngrad:inputs", "value": where},
                                              {"name": "syngrad:triage", "value": state}]})
            if state != "standard":
                review.append("\t".join((state, e, n, v, license_text, where, decisions[e, n, v])))
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
        (args.output / "locks.cdx.json").write_text(json.dumps(bom, indent=2) + "\n")
        (args.output / "evidence.tsv").write_bytes((DB / "evidence.tsv").read_bytes())
        (args.output / "review.tsv").write_text("\n".join(review) + "\n")


if __name__ == "__main__":
    main()
