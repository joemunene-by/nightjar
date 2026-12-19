#!/usr/bin/env python3
"""Builds one release archive, with the licence notices of everything compiled into it.

tools/release_archive.py --platform linux-x86_64 --target x86_64-unknown-linux-musl \
    --console console/dist --manifest Cargo.toml --out dist BINARY...
"""
import argparse, io, json, subprocess, sys, tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTICE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")


def crates(manifest, target):
    """Third-party crates linked into the binaries: normal dependencies only, for one target."""
    cmd = ["cargo", "metadata", "--format-version=1", "--locked", "--manifest-path", manifest]
    if target:
        cmd += ["--filter-platform", target]
    meta = json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo, seen = list(meta["workspace_members"]), set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    for p in (packages[i] for i in seen):
        if p["source"]:
            yield p["name"], p["version"], p["license"] or "see below", p["repository"] or "", Path(p["manifest_path"]).parent


def npm(console):
    modules = console.parent / "node_modules"
    for name in json.loads((console.parent / "package.json").read_text())["dependencies"]:
        p = json.loads((modules / name / "package.json").read_text())
        yield name, p["version"], p["license"], f"https://www.npmjs.com/package/{name}", modules / name


def notices(entries):
    texts = {}
    lines = ["Nightjar is licensed under Apache-2.0 (see LICENSE). It includes the software below.", ""]
    for name, version, licence, url, folder in sorted(set(entries)):
        lines.append(f"{name} {version}  {licence}  {url}".rstrip())
        for f in sorted(folder.iterdir()):
            if f.is_file() and f.name.upper().startswith(NOTICE_NAMES):
                texts.setdefault(f.read_text(errors="replace").strip(), []).append(f"{name} {version}")
    lines.append("The Rust standard library  MIT OR Apache-2.0  https://github.com/rust-lang/rust")
    for text, users in sorted(texts.items(), key=lambda t: t[1]):
        lines += ["", "=" * 78, ", ".join(users), "=" * 78, "", text]
    return "\n".join(lines) + "\n"


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--platform", required=True)
    a.add_argument("--target")
    a.add_argument("--console", required=True, type=Path)
    a.add_argument("--manifest", action="append", required=True)
    a.add_argument("--out", required=True, type=Path)
    a.add_argument("binaries", nargs="+", type=Path)
    a = a.parse_args()
    version = next(l.split('"')[1] for l in (ROOT / "Cargo.toml").read_text().splitlines() if l.startswith("version"))
    for other in ("crates/agent-linux/Cargo.toml", "crates/agent-linux-ebpf/Cargo.toml", "console/package.json"):
        if version not in (ROOT / other).read_text().split("dependencies")[0]:
            sys.exit(f"{other} is not at version {version}")
    console = a.console.resolve()
    if not (console / "index.html").is_file():
        sys.exit(f"no built console at {console}")
    entries = list(npm(console))
    for m in a.manifest:
        entries += crates(m, None if "ebpf" in m else a.target)

    top = f"nightjar-{version}-{a.platform}"
    mtime = int(subprocess.run(["git", "log", "-1", "--format=%ct"], check=True, capture_output=True, text=True, cwd=ROOT).stdout)
    system = "macos" if a.platform.startswith("macos") else "linux"
    files = [(b.name, b, 0o755) for b in a.binaries]
    files += [(n, ROOT / n, 0o644) for n in ("LICENSE", "README.md", "SECURITY.md", "CHANGELOG.md", "docs/install.md", "docs/linux.md", "docs/rules.md")]
    for folder, base in (("rules", ROOT / "rules"), ("console/dist", console), ("packaging/server", ROOT / "packaging/server"), (f"packaging/{system}", ROOT / f"packaging/{system}")):
        for f in base.rglob("*"):
            if f.is_file() and f.name not in (".DS_Store", ".gitignore", "server.env") and not f.name.startswith("Dockerfile") and f.name != "docker-compose.yml":
                files.append((f"{folder}/{f.relative_to(base)}", f, 0o755 if f.stat().st_mode & 0o100 else 0o644))

    a.out.mkdir(parents=True, exist_ok=True)
    out = a.out / f"{top}.tar.gz"
    with tarfile.open(out, "w:gz", compresslevel=9) as tar:
        def add(name, data, mode):
            t = tarfile.TarInfo(f"{top}/{name}")
            t.size, t.mode, t.mtime, t.uname, t.gname = len(data), mode, mtime, "root", "root"
            tar.addfile(t, io.BytesIO(data))
        for name, path, mode in sorted(files):
            add(name, path.read_bytes(), mode)
        add("THIRD_PARTY_LICENSES.txt", notices(entries).encode(), 0o644)
    print(f"{out} ({out.stat().st_size / 1e6:.1f} MB, {len(set(entries))} third-party packages)")


main()
