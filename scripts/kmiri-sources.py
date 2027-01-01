"""Stage a fresh Cookbook tree using only committed Redox fork sources."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def revision(repo):
    if not (repo / ".git").exists():
        raise SystemExit(f"missing local repository: {repo}")
    return git(repo, "rev-parse", "HEAD")


def export(repo, sha, dest):
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile() as f:
        subprocess.run(["git", "-C", repo, "archive", sha], stdout=f, check=True)
        f.seek(0)
        with tarfile.open(fileobj=f) as tree:
            tree.extractall(dest, filter="data")


def stage(root, out):
    repos = {"kernel": root, **{n: root / n for n in ("redox-os", "relibc", "redoxfs")}}
    for name in ("dlmalloc-rs", "openlibm"):
        repos["relibc/" + name] = root / "relibc" / name
    records = {}
    for name, repo in repos.items():
        sha = revision(repo)
        if name != "kernel":
            if git(root / Path(name).parent, "rev-parse", "HEAD:" + repo.name) != sha:
                raise SystemExit(f"unmatched gitlink: {name}")
        records[name] = dict(repo=str(repo), commit=sha,
                             dirty=bool(git(repo, "status", "--porcelain", "--ignore-submodules=dirty")))
    out.mkdir(parents=True, exist_ok=False)
    for name, record in records.items():
        dest = out / name
        export(repos[name], record["commit"], dest)
        if name == "kernel":
            for child in ("redox-os", "redoxfs", "relibc"):
                (dest / child).rmdir()
        if name in ("kernel", "redoxfs", "relibc"):
            record["lock_sha256"] = hashlib.sha256((dest / "Cargo.lock").read_bytes()).hexdigest()
    for name in ("kernel", "redoxfs", "relibc"):
        recipe = out / "redox-os/recipes/core" / name / "recipe.toml"
        contents = recipe.read_text()
        url = tomllib.loads(contents)["source"]["git"]
        local = str(out / name)
        contents = contents.replace(f'git = "{url}"', "path = " + json.dumps(local, ensure_ascii=False))
        if tomllib.loads(contents)["source"] != {"path": local}:
            raise SystemExit(f"unexpected source in {recipe}")
        recipe.write_text(contents)
        records[name]["recipe"] = str(recipe)
    (out / "sources.json").write_text(json.dumps(records, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    stage(args.root.resolve(), args.out.resolve())
