"""Run one Rust equivalent from the Redox auto-test package list."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

repo = Path(__file__).resolve().parents[1]
kernel = repo.parent
acid = "7bac8bcf0f4022f5de4b9ab0cd6dcd306d464f2e"
sortix = "a9a7b87cc1f3b24e4f42c724ee1bb7f686157134"
cases = {
    "acid/efault": (acid, "src/memory.rs", "write fd 1, 0xdeadbeef, 0xfeedface", "EFAULT"),
    "relibc/fcntl/create": (None, "tests/fcntl/create.c", "creat create.out with mode 0755", "write and read back 13 bytes"),
    "relibc/unistd/dup": (None, "tests/unistd/dup.c", "duplicate reader and redirect fd 1", "shared offset and redirected bytes survive close"),
    "relibc/unistd/fsync": (None, "tests/unistd/fsync.c", "open existing file read-write", "fsync returns 0 and contents survive reopen"),
    "relibc/unistd/ftruncate": (None, "tests/unistd/ftruncate.c", "extend ftruncate.out to 100 bytes", "100 zero bytes, EOF and read-only EBADF"),
    "relibc/unistd/pipe": (None, "tests/unistd/pipe.c", "inherited pipe endpoints, 12 bytes, EOF", "pipe.stdout"),
    "relibc/unistd/write": (None, "tests/unistd/write.c", "fd 1, 13 bytes", "write.stdout"),
    "relibc/time/gettimeofday": (None, "tests/time/gettimeofday.c", "CLOCK_REALTIME", "valid usec"),
    "relibc/sys_mman/mmap": (None, "tests/sys_mman/mmap.c", "one and four pages", "hole and intact neighbors"),
    "os-test/basic/time/clock_gettime": (sortix, "basic/time/clock_gettime.c", "CLOCK_MONOTONIC", "valid sec and nsec"),
}


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=cases)
    parser.add_argument("output", type=Path, help="new result directory")
    parser.add_argument("--skip", metavar="REASON", help="record an explicit skip without executing")
    parser.add_argument("--timeout", type=int, default=900, help="seconds including compilation")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("timeout must be positive")
    cfg = tomllib.loads((repo / "config/auto-test.toml").read_text())
    lines = next(f["data"].splitlines() for f in cfg["files"] if f["path"] == "/usr/lib/run_tests.ion")
    package = args.case.split("/")[0]
    runner = {"acid": "acid-runner", "relibc": "bash /usr/share/relibc-tests/run.sh", "os-test": "os-test-runner"}[package]
    recipes = "relibc-tests" if package == "relibc" else package
    revision, source, inputs, expected = cases[args.case]
    live = args.case in ("relibc/fcntl/create", "relibc/unistd/dup", "relibc/unistd/fsync", "relibc/unistd/ftruncate")
    args.output.mkdir(parents=True, exist_ok=False)
    log = args.output.resolve() / "console.log"
    record = dict(case=args.case, mode="Rust equivalent", seed=0, source=source,
                  revision=revision or git(kernel / "relibc", "rev-parse", "HEAD"),
                  recipes=[f"recipes/tests/{recipes}{suffix}/recipe.toml" for suffix in ("", "-bins")],
                  runner=runner, line=lines.index(runner) + 1, requires="single BSP and live RedoxFS" if live else "single BSP and debug scheme",
                  inputs=inputs, expected=expected, log=str(log), status="not run")
    for name, path in [("kernel", kernel), ("redox-os", repo), ("relibc", kernel / "relibc"),
                       ("redoxfs", kernel / "redoxfs"), ("programs", kernel.parent)]:
        record[name] = dict(commit=git(path, "rev-parse", "HEAD"),
                            changes=git(path, "status", "--porcelain").splitlines())
    # Run exactly the script fingerprinted below. A boot can outlast edits to kmiri.sh.
    script = kernel / "kmiri.sh"
    runner_bytes = script.read_bytes()

    def digest(path):
        return hashlib.sha256(runner_bytes if path == script else path.read_bytes()).hexdigest()

    for path in [kernel / "kmiri.toml", kernel / "kmiri.sh", kernel.parent / "user-programs/redox/console.rs"]:
        record[path.name] = digest(path)
    programs = kernel.parent / "user-programs"
    config = kernel / "config.toml"
    inputs = [kernel / "kmiri.toml", kernel / "kmiri.sh", kernel / "Cargo.lock",
              kernel / "Cargo.toml", config if config.exists() else kernel / "config.toml.example",
              kernel / "relibc/src/platform/redox/calls.rs", Path(__file__).resolve(),
              repo / "config/auto-test.toml"]
    for crate in (programs / "redox", programs / "kmiri-user"):
        inputs.extend([crate / "Cargo.toml", *crate.glob("*.rs"), *(crate / "src").rglob("*.rs")])
    if live:
        service = kernel / "redoxfs/kmiri-service"
        inputs.extend([programs / "redox/live/Cargo.toml", kernel / "redoxfs/Cargo.lock",
                       service / "Cargo.toml", *service.glob("*.rs")])
    record["sha256"] = {str(path.relative_to(kernel.parent)): digest(path)
                        for path in sorted(inputs)}
    record["target"] = "x86_64-unknown-linux-gnu"
    record["features"] = ["kmiri", "redox-console/live"] if live else ["kmiri"]
    record["rustc"] = subprocess.check_output(["rustc", "-Vv"], cwd=kernel, text=True).strip()
    record["kmiri"] = git(kernel.parent / "kmiri", "rev-parse", "HEAD")
    record["timeout_seconds"] = args.timeout
    result = args.output / "result.json"

    def save():
        result.write_text(json.dumps(record, indent=2) + "\n")

    save()
    if args.skip:
        record.update(status="skipped", reason=args.skip)
        save()
        return 0
    if not all((repo / p).is_file() for p in record["recipes"]):
        record.update(status="unavailable", reason="missing source or binary recipe")
        save()
        return 2
    with log.open("wb") as out:
        code = subprocess.run(["timeout", "-k", "10", str(args.timeout), "bash", "-c",
                               runner_bytes, "./kmiri.sh", "program", args.case],
                              cwd=kernel, stdout=out, stderr=subprocess.STDOUT).returncode
    lines = log.read_bytes().splitlines(keepends=True)
    ok = code == 0 and lines.count(b"Redox program exit OK\n") == 1
    if expected in ("write.stdout", "pipe.stdout"):
        stdout = (kernel / "relibc/tests/expected/unistd" / expected).read_bytes()
        ok = ok and lines.count(stdout) == 2
    record.update(exit_code=code, status="passed" if ok else "failed",
                  timed_out=code == 124, actual=[x.decode().strip() for x in lines if x.startswith(b"Redox ")])
    save()
    print(record["status"], result)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
