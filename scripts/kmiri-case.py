"""Run one Redox test case driven by Redox/redox-os/tests/manifest.toml."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tomllib

repo = Path(__file__).resolve().parents[1]
kernel = repo.parent
manifest_path = repo / "tests" / "manifest.toml"
c2mir_bindings_path = kernel.parent / "user-programs" / "redox" / "c2mir" / "static_bindings.json"
THREAD_FORK = "relibc/pthread/thread_fork"


def load_manifest():
    data = tomllib.loads(manifest_path.read_text())
    return data, {c["id"]: c for c in data["cases"]}


manifest_data, manifest_cases = load_manifest()
acid = manifest_data["meta"]["acid_commit"]
sortix = manifest_data["meta"]["sortix_commit"]

# Derived compatibility tables populated dynamically from manifest.toml.
cases = {}
paths = {}
forbidden_paths = {}
operations = {}
secondary_operations = {}

for _cid, _entry in manifest_cases.items():
    if not _entry.get("runner_enabled"):
        continue
    _oracle = _entry.get("oracle", {})
    cases[_cid] = (
        _entry.get("revision"),
        _entry["source"],
        _oracle.get("inputs", ""),
        _oracle.get("expected", ""),
    )
    if _oracle.get("required_entries"):
        paths[_cid] = " ".join(_oracle["required_entries"])
    if _oracle.get("forbidden_entries"):
        forbidden_paths[_cid] = list(_oracle["forbidden_entries"])
    if "primary_syscall" in _oracle:
        operations[_cid] = (_oracle["primary_syscall"], _oracle.get("min_calls", 1))
    if "secondary_syscall" in _oracle:
        secondary_operations[_cid] = (
            _oracle["secondary_syscall"],
            _oracle.get("secondary_min_calls", 1),
        )


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args], text=True).strip()


def fork_transfer(body):
    """Only a fork child can supply this round's pipe payload."""
    def unique(pattern):
        values = re.findall(pattern, body, re.M)
        return values[0] if len(values) == 1 else None

    parent = unique(rb"^\[kmiri user\] flow (\d+): syscall 65533\(")
    pid = unique(rb"^Redox fork child runnable pid=([1-9]\d*)$")
    snapshot = unique(rb"^\[kmiri snapshot\] fork \d+ -> (\d+): [1-9]\d* frames, [1-9]\d* allocations$")
    if not parent or not pid or snapshot != pid or b"syscall 65534(" in body or b"starts, a child" in body:
        return False
    returns = re.findall(rb"^\[kmiri user\] flow (\d+): 65533 returned (-?\d+)$", body, re.M)
    if len(returns) != 2 or (parent, pid) not in returns:
        return False
    child, result = next((pair for pair in returns if pair[0] != parent), (None, None))
    if not child or result != b"0":
        return False
    # A stdout write from printf must not substitute for the child's pipe write.
    writer = unique(rb"^\[kmiri user\] flow (\d+): syscall 553648132\(0x4, 0x1700, 0xc,")
    if writer != child or b"Redox task " + pid + b" exited normally\n" not in body:
        return False
    if unique(rb"^\[kmiri user\] flow " + child + rb": 553648132 returned (-?\d+)$") != b"12":
        return False
    parent_reads = re.findall(rb"^\[kmiri user\] flow " + parent +
                              rb": 570425347 returned (-?\d+)$", body, re.M)
    return parent_reads[-2:] == [b"12", b"0"]


def worker_forks(body):
    """Each actual worker must fork three times and reap its own children."""
    workers = re.findall(rb"^Redox worker (\d+) in process (\d+)$", body, re.M)
    if len(workers) != 4 or len(set(t for t, _ in workers)) != 4 or len(set(p for _, p in workers)) != 1:
        return False
    pairs = re.findall(rb"^\[kmiri snapshot\] fork (\d+) -> (\d+):", body, re.M)
    if sorted(w for w, _ in pairs) != sorted([t for t, _ in workers] * 3):
        return False
    pids = sorted(p for _, p in pairs)
    if len(set(pids)) != 12:
        return False
    for pattern in (
        rb"^Redox child (\d+) exited status=0$",
        rb"^Redox waitpid reaped (\d+)$",
        rb"^\[kmiri user\] flow \d+: 65533 returned ([1-9]\d*)$",
        rb"^\[kmiri user\] flow \d+: 65531 returned ([1-9]\d*)$",
    ):
        if sorted(re.findall(pattern, body, re.M)) != pids:
            return False
    returns = re.findall(rb"^\[kmiri user\] flow (\d+): 65533 returned ([1-9]\d*)$", body, re.M)
    waits = re.findall(rb"^\[kmiri user\] flow (\d+): 65531 returned ([1-9]\d*)$", body, re.M)
    if sorted(returns) != sorted(waits) or len(set(f for f, _ in returns)) != 4:
        return False
    for flow in set(f for f, _ in returns):
        events = re.findall(rb"^\[kmiri user\] flow " + flow +
                            rb": (65533|65531|162) returned (-?\d+)$", body, re.M)
        expected = [(op, value) for f, pid in returns if f == flow
                    for op, value in ((b"65533", pid), (b"65531", pid), (b"162", b"0"))]
        if events != expected or len(events) != 9:
            return False
    child_flows = re.findall(rb"^\[kmiri user\] flow (\d+): 65533 returned 0$", body, re.M)
    exits = re.findall(rb"^\[kmiri user\] flow (\d+): syscall 65530\(0x0,", body, re.M)
    return (len(set(child_flows)) == len(child_flows) == 12 and sorted(child_flows) == sorted(exits)
            and body.count(b"[relibc] pthread::pthread_join\n") == 4
            and body.count(b"[relibc] unistd::usleep\n") == 12)


def worker_output(data):
    lines = data.splitlines()
    return (len(lines) == 13 and lines.count(b"joining threads") == 1
            and all([line for line in lines if line.startswith(f"thread {i} ".encode())]
                    == [f"thread {i} loop {j}".encode() for j in range(3)] for i in range(4)))


def operation_count(case, body, nr):
    # For raw addresses, match the return on the same user flow. A setup
    # write, another clock or a filetable capability dup is not the probe.
    probes = {
        "acid/efault": (b"0x1, 0xdeadbeef, 0xfeedface,", -14),
        "os-test/basic/time/clock_gettime": (b"0x4, 0x1700,", 0),
        "relibc/unistd/dup": (b"0x4, 0x1700, 0x0, 0x5,", 5),
    }
    if case in probes:
        args, result = probes[case]
        number = str(nr).encode()
        pattern = (rb"^\[kmiri user\] flow (\d+): syscall " + number + rb"\(" + re.escape(args)
                   + rb"[^\n]+\n\[kmiri user\] flow \1: " + number
                   + rb" returned " + str(result).encode() + rb"$")
        return len(re.findall(pattern, body, re.M))
    if case == THREAD_FORK:
        return body.count(b": syscall 65533(") if worker_forks(body) else 0
    calls = re.findall(rb"^\[kmiri user\] flow \d+: syscall (\d+)\(", body, re.M)
    if case in secondary_operations:
        sec_nr, sec_min = secondary_operations[case]
        if calls.count(str(sec_nr).encode()) < sec_min:
            return 0
    if case == "relibc/unistd/pipe":
        return int(fork_transfer(body))
    return calls.count(str(nr).encode())


def audit(case, data, stdout):
    prefix = b"[user-abi] " if case == "acid/efault" else b"[relibc] "
    entry_cfg = manifest_cases.get(case, {})
    oracle = entry_cfg.get("oracle", {})
    required = paths[case].split()
    forbidden = forbidden_paths.get(case, [])
    rounds = []
    for part in data.split(b"Redox frames after exit:")[:-1]:
        hits = re.findall(rb"^" + re.escape(prefix) + rb"(\w+::\w+)$", part, re.M)
        entries = [h.decode() for h in hits]
        missing = sorted(set(required) - set(entries))
        forbidden_hit = sorted(set(forbidden) & set(entries))
        # A synchronous debug write prints its bytes between entry and
        # return. Scheme replies on the server's fd 1 use a different buffer.
        writes = re.findall(rb"syscall 553648132\(0x1, 0x1700, [^\n]+\n"
                            rb"(.*?)\[kmiri user\] flow \d+: 553648132 returned (-?\d+)", part, re.S)
        captured = b"".join(b for b, n in writes if int(n) > 0 and b"[kmiri user]" not in b)
        stdout_mode = oracle.get("stdout_mode")
        output_ok = captured == stdout if stdout is not None else None
        if stdout_mode == "regex":
            output_ok = re.fullmatch(oracle["stdout_regex"].encode(), captured) is not None
        elif stdout_mode == "worker":
            output_ok = worker_output(captured)
        nr, minimum = operations[case]
        # Exclude initial capability setup and calls made before the first ABI hit.
        body = part.partition(prefix)[2]
        count = operation_count(case, body, nr)
        rounds.append(dict(entries=entries, missing=missing, forbidden_hit=forbidden_hit,
                           stdout_hex=captured.hex(), output_ok=output_ok,
                           syscall=nr, calls=count,
                           kernel=count >= minimum and b"Redox user syscalls OK" in body))
    return rounds, len(rounds) == 2 and all(
        not r["missing"] and not r["forbidden_hit"] and r["kernel"] and r["output_ok"] is not False
        for r in rounds
    )


def grade(case):
    entry = manifest_cases.get(case)
    if entry is None:
        return "pending"
    return entry.get("audit_level", "pending")


def print_shell_env(case):
    entry = manifest_cases.get(case)
    if not entry or not entry.get("runner_enabled"):
        print("MANIFEST_KNOWN=false")
        return 0
    live = bool(entry.get("live", False))
    req_orig = bool(entry.get("requires_original_libc", False))
    lib_fork = bool(entry.get("library_fork", False))
    # kmiri.sh counts scheme client processes (`Redox scheme client runnable`),
    # which is 1 iff live RedoxFS is active and 0 for fork/thread cases.
    scheme_clients = 1 if live else 0
    print("MANIFEST_KNOWN=true")
    print(f"MANIFEST_LIVE={'true' if live else 'false'}")
    print(f"MANIFEST_REQUIRES_ORIGINAL={'true' if req_orig else 'false'}")
    print(f"MANIFEST_LIBRARY_FORK={'true' if lib_fork else 'false'}")
    print(f"MANIFEST_SCHEME_CLIENTS={scheme_clients}")
    return 0


def load_static_symbol_check(case):
    if not c2mir_bindings_path.is_file():
        return None
    all_audits = json.loads(c2mir_bindings_path.read_text())
    return all_audits.get(case)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell-env", metavar="CASE",
                        help="print shell metadata variables for kmiri.sh and exit")
    parser.add_argument("case", nargs="?", choices=sorted(manifest_cases))
    parser.add_argument("output", nargs="?", type=Path, help="new result directory")
    parser.add_argument("--libc", choices=["original", "syscall"], default="syscall",
                        help="run the original library API (raw Redox ABI for ACID) or the syscall control")
    parser.add_argument("--skip", metavar="REASON", help="record an explicit skip without executing")
    parser.add_argument("--timeout", type=int, help="seconds including compilation")
    args = parser.parse_args()

    if args.shell_env is not None:
        return print_shell_env(args.shell_env)
    if not args.case or args.output is None:
        parser.error("case and output are required unless --shell-env is set")

    entry = manifest_cases[args.case]
    oracle = entry.get("oracle", {})
    original = args.libc == "original"
    suite = entry["suite"]
    package = (
        "relibc" if suite in ("relibc", "relibc-extra", "relibc-unit")
        else "acid" if suite in ("acid", "acid-bench")
        else suite
    )

    if entry.get("runner_enabled"):
        if entry.get("requires_original_libc") and not original:
            parser.error(f"{args.case} requires --libc original")
        if original and args.case not in paths:
            parser.error("no original libc path for this test")

    if args.timeout is None:
        args.timeout = oracle.get("timeout_seconds", 3600 if args.case == THREAD_FORK else 900)
    if args.timeout < 1:
        parser.error("timeout must be positive")

    cfg = tomllib.loads((repo / "config/auto-test.toml").read_text())
    auto_lines = next(f["data"].splitlines() for f in cfg["files"] if f["path"] == "/usr/lib/run_tests.ion")
    runner_map = {
        "acid": "acid-runner",
        "relibc": "bash /usr/share/relibc-tests/run.sh",
        "os-test": "os-test-runner",
    }
    runner_cmd = runner_map.get(package)
    recipes_name = "relibc-tests" if package == "relibc" else package
    live = bool(entry.get("live", False))
    translation = entry["translation"]
    mode_label = {
        "c2rust": "c2rust transpiled MIR",
        "handwritten-rust": "Rust equivalent",
        "none": "unported",
    }.get(translation, translation)

    args.output.mkdir(parents=True, exist_ok=False)
    log = args.output.resolve() / "console.log"
    record = dict(
        case=args.case,
        suite=suite,
        mode=mode_label,
        seed=0,
        source=entry["source"],
        source_language=entry["source_language"],
        translation=translation,
        profile=entry["profile"],
        evidence_state=entry["evidence_state"],
        revision=entry.get("revision") or git(kernel / ("redoxfs" if package == "redoxfs" else "relibc"), "rev-parse", "HEAD"),
        recipes=[f"recipes/tests/{recipes_name}{suffix}/recipe.toml" for suffix in ("", "-bins")] if runner_cmd else [],
        runner=runner_cmd,
        line=(auto_lines.index(runner_cmd) + 1) if runner_cmd else None,
        requires="single BSP and live RedoxFS" if live else "single BSP and debug scheme",
        inputs=oracle.get("inputs", ""),
        expected=oracle.get("expected", ""),
        log=str(log),
        libc_mode=args.libc,
        status="not run",
    )
    if "backend_notes" in entry:
        record["backend_notes"] = entry["backend_notes"]
    if "na_reason" in entry:
        record["na_reason"] = entry["na_reason"]
    if translation == "c2rust":
        record["static_symbol_check"] = load_static_symbol_check(args.case)

    for name, path in [("kernel", kernel), ("redox-os", repo), ("relibc", kernel / "relibc"),
                       ("redoxfs", kernel / "redoxfs"), ("programs", kernel.parent)]:
        record[name] = dict(commit=git(path, "rev-parse", "HEAD"),
                            changes=git(path, "status", "--porcelain").splitlines())

    result = args.output / "result.json"

    def save():
        result.write_text(json.dumps(record, indent=2) + "\n")

    if args.skip:
        record.update(status="skipped", reason=args.skip)
        save()
        print(record["status"], result)
        return 0

    if entry.get("audit_level") == "not-applicable":
        record.update(
            status="not-applicable",
            audit_level="not-applicable",
            actual_path="none",
            reason=entry.get("na_reason", "not applicable under KMiri"),
        )
        save()
        print(record["status"], result)
        return 0

    if not entry.get("runner_enabled"):
        record.update(
            status="skipped",
            actual_path="none",
            reason="not yet runner-enabled in manifest.toml",
        )
        save()
        print(record["status"], result)
        return 0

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
              manifest_path, repo / "config/auto-test.toml",
              kernel / "src/startup/memory/kmiri/user.rs",
              kernel / "src/allocator/linked_list.rs"]
    for crate in (programs / "redox", programs / "kmiri-user"):
        inputs.extend([crate / "Cargo.toml", *crate.glob("*.rs"), *(crate / "src").rglob("*.rs")])
    c2mir_dir = programs / "redox" / "c2mir"
    if c2mir_dir.is_dir():
        inputs.extend(p for p in c2mir_dir.iterdir() if p.is_file())
    if live:
        service = kernel / "redoxfs/kmiri-service"
        inputs.extend([programs / "redox/live/Cargo.toml", kernel / "redoxfs/Cargo.lock",
                       service / "Cargo.toml", *service.glob("*.rs")])
    stdout = None
    if original:
        libc = kernel / "relibc"
        inputs.extend([libc / "Cargo.toml", libc / "Cargo.lock"])
        if package == "relibc":
            inputs.append(libc / entry["source"])
        for crate in (libc / "redox-rt", libc / "generic-rt", libc / "redox-ioctl",
                      libc / "dlmalloc-rs", kernel / "syscall"):
            inputs.extend([crate / "Cargo.toml", *(crate / "src").rglob("*.rs")])
        inputs.extend((libc / "src").rglob("*.rs"))
        inputs.extend(p for p in (libc / "kmiri").iterdir() if p.is_file())
        stdout_mode = oracle.get("stdout_mode")
        if stdout_mode == "file":
            reference = libc / oracle["expected_stdout"]
            stdout = reference.read_bytes()
            inputs.append(reference)
        elif stdout_mode == "empty":
            stdout = b""
        elif stdout_mode == "mmap-puts":
            # No .stdout fixture. Match the literal lines in tests/sys_mman/mmap.c.
            messages = re.findall(rb'puts\("([^"]+)"\);', (libc / entry["source"]).read_bytes())
            if len(messages) != 8:
                raise ValueError("review mmap output after upstream puts changes")
            stdout = b"Page size: 4096\n" + b"".join(line + b"\n" for line in messages)
        record["required_entries"] = paths[args.case].split()
        if args.case in forbidden_paths:
            record["forbidden_entries"] = forbidden_paths[args.case]
    record["sha256"] = {str(path.relative_to(kernel.parent)): digest(path)
                        for path in sorted(set(inputs))}
    record["target"] = "x86_64-unknown-linux-gnu"
    record["features"] = ["kmiri", "redox-console/live"] if live else ["kmiri"]
    if original:
        record["features"].append("redox-console/original")
    record["rustc"] = subprocess.check_output(["rustc", "-Vv"], cwd=kernel, text=True).strip()
    record["kmiri"] = git(kernel.parent / "kmiri", "rev-parse", "HEAD")
    record["timeout_seconds"] = args.timeout

    save()
    if record["recipes"] and not all((repo / p).is_file() for p in record["recipes"]):
        record.update(status="unavailable", reason="missing source or binary recipe")
        save()
        return 2

    with log.open("wb") as out:
        code = subprocess.run(["timeout", "-k", "10", str(args.timeout), "bash", "-c",
                               runner_bytes, "./kmiri.sh", "program", args.case],
                              cwd=kernel, env=dict(os.environ, REDOX_LIBC_MODE=args.libc),
                              stdout=out, stderr=subprocess.STDOUT).returncode
    lines = log.read_bytes().splitlines(keepends=True)
    ok = code == 0 and lines.count(b"Redox program exit OK\n") == 1
    expected_label = oracle.get("expected", "")
    if expected_label in ("write.stdout", "pipe.stdout"):
        ref_stdout = (kernel / "relibc/tests/expected/unistd" / expected_label).read_bytes()
        ok = ok and lines.count(ref_stdout) == 2
    if original:
        record["rounds"], matched = audit(args.case, log.read_bytes(), stdout)
        static_ok = True
        if translation == "c2rust":
            sc = record.get("static_symbol_check")
            static_ok = bool(sc and sc.get("passed") and sc.get("unbound") == [])
        api = "redox_syscall" if package == "acid" else "relibc"
        record["actual_path"] = api if (matched and static_ok) else "unverified"
        ok = ok and matched and static_ok
        record["audit_level"] = grade(args.case) if ok else None
    record.update(exit_code=code, status="passed" if ok else "failed",
                  timed_out=code == 124, actual=[x.decode().strip() for x in lines if x.startswith(b"Redox ")])
    save()
    print(record["status"], result)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
