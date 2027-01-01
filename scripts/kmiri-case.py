"""Run one Rust equivalent from the Redox auto-test package list."""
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
acid = "7bac8bcf0f4022f5de4b9ab0cd6dcd306d464f2e"
sortix = "a9a7b87cc1f3b24e4f42c724ee1bb7f686157134"
THREAD_FORK = "relibc/pthread/thread_fork"
cases = {
    THREAD_FORK: (None, "tests/pthread/thread_fork.c", "four workers, three forks each", "12 children reaped"),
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


# Evidence is generated at the original header and Redox PAL entries.
# A passing bootstrap alone cannot distinguish a fallback to the old client.
paths = {
    THREAD_FORK: "pthread::pthread_create pthread::pthread_join unistd::fork redox::fork unistd::_exit sys_wait::waitpid unistd::usleep stdio::printf",
    "acid/efault": "syscall::syscall3",
    "os-test/basic/time/clock_gettime": "time::clock_gettime redox::clock_gettime",
    "relibc/unistd/write": "unistd::write redox::write",
    "relibc/time/gettimeofday": "sys_time::gettimeofday redox::gettimeofday stdio::printf",
    "relibc/sys_mman/mmap": "sys_mman::mmap redox::mmap sys_mman::madvise redox::madvise sys_mman::munmap redox::munmap stdio::printf stdio::puts",
    "relibc/fcntl/create": "fcntl::creat fcntl::open redox::openat unistd::write redox::write unistd::close redox::close",
    "relibc/unistd/fsync": "fcntl::open redox::openat unistd::fsync redox::fsync unistd::close redox::close",
    "relibc/unistd/ftruncate": "fcntl::creat redox::openat unistd::ftruncate redox::ftruncate unistd::truncate unistd::close redox::close",
    "relibc/unistd/dup": "fcntl::creat fcntl::open unistd::dup redox::fcntl unistd::dup2 redox::dup2 stdio::printf unistd::close",
    "relibc/unistd/pipe": "unistd::pipe redox::pipe2 unistd::fork redox::fork unistd::close redox::close unistd::write redox::write unistd::read redox::read stdio::printf",
}


# Require the operation under test, not just an unrelated bootstrap syscall.
# Values follow Redox syscall/src/number.rs.
operations = {
    THREAD_FORK: (65533, 12),
    "acid/efault": (0x21000004, 1),
    "os-test/basic/time/clock_gettime": (265, 1),
    "relibc/unistd/write": (0x21000004, 1),
    "relibc/time/gettimeofday": (265, 1),
    "relibc/sys_mman/mmap": (0x21000384, 2),
    "relibc/fcntl/create": (0x101003DA, 1),
    "relibc/unistd/fsync": (0x2300CA11, 1),
    "relibc/unistd/ftruncate": (0x2300CA11, 2),
    "relibc/unistd/dup": (0x201003DC, 1),
    "relibc/unistd/pipe": (0x21000004, 1),
}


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
    if case == "relibc/sys_mman/mmap" and calls.count(b"536871004") != 2:  # SYS_FUNMAP
        return 0
    if case == "relibc/unistd/pipe":
        return int(fork_transfer(body))
    return calls.count(str(nr).encode())


def audit(case, data, stdout):
    prefix = b"[user-abi] " if case == "acid/efault" else b"[relibc] "
    rounds = []
    for part in data.split(b"Redox frames after exit:")[:-1]:
        hits = re.findall(rb"^" + re.escape(prefix) + rb"(\w+::\w+)$", part, re.M)
        entries = [h.decode() for h in hits]
        missing = sorted(set(paths[case].split()) - set(entries))
        # A synchronous debug write prints its bytes between entry and
        # return. Scheme replies on the server's fd 1 use a different buffer.
        writes = re.findall(rb"syscall 553648132\(0x1, 0x1700, [^\n]+\n"
                            rb"(.*?)\[kmiri user\] flow \d+: 553648132 returned (-?\d+)", part, re.S)
        captured = b"".join(b for b, n in writes if int(n) > 0 and b"[kmiri user]" not in b)
        output_ok = captured == stdout if stdout is not None else None
        if case == "relibc/time/gettimeofday":
            output_ok = re.fullmatch(rb"[0-9]+: [0-9]{1,6}\n", captured) is not None
        if case == THREAD_FORK:
            output_ok = worker_output(captured)
        nr, minimum = operations[case]
        # Exclude initial capability setup and calls made before the first ABI hit.
        body = part.partition(prefix)[2]
        count = operation_count(case, body, nr)
        rounds.append(dict(entries=entries, missing=missing, stdout_hex=captured.hex(),
                           output_ok=output_ok, syscall=nr, calls=count,
                           kernel=count >= minimum and b"Redox user syscalls OK" in body))
    return rounds, len(rounds) == 2 and all(
        not r["missing"] and r["kernel"] and r["output_ok"] is not False for r in rounds)


def grade(case):
    # ACID tests the raw syscall ABI. The L1 translation rubric is for C.
    if case == "acid/efault":
        return "raw-abi"
    reviewed = {
        "relibc/unistd/pipe",
        "relibc/unistd/write", "relibc/fcntl/create", "relibc/unistd/ftruncate",
        "relibc/unistd/fsync", "relibc/time/gettimeofday", "relibc/unistd/dup",
        "relibc/sys_mman/mmap", "os-test/basic/time/clock_gettime",
    }
    return "L1" if case in reviewed else "pending"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=cases)
    parser.add_argument("output", type=Path, help="new result directory")
    parser.add_argument("--libc", choices=["original", "syscall"], default="syscall",
                        help="run the original library API (raw Redox ABI for ACID) or the syscall control")
    parser.add_argument("--skip", metavar="REASON", help="record an explicit skip without executing")
    parser.add_argument("--timeout", type=int, help="seconds including compilation")
    args = parser.parse_args()
    original = args.libc == "original"
    if args.case == THREAD_FORK and not original:
        parser.error("thread_fork requires original relibc")
    if original and args.case not in paths:
        parser.error("no original libc path for this test")
    if args.timeout is None:
        args.timeout = 3600 if args.case == THREAD_FORK else 900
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
              repo / "config/auto-test.toml", kernel / "src/startup/memory/kmiri/user.rs",
              kernel / "src/allocator/linked_list.rs"]
    for crate in (programs / "redox", programs / "kmiri-user"):
        inputs.extend([crate / "Cargo.toml", *crate.glob("*.rs"), *(crate / "src").rglob("*.rs")])
    if live:
        service = kernel / "redoxfs/kmiri-service"
        inputs.extend([programs / "redox/live/Cargo.toml", kernel / "redoxfs/Cargo.lock",
                       service / "Cargo.toml", *service.glob("*.rs")])
    record["libc_mode"] = args.libc
    if original:
        libc = kernel / "relibc"
        inputs.extend([libc / "Cargo.toml", libc / "Cargo.lock"])
        if package == "relibc":
            inputs.append(libc / source)
        for crate in (libc / "redox-rt", libc / "generic-rt", libc / "redox-ioctl",
                      libc / "dlmalloc-rs", kernel / "syscall"):
            inputs.extend([crate / "Cargo.toml", *(crate / "src").rglob("*.rs")])
        inputs.extend((libc / "src").rglob("*.rs"))
        inputs.extend(p for p in (libc / "kmiri").iterdir() if p.is_file())
        reference = libc / "tests/expected" / (args.case.split("/", 1)[1] + ".stdout")
        stdout = reference.read_bytes() if reference.exists() else None
        if args.case == "relibc/sys_mman/mmap":
            # No .stdout fixture. Match the literal lines in tests/sys_mman/mmap.c.
            messages = re.findall(rb'puts\("([^"]+)"\);', (libc / source).read_bytes())
            if len(messages) != 8:
                raise ValueError("review mmap output after upstream puts changes")
            stdout = b"Page size: 4096\n" + b"".join(line + b"\n" for line in messages)
        if package in ("os-test", "acid"):
            stdout = b""
        if reference.exists():
            inputs.append(reference)
        record["required_entries"] = paths[args.case].split()
    record["sha256"] = {str(path.relative_to(kernel.parent)): digest(path)
                        for path in sorted(inputs)}
    record["target"] = "x86_64-unknown-linux-gnu"
    record["features"] = ["kmiri", "redox-console/live"] if live else ["kmiri"]
    if original:
        record["features"].append("redox-console/original")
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
                              cwd=kernel, env=dict(os.environ, REDOX_LIBC_MODE=args.libc),
                              stdout=out, stderr=subprocess.STDOUT).returncode
    lines = log.read_bytes().splitlines(keepends=True)
    ok = code == 0 and lines.count(b"Redox program exit OK\n") == 1
    if expected in ("write.stdout", "pipe.stdout"):
        stdout = (kernel / "relibc/tests/expected/unistd" / expected).read_bytes()
        ok = ok and lines.count(stdout) == 2
    if original:
        record["rounds"], matched = audit(args.case, log.read_bytes(), stdout)
        api = "redox_syscall" if package == "acid" else "relibc"
        record["actual_path"] = api if matched else "unverified"
        ok = ok and matched
        record["audit_level"] = grade(args.case) if ok else None
    record.update(exit_code=code, status="passed" if ok else "failed",
                  timed_out=code == 124, actual=[x.decode().strip() for x in lines if x.startswith(b"Redox ")])
    save()
    print(record["status"], result)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
