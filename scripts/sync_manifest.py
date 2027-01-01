#!/usr/bin/env python3
"""Reconcile upstream Redox test inventories into manifest.toml and generated_cases.rs.

Sources reconciled automatically:
- Redox/relibc/tests/Makefile.kmiri.mk (316 unique default C/C++ tests from 324 binaries)
- Redox/relibc/tests/**/*.c excluding selected & sharedlib helpers (29 out-of-manifest C tests)
- Redox/relibc/src/**/*.rs #[test] functions (64 library Rust unit tests)
- ACID 7bac8bcf registry (49 tests + 10 benches)
- Sortix os-test a9a7b87c summary (6,088 total / 2,171 runtime candidates) + 5 recipe skips
- Redox/redoxfs/{src,tests}/**/*.rs #[test]/#[pollster::test] functions (53 tests)
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

REDOX_OS = Path(__file__).resolve().parents[1]
KERNEL = REDOX_OS.parent
ROOT = KERNEL.parent
RELIBC = KERNEL / "relibc"
REDOXFS = KERNEL / "redoxfs"
MANIFEST_PATH = REDOX_OS / "tests" / "manifest.toml"
GENERATED_RS = ROOT / "user-programs" / "redox" / "generated_cases.rs"
C2MIR_BINDINGS = ROOT / "user-programs" / "redox" / "c2mir" / "static_bindings.json"
OS_TEST_RECIPE = REDOX_OS / "recipes" / "tests" / "os-test-bins" / "recipe.toml"

ACID_COMMIT = "7bac8bcf0f4022f5de4b9ab0cd6dcd306d464f2e"
SORTIX_COMMIT = "a9a7b87cc1f3b24e4f42c724ee1bb7f686157134"

# Shared library build helpers excluded from out-of-manifest test counts.
RELIBC_SHAREDLIB_HELPERS = {
    "libfoo",
    "libfoobar",
    "sharedlib",
    "dlopen_scopes/libfoo",
    "dlopen_scopes/libfoobar",
    "link/sharedlib",
}

# Not-applicable items retained in upstream denominators with explicit reasons.
RELIBC_NOT_APPLICABLE: dict[str, str] = {
    "dlfcn": "native ELF dynamic linker (dlopen/.so machine code relocation)",
    "dlopen_scopes": "native ELF dynamic linker (dlopen/.so scope resolution)",
    "link/dl-iterate-phdr": "native ELF dynamic linker (dl_iterate_phdr)",
    "pthread/init_cpp": "C++ runtime/ABI test outside C/Rust MIR scope",
    "limits_cpp": "C++ header/runtime test outside C/Rust MIR scope",
    "includes": "compile-time C header inclusion check, not a runtime test",
}

RELIBC_BACKEND_NOTES: dict[str, str] = {
    "math": "math_backend=openlibm-c (requires rust-libm switch under kmiri_arch)",
}

# 15 items listed in book/src/core-design/kernel-userspace.md#r-kernel-userspace.relibc.gaps.
# Note: sys_mman/posix_madvise is upgraded to runner_enabled c2rust pilot in Phase 0!
RELIBC_PARTIAL_EVIDENCE: set[str] = {
    "unistd/fork",
    "waitpid",
    "waitpid_multiple",
    "kill-waitpid",
    "pthread/main",
    "pthread/init",
    "pthread/tls",
    "pthread/exit",
    "unistd/sleep",
    "unistd/getpagesize",
    "stdlib/rand",
    "time/time",
    "fcntl/open",
    "fcntl/openat",
}

# ACID 7bac8bcf registry (49 tests + 10 benches), exact names from src/main.rs.
ACID_TESTS: list[str] = [
    # Arch & threads (6)
    "avx2", "channel", "sleep_granularity", "context_switch", "thread_spawn", "tls",
    # Memory, pipes & schemes (16)
    "cross_scheme_link", "efault", "direction_flag_int", "pipe",
    "scheme_data_leak_proc", "scheme_data_leak_thread", "libc_call",
    "clone_grant_using_fmap", "clone_grant_using_fmap_lazy",
    "anonymous_map_shared", "file_mmap", "mmap_delay",
    "redoxfs_range_bookkeeping", "filetable_leak", "scheme_call", "scheme_relpathat",
    # Fork & exec (4)
    "fork_tree_bench", "fork_serial_bench", "fork_exec_serial_bench", "fork_exec_tree_bench",
    # Process groups, wait & signals (18)
    "stop_orphan_pgrp", "setpgid", "setsid", "reparenting",
    "waitpid_setpgid_echild", "thread_reap", "orphan_exit_sighup",
    "orphan_exit_sighup_session", "wcontinued_sigcont_catching",
    "using_signal_hook", "waitpid_esrch", "waitpid_status_discard",
    "waitpid_transitive_queue", "pgrp_lifetime", "waitpid_eintr",
    "raise_correct_sig_group", "sigkill_fail_code", "rtsig_avx_preservation",
    # Unix domain sockets & filetable (5)
    "uds_dgram", "uds_stream", "uds_dgram_msghdr", "uds_stream_msghdr", "fdtbl",
]

ACID_BENCHES: list[str] = [
    "getppid_bench", "simple_file_io_bench", "open_close_bench",
    "ipc_latency", "ipc_latency_single", "ipc_latency_simultaneous",
    "heavy_forking", "invalid_syscall", "pgtbl_populate_bench", "perf_ctr_meta_test",
]

ACID_NOT_APPLICABLE: dict[str, str] = {
    "avx2": "inline-asm: x86_64 AVX2 hardware SIMD instruction test",
    "direction_flag_int": "inline-asm: x86_64 EFLAGS DF across interrupt test",
    "rtsig_avx_preservation": "inline-asm: x86_64 AVX register save/restore across signal",
}

# Authoritative execution config for the 16 runner-enabled cases (11 baseline + 5 Phase 0 c2rust pilots).
RUNNER_CONFIGS: dict[str, dict] = {
    # --- 11 existing baseline IDs (behavior preserved verbatim) ---
    "relibc/pthread/thread_fork": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "pending",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 16,
        "threaded": True,
        "library_fork": True,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "four workers, three forks each",
            "expected": "12 children reaped",
            "required_entries": [
                "pthread::pthread_create", "pthread::pthread_join",
                "unistd::fork", "redox::fork", "unistd::_exit",
                "sys_wait::waitpid", "unistd::usleep", "stdio::printf",
            ],
            "forbidden_entries": [],
            "primary_syscall": 65533,
            "min_calls": 12,
            "stdout_mode": "worker",
            "timeout_seconds": 3600,
        },
    },
    "acid/efault": {
        "source": "src/memory.rs",
        "translation": "handwritten-rust",
        "actual_path": "redox_syscall",
        "audit_level": "raw-abi",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "write fd 1, 0xdeadbeef, 0xfeedface",
            "expected": "EFAULT",
            "required_entries": ["syscall::syscall3"],
            "forbidden_entries": [],
            "primary_syscall": 0x21000004,
            "min_calls": 1,
            "stdout_mode": "empty",
            "timeout_seconds": 900,
        },
    },
    "relibc/fcntl/create": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "redox-live",
        "live": True,
        "clients": 1,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "creat create.out with mode 0755",
            "expected": "write and read back 13 bytes",
            "required_entries": [
                "fcntl::creat", "fcntl::open", "redox::openat",
                "unistd::write", "redox::write", "unistd::close", "redox::close",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x101003DA,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/fcntl/create.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/unistd/dup": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "redox-live",
        "live": True,
        "clients": 1,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "duplicate reader and redirect fd 1",
            "expected": "shared offset and redirected bytes survive close",
            "required_entries": [
                "fcntl::creat", "fcntl::open", "unistd::dup", "redox::fcntl",
                "unistd::dup2", "redox::dup2", "stdio::printf", "unistd::close",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x201003DC,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/unistd/dup.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/unistd/fsync": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "redox-live",
        "live": True,
        "clients": 1,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "open existing file read-write",
            "expected": "fsync returns 0 and contents survive reopen",
            "required_entries": [
                "fcntl::open", "redox::openat", "unistd::fsync",
                "redox::fsync", "unistd::close", "redox::close",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x2300CA11,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/unistd/fsync.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/unistd/ftruncate": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "redox-live",
        "live": True,
        "clients": 1,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "extend ftruncate.out to 100 bytes",
            "expected": "100 zero bytes, EOF and read-only EBADF",
            "required_entries": [
                "fcntl::creat", "redox::openat", "unistd::ftruncate",
                "redox::ftruncate", "unistd::truncate", "unistd::close", "redox::close",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x2300CA11,
            "min_calls": 2,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/unistd/ftruncate.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/unistd/pipe": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 1,
        "threaded": False,
        "library_fork": True,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "inherited pipe endpoints, 12 bytes, EOF",
            "expected": "pipe.stdout",
            "required_entries": [
                "unistd::pipe", "redox::pipe2", "unistd::fork", "redox::fork",
                "unistd::close", "redox::close", "unistd::write", "redox::write",
                "unistd::read", "redox::read", "stdio::printf",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x21000004,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/unistd/pipe.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/unistd/write": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "fd 1, 13 bytes",
            "expected": "write.stdout",
            "required_entries": ["unistd::write", "redox::write"],
            "forbidden_entries": [],
            "primary_syscall": 0x21000004,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/unistd/write.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/time/gettimeofday": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "CLOCK_REALTIME",
            "expected": "valid usec",
            "required_entries": [
                "sys_time::gettimeofday", "redox::gettimeofday", "stdio::printf",
            ],
            "forbidden_entries": [],
            "primary_syscall": 265,
            "min_calls": 1,
            "stdout_mode": "regex",
            "stdout_regex": r"[0-9]+: [0-9]{1,6}\n",
            "timeout_seconds": 900,
        },
    },
    "relibc/sys_mman/mmap": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "one and four pages",
            "expected": "hole and intact neighbors",
            "required_entries": [
                "sys_mman::mmap", "redox::mmap", "sys_mman::madvise",
                "redox::madvise", "sys_mman::munmap", "redox::munmap",
                "stdio::printf", "stdio::puts",
            ],
            "forbidden_entries": [],
            "primary_syscall": 0x21000384,
            "min_calls": 2,
            "secondary_syscall": 536871004,
            "secondary_min_calls": 2,
            "stdout_mode": "mmap-puts",
            "timeout_seconds": 900,
        },
    },
    "os-test/basic/time/clock_gettime": {
        "translation": "handwritten-rust",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": False,
        "oracle": {
            "inputs": "CLOCK_MONOTONIC",
            "expected": "valid sec and nsec",
            "required_entries": ["time::clock_gettime", "redox::clock_gettime"],
            "forbidden_entries": [],
            "primary_syscall": 265,
            "min_calls": 1,
            "stdout_mode": "empty",
            "timeout_seconds": 900,
        },
    },
    # --- 5 Phase 0 c2rust pilot cases ---
    "relibc/string/strlen": {
        "translation": "c2rust",
        "c2mir_module": "string_strlen",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "strlen, strnlen and strnlen_s boundary inputs",
            "expected": "string/strlen.stdout",
            "required_entries": [
                "string::strlen", "string::strnlen", "string::strnlen_s",
                "stdio::printf", "redox::write",
            ],
            "forbidden_entries": ["stdio::puts", "unistd::_exit"],
            "primary_syscall": 0x21000004,
            "min_calls": 9,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/string/strlen.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/stdio/sprintf": {
        "translation": "c2rust",
        "c2mir_module": "stdio_sprintf",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "sprintf 68-byte format and snprintf truncation to 10 bytes",
            "expected": "stdio/sprintf.stdout",
            "required_entries": [
                "stdio::sprintf", "string::memset", "stdio::snprintf",
                "stdio::puts", "redox::write",
            ],
            "forbidden_entries": ["stdio::printf", "unistd::_exit"],
            "primary_syscall": 0x21000004,
            "min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/stdio/sprintf.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/sys_mman/posix_madvise": {
        "translation": "c2rust",
        "c2mir_module": "sys_mman_posix_madvise",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "5 valid advices returning 0 and 5 invalid advices returning EINVAL",
            "expected": "mmap/posix_madvise/munmap succeed without assertion failure",
            "required_entries": [
                "unistd::getpagesize", "sys_mman::mmap", "redox::mmap",
                "sys_mman::posix_madvise", "redox::madvise",
                "sys_mman::munmap", "redox::munmap",
            ],
            "forbidden_entries": ["assert::__assert_fail"],
            "primary_syscall": 0x21000384,
            "min_calls": 1,
            "secondary_syscall": 536871004,
            "secondary_min_calls": 1,
            "stdout_mode": "empty",
            "timeout_seconds": 900,
        },
    },
    "relibc/fcntl/fcntl": {
        "translation": "c2rust",
        "c2mir_module": "fcntl_fcntl",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "redox-live",
        "live": True,
        "clients": 1,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "creat fcntl.out, open, fcntl(F_DUPFD, 0), close both fds",
            "expected": "fcntl/fcntl.stdout",
            "required_entries": [
                "fcntl::creat", "fcntl::open", "redox::openat",
                "fcntl::fcntl", "redox::fcntl", "stdio::printf",
                "unistd::close", "redox::close",
            ],
            "forbidden_entries": ["stdio::fprintf", "unistd::_exit"],
            "primary_syscall": 0x201003DC,
            "min_calls": 1,
            "secondary_syscall": 0x101003DA,
            "secondary_min_calls": 2,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/fcntl/fcntl.stdout",
            "timeout_seconds": 900,
        },
    },
    "relibc/sys_uio/basic": {
        "translation": "c2rust",
        "c2mir_module": "sys_uio_basic",
        "actual_path": "relibc",
        "audit_level": "L1",
        "evidence_state": "verified",
        "profile": "kernel-min",
        "live": False,
        "clients": 0,
        "threaded": False,
        "library_fork": False,
        "requires_original_libc": True,
        "oracle": {
            "inputs": "pipe + 3-iovec writev/readv + 4 negative/IOV_MAX+1 EINVAL checks",
            "expected": "sys_uio/basic.stdout",
            "required_entries": [
                "unistd::pipe", "redox::pipe2",
                "sys_uio::writev", "redox::writev", "redox::write",
                "sys_uio::readv", "redox::readv", "redox::read",
                "string::memcmp", "errno::__errno_location",
                "unistd::close", "redox::close",
            ],
            "forbidden_entries": ["assert::__assert_fail"],
            "primary_syscall": 0x21000004,
            "min_calls": 1,
            "secondary_syscall": 0x22000003,
            "secondary_min_calls": 1,
            "stdout_mode": "file",
            "expected_stdout": "tests/expected/sys_uio/basic.stdout",
            "timeout_seconds": 900,
        },
    },
}


def git_rev(path: Path) -> str:
    return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()


def query_relibc_default() -> tuple[int, dict[str, dict]]:
    out = subprocess.check_output(
        ["make", "-s", "-C", str(RELIBC / "tests"), "-f", "Makefile.kmiri.mk", "inventory"],
        text=True,
    )
    rows = [line.split("\t") for line in out.splitlines()[1:] if line.strip()]
    unique: dict[str, dict] = {}
    for binary, source, policy, run_once in rows:
        entry = unique.setdefault(
            source,
            {"binaries": [], "policy": policy, "run_once": run_once},
        )
        entry["binaries"].append(binary)
        # Prefer stdout over status if multiple binaries exist for one source.
        if policy == "stdout":
            entry["policy"] = "stdout"
    return len(rows), dict(sorted(unique.items()))


def resolve_relibc_source_path(short_id: str) -> tuple[str, str]:
    tests_dir = RELIBC / "tests"
    if (tests_dir / f"{short_id}.c").is_file():
        return f"tests/{short_id}.c", "c"
    if (tests_dir / f"{short_id}.cpp").is_file():
        return f"tests/{short_id}.cpp", "cpp"
    # relibc names C++ targets with `_cpp` suffix mapped to `<base>.cpp`
    if short_id.endswith("_cpp"):
        base = short_id[:-4]
        if (tests_dir / f"{base}.cpp").is_file():
            return f"tests/{base}.cpp", "cpp"
    raise FileNotFoundError(f"Cannot locate source file for relibc test {short_id!r}")


def scan_rust_tests(root: Path, subdirs: list[str], attrs: tuple[str, ...]) -> list[tuple[str, str]]:
    """Scan non-commented #[test] / #[pollster::test] functions deterministically."""
    attr_re = re.compile(
        r"^[ \t]*#\[(?:" + "|".join(re.escape(a) for a in attrs) + r")\]\s*$"
    )
    fn_re = re.compile(r"^[ \t]*(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    found: list[tuple[str, str]] = []
    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            continue
        for rs in sorted(base.rglob("*.rs")):
            lines = rs.read_text().splitlines()
            rel = str(rs.relative_to(root))
            for idx, line in enumerate(lines):
                if attr_re.match(line):
                    # Look ahead a few lines for the fn name (skipping other #[...] attributes)
                    fn_name = None
                    for j in range(idx + 1, min(idx + 12, len(lines))):
                        m = fn_re.match(lines[j])
                        if m:
                            fn_name = m.group(1)
                            break
                    if fn_name is None:
                        raise ValueError(f"Found test attribute without fn in {rs}:{idx + 1}")
                    found.append((rel, fn_name))
    return found


def parse_os_test_skips() -> list[str]:
    text = OS_TEST_RECIPE.read_text()
    m = re.search(r"skips=\((.*?)\)", text, re.S)
    if not m:
        raise ValueError(f"Could not find skips=(...) in {OS_TEST_RECIPE}")
    skips = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        skips.append(line)
    return skips


def build_manifest_data() -> dict:
    bin_count, relibc_default = query_relibc_default()
    tests_dir = RELIBC / "tests"
    all_c = sorted(str(p.relative_to(tests_dir))[:-2] for p in tests_dir.rglob("*.c"))
    extra_c = [x for x in all_c if x not in relibc_default and x not in RELIBC_SHAREDLIB_HELPERS]

    relibc_units = scan_rust_tests(RELIBC, ["src"], ("test",))
    redoxfs_tests = scan_rust_tests(REDOXFS, ["src", "tests"], ("test", "pollster::test"))
    os_test_skips = parse_os_test_skips()

    # Validate static_bindings.json matches all c2rust runner configs.
    c2mir_audits = json.loads(C2MIR_BINDINGS.read_text()) if C2MIR_BINDINGS.is_file() else {}

    cases: list[dict] = []

    def apply_runner(case: dict) -> dict:
        cfg = RUNNER_CONFIGS.get(case["id"])
        if not cfg:
            case["runner_enabled"] = False
            return case
        case["runner_enabled"] = True
        for k, v in cfg.items():
            case[k] = v
        if case["translation"] == "c2rust":
            audit = c2mir_audits.get(case["id"])
            if not audit or not audit.get("passed"):
                raise RuntimeError(f"c2rust case {case['id']} missing passing static_bindings.json entry")
        return case

    # 1. relibc default manifest (316)
    stdout_policy = 0
    status_policy = 0
    for short_id, info in relibc_default.items():
        if info["policy"] == "stdout":
            stdout_policy += 1
        else:
            status_policy += 1
        src_path, lang = resolve_relibc_source_path(short_id)
        cid = f"relibc/{short_id}"
        na_reason = RELIBC_NOT_APPLICABLE.get(short_id)
        if na_reason:
            audit_level = "not-applicable"
            evidence = "not-applicable"
        elif short_id in RELIBC_PARTIAL_EVIDENCE:
            audit_level = "pending"
            evidence = "partial"
        else:
            audit_level = "pending"
            evidence = "pending"
        entry: dict = {
            "id": cid,
            "suite": "relibc",
            "source": src_path,
            "source_language": lang,
            "translation": "none",
            "actual_path": "none",
            "audit_level": audit_level,
            "evidence_state": evidence,
            "profile": "redox-std",
            "upstream_policy": info["policy"],
        }
        if na_reason:
            entry["na_reason"] = na_reason
        if short_id in RELIBC_BACKEND_NOTES:
            entry["backend_notes"] = RELIBC_BACKEND_NOTES[short_id]
        cases.append(apply_runner(entry))

    # 2. relibc out-of-manifest C tests (29)
    for short_id in extra_c:
        cid = f"relibc/{short_id}"
        entry = {
            "id": cid,
            "suite": "relibc-extra",
            "source": f"tests/{short_id}.c",
            "source_language": "c",
            "translation": "none",
            "actual_path": "none",
            "audit_level": "pending",
            "evidence_state": "pending",
            "profile": "redox-std",
        }
        cases.append(apply_runner(entry))

    # 3. relibc library Rust unit tests (64)
    seen_unit: dict[str, int] = {}
    for rel, fn_name in relibc_units:
        mod_slug = rel.removeprefix("src/").removesuffix(".rs").replace("/", "::")
        base_id = f"relibc-unit/{mod_slug}::{fn_name}"
        seen_unit[base_id] = seen_unit.get(base_id, 0) + 1
        uid = base_id if seen_unit[base_id] == 1 else f"{base_id}#{seen_unit[base_id]}"
        cases.append(
            {
                "id": uid,
                "suite": "relibc-unit",
                "source": rel,
                "source_language": "rust",
                "translation": "none",
                "actual_path": "none",
                "audit_level": "pending",
                "evidence_state": "pending",
                "profile": "kernel-min",
                "runner_enabled": False,
            }
        )

    # 4. ACID tests (49) + benches (10)
    for name in ACID_TESTS:
        cid = f"acid/{name}"
        na_reason = ACID_NOT_APPLICABLE.get(name)
        entry = {
            "id": cid,
            "suite": "acid",
            "revision": ACID_COMMIT,
            "source": "src/main.rs",
            "source_language": "rust",
            "translation": "none",
            "actual_path": "none",
            "audit_level": "not-applicable" if na_reason else "pending",
            "evidence_state": "not-applicable" if na_reason else "pending",
            "profile": "redox-std",
        }
        if na_reason:
            entry["na_reason"] = na_reason
        cases.append(apply_runner(entry))

    for name in ACID_BENCHES:
        cases.append(
            {
                "id": f"acid-bench/{name}",
                "suite": "acid-bench",
                "revision": ACID_COMMIT,
                "source": "src/main.rs",
                "source_language": "rust",
                "translation": "none",
                "actual_path": "none",
                "audit_level": "pending",
                "evidence_state": "pending",
                "profile": "redox-std",
                "backend_notes": "functional/safety stress only; interpreter timing is not a native benchmark",
                "runner_enabled": False,
            }
        )

    # 5. Sortix os-test tracked runtime entries (1 verified + 5 recipe hang skips)
    os_clock = {
        "id": "os-test/basic/time/clock_gettime",
        "suite": "os-test",
        "revision": SORTIX_COMMIT,
        "source": "basic/time/clock_gettime.c",
        "source_language": "c",
        "translation": "none",
        "actual_path": "none",
        "audit_level": "pending",
        "evidence_state": "pending",
        "profile": "kernel-min",
    }
    cases.append(apply_runner(os_clock))
    for skip in os_test_skips:
        cases.append(
            {
                "id": f"os-test/{skip}",
                "suite": "os-test",
                "revision": SORTIX_COMMIT,
                "source": f"{skip}.c",
                "source_language": "c",
                "translation": "none",
                "actual_path": "none",
                "audit_level": "pending",
                "evidence_state": "skipped-upstream-hang",
                "na_reason": "upstream redox-os recipe skips due to hang (redox#1752)",
                "profile": "redox-std",
                "runner_enabled": False,
            }
        )

    # 6. RedoxFS tests (53)
    seen_rfs: dict[str, int] = {}
    for rel, fn_name in redoxfs_tests:
        mod_slug = rel.removesuffix(".rs").replace("/", "::")
        base_id = f"redoxfs/{mod_slug}::{fn_name}"
        seen_rfs[base_id] = seen_rfs.get(base_id, 0) + 1
        rid = base_id if seen_rfs[base_id] == 1 else f"{base_id}#{seen_rfs[base_id]}"
        cases.append(
            {
                "id": rid,
                "suite": "redoxfs",
                "source": rel,
                "source_language": "rust",
                "translation": "none",
                "actual_path": "none",
                "audit_level": "pending",
                "evidence_state": "pending",
                "profile": "redox-std" if rel == "tests/tests.rs" else "kernel-min",
                "runner_enabled": False,
            }
        )

    # Sanity checks on invariants
    enabled = [c for c in cases if c.get("runner_enabled")]
    if len(enabled) != len(RUNNER_CONFIGS):
        present = {c["id"] for c in enabled}
        missing = sorted(set(RUNNER_CONFIGS) - present)
        raise RuntimeError(f"RUNNER_CONFIGS not matched in manifest: {missing}")

    summary = {
        "relibc_default_binaries": bin_count,
        "relibc_default_unique": len(relibc_default),
        "relibc_default_stdout_policy": stdout_policy,
        "relibc_default_status_policy": status_policy,
        "relibc_default_not_applicable": len(RELIBC_NOT_APPLICABLE),
        "relibc_default_l1": sum(
            1 for c in cases if c["suite"] == "relibc" and c["audit_level"] == "L1"
        ),
        "relibc_default_partial": sum(
            1 for c in cases if c["suite"] == "relibc" and c["evidence_state"] == "partial"
        ),
        "relibc_extra_c": len(extra_c),
        "relibc_unit_tests": len(relibc_units),
        "acid_tests": len(ACID_TESTS),
        "acid_benches": len(ACID_BENCHES),
        "acid_not_applicable": len(ACID_NOT_APPLICABLE),
        "os_test_total": 6088,
        "os_test_compile_only": 3917,
        "os_test_runtime_candidates": 2171,
        "os_test_recipe_skips": len(os_test_skips),
        "redoxfs_total": len(redoxfs_tests),
        "runner_enabled": len(enabled),
        "runner_c2rust": sum(1 for c in enabled if c["translation"] == "c2rust"),
        "runner_handwritten": sum(1 for c in enabled if c["translation"] == "handwritten-rust"),
    }

    return {
        "meta": {
            "schema_version": 1,
            "relibc_commit": git_rev(RELIBC),
            "redoxfs_commit": git_rev(REDOXFS),
            "acid_commit": ACID_COMMIT,
            "sortix_commit": SORTIX_COMMIT,
        },
        "summary": summary,
        "suites": {
            "os_test": {
                "revision": SORTIX_COMMIT,
                "total": 6088,
                "compile_only": 3917,
                "runtime_candidates": 2171,
                "recipe_hang_skips": os_test_skips,
            }
        },
        "cases": cases,
    }


def _toml_val(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_val(x) for x in v) + "]"
    if isinstance(v, dict):
        items = ", ".join(f"{k} = {_toml_val(val)}" for k, val in v.items())
        return "{ " + items + " }"
    raise TypeError(f"Unsupported TOML value: {v!r}")


def render_manifest_toml(data: dict) -> str:
    lines = [
        "# Auto-generated by Redox/redox-os/scripts/sync_manifest.py.",
        "# Single declarative source of truth for KMiri Redox userspace test inventory.",
        "# Do not edit by hand; re-run `python3 Redox/redox-os/scripts/sync_manifest.py --write`.",
        "",
        "[meta]",
    ]
    for k, v in data["meta"].items():
        lines.append(f"{k} = {_toml_val(v)}")
    lines.extend(["", "[summary]"])
    for k, v in data["summary"].items():
        lines.append(f"{k} = {_toml_val(v)}")
    lines.extend(["", "[suites.os_test]"])
    for k, v in data["suites"]["os_test"].items():
        lines.append(f"{k} = {_toml_val(v)}")

    key_order = [
        "id", "suite", "revision", "source", "source_language", "translation",
        "c2mir_module", "actual_path", "audit_level", "evidence_state", "profile",
        "upstream_policy", "backend_notes", "na_reason", "runner_enabled",
        "live", "clients", "threaded", "library_fork", "requires_original_libc",
        "oracle",
    ]
    for case in data["cases"]:
        lines.extend(["", "[[cases]]"])
        for k in key_order:
            if k in case:
                lines.append(f"{k} = {_toml_val(case[k])}")
    return "\n".join(lines) + "\n"


def render_generated_rs(data: dict) -> str:
    enabled = [c for c in data["cases"] if c.get("runner_enabled")]
    c2mir = [c["id"] for c in enabled if c["translation"] == "c2rust"]
    live = [c["id"] for c in enabled if c.get("live")]
    threaded = [c["id"] for c in enabled if c.get("threaded")]
    lib_fork = [c["id"] for c in enabled if c.get("library_fork")]
    clients = [(c["id"], c.get("clients", 0)) for c in enabled if c.get("clients", 0) > 0]

    def match_str_list(items: list[str]) -> str:
        if not items:
            return "    false"
        arms = " | ".join(json.dumps(x) for x in items)
        return f"    matches!(case, {arms})"

    lines = [
        "// Auto-generated from Redox/redox-os/tests/manifest.toml by sync_manifest.py.",
        "// Do not edit by hand; re-run `python3 Redox/redox-os/scripts/sync_manifest.py --write`.",
        "#![allow(dead_code)]",
        "",
        "pub fn is_manifest_case(case: &str) -> bool {",
        match_str_list([c["id"] for c in enabled]),
        "}",
        "",
        "pub fn is_c2mir(case: &str) -> bool {",
        match_str_list(c2mir),
        "}",
        "",
        "pub fn is_live(case: &str) -> bool {",
        match_str_list(live),
        "}",
        "",
        "pub fn is_threaded(case: &str) -> bool {",
        match_str_list(threaded),
        "}",
        "",
        "pub fn is_library_fork(case: &str) -> bool {",
        match_str_list(lib_fork),
        "}",
        "",
        "pub fn client_count(case: &str) -> Option<usize> {",
        "    match case {",
    ]
    for cid, count in clients:
        lines.append(f"        {json.dumps(cid)} => Some({count}),")
    lines.extend(
        [
            "        _ if is_manifest_case(case) => Some(0),",
            "        _ => None,",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write manifest.toml and generated_cases.rs")
    parser.add_argument("--check", action="store_true", help="fail if generated files are out of sync")
    parser.add_argument("--summary", action="store_true", help="print inventory summary counts")
    args = parser.parse_args()
    if not (args.write or args.check or args.summary):
        args.summary = True

    data = build_manifest_data()
    toml_text = render_manifest_toml(data)
    rs_text = render_generated_rs(data)

    # Validate generated TOML parses cleanly.
    parsed = tomllib.loads(toml_text)
    assert len(parsed["cases"]) == len(data["cases"])

    if args.write:
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST_PATH.write_text(toml_text)
        GENERATED_RS.write_text(rs_text)

    if args.check:
        mismatches = []
        if not MANIFEST_PATH.is_file() or MANIFEST_PATH.read_text() != toml_text:
            mismatches.append(str(MANIFEST_PATH.relative_to(ROOT)))
        if not GENERATED_RS.is_file() or GENERATED_RS.read_text() != rs_text:
            mismatches.append(str(GENERATED_RS.relative_to(ROOT)))
        if mismatches:
            print(
                f"Manifest drift detected in {', '.join(mismatches)}; "
                f"run `python3 Redox/redox-os/scripts/sync_manifest.py --write`",
                file=sys.stderr,
            )
            return 1

    if args.summary or args.check:
        s = data["summary"]
        print(
            f"Manifest OK ({len(data['cases'])} tracked records): "
            f"relibc={s['relibc_default_unique']} (bins={s['relibc_default_binaries']}, "
            f"stdout={s['relibc_default_stdout_policy']}, status={s['relibc_default_status_policy']}, "
            f"L1={s['relibc_default_l1']}, partial={s['relibc_default_partial']}, "
            f"na={s['relibc_default_not_applicable']}), "
            f"relibc-extra={s['relibc_extra_c']}, relibc-unit={s['relibc_unit_tests']}, "
            f"acid={s['acid_tests']}+{s['acid_benches']}benches (na={s['acid_not_applicable']}), "
            f"os-test={s['os_test_total']}/{s['os_test_runtime_candidates']}cand (skips={s['os_test_recipe_skips']}), "
            f"redoxfs={s['redoxfs_total']}, "
            f"runner_enabled={s['runner_enabled']} (handwritten={s['runner_handwritten']}, c2rust={s['runner_c2rust']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
