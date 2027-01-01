"""Versioned binary wire protocol (KMCP v1) for snapshot branch case dispatch.

Defines the payload transferred across `kern_miri_u_next_case(buf, cap)` between
the KMiri host snapshot coordinator and the guest test runner (`kmiri-testd`).
Must remain byte-for-byte compatible with `user-programs/kmiri-user/src/case_protocol.rs`.
"""
from __future__ import annotations

import struct
from typing import Any

MAGIC = b"KMCP"
VERSION = 1
HEADER_FMT = "<4sHHHHIIQ"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 28 bytes

FIXTURE_KIND_TO_CODE = {
    "dir": 1,
    "file": 2,
    "symlink": 3,
}
FIXTURE_CODE_TO_KIND = {v: k for k, v in FIXTURE_KIND_TO_CODE.items()}

FNV1A_OFFSET_BASIS = 0xCBF29CE484222325
FNV1A_PRIME = 0x00000100000001B3
FNV1A_MASK = 0xFFFFFFFFFFFFFFFF


def fnv1a64(data: bytes) -> int:
    h = FNV1A_OFFSET_BASIS
    for b in data:
        h ^= b
        h = (h * FNV1A_PRIME) & FNV1A_MASK
    return h


def _to_bytes(val: bytes | str) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError(f"expected str or bytes, got {type(val).__name__}")


def _pack_bytes(out: bytearray, data: bytes | str) -> None:
    raw = _to_bytes(data)
    out.extend(struct.pack("<I", len(raw)))
    out.extend(raw)


def _pack_list(out: bytearray, items: list[bytes | str]) -> None:
    if len(items) > 0xFFFF:
        raise ValueError("list exceeds u16 count limit")
    out.extend(struct.pack("<H", len(items)))
    for item in items:
        _pack_bytes(out, item)


def encode_case_payload(
    *,
    case_id: str | bytes,
    profile: str | bytes = "redox-std",
    rounds: int = 2,
    umask: int = 0o022,
    flags: int = 0,
    cwd: str | bytes = "/",
    stdin: bytes | str = b"",
    argv: list[str | bytes] | None = None,
    envp: list[str | bytes] | None = None,
    fixtures: list[dict[str, Any]] | None = None,
) -> bytes:
    """Encode a snapshot branch dispatch payload in KMCP v1 format."""
    if not (0 <= rounds <= 0xFFFF):
        raise ValueError("rounds out of u16 range")
    if not (0 <= flags <= 0xFFFF):
        raise ValueError("flags out of u16 range")
    if not (0 <= umask <= 0xFFFFFFFF):
        raise ValueError("umask out of u32 range")

    body = bytearray()
    _pack_bytes(body, case_id)
    _pack_bytes(body, profile)
    _pack_bytes(body, cwd)
    _pack_bytes(body, stdin)
    _pack_list(body, list(argv or []))
    _pack_list(body, list(envp or []))

    fixture_list = list(fixtures or [])
    if len(fixture_list) > 0xFFFF:
        raise ValueError("fixtures count exceeds u16 limit")
    body.extend(struct.pack("<H", len(fixture_list)))
    for item in fixture_list:
        kind_name = item["kind"]
        if kind_name not in FIXTURE_KIND_TO_CODE:
            raise ValueError(f"unknown fixture kind: {kind_name!r}")
        mode = int(item.get("mode", 0o755 if kind_name == "dir" else 0o644))
        if not (0 <= mode <= 0xFFFFFFFF):
            raise ValueError("fixture mode out of u32 range")
        body.extend(struct.pack("<BI", FIXTURE_KIND_TO_CODE[kind_name], mode))
        _pack_bytes(body, item["path"])
        _pack_bytes(body, item.get("data", b""))

    body_bytes = bytes(body)
    total_len = HEADER_SIZE + len(body_bytes)
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        flags,
        rounds,
        0,
        umask,
        total_len,
        fnv1a64(body_bytes),
    )
    return header + body_bytes


def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(buf):
        raise ValueError("truncated u16")
    return struct.unpack_from("<H", buf, pos)[0], pos + 2


def _read_u32(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(buf):
        raise ValueError("truncated u32")
    return struct.unpack_from("<I", buf, pos)[0], pos + 4


def _read_bytes(buf: bytes, pos: int) -> tuple[bytes, int]:
    n, pos = _read_u32(buf, pos)
    if pos + n > len(buf):
        raise ValueError("truncated byte slice")
    return buf[pos : pos + n], pos + n


def _read_list(buf: bytes, pos: int) -> tuple[list[bytes], int]:
    count, pos = _read_u16(buf, pos)
    items: list[bytes] = []
    for _ in range(count):
        item, pos = _read_bytes(buf, pos)
        items.append(item)
    return items, pos


def decode_case_payload(buf: bytes) -> dict[str, Any]:
    """Decode and validate a KMCP v1 payload."""
    if len(buf) < HEADER_SIZE:
        raise ValueError("truncated header")
    magic, version, flags, rounds, reserved, umask, total_len, checksum = struct.unpack_from(
        HEADER_FMT, buf, 0
    )
    if magic != MAGIC:
        raise ValueError(f"bad magic: {magic!r}")
    if version != VERSION:
        raise ValueError(f"unsupported version: {version}")
    if reserved != 0:
        raise ValueError(f"non-zero reserved field: {reserved}")
    if total_len != len(buf):
        raise ValueError(f"length mismatch: header={total_len}, actual={len(buf)}")
    body = buf[HEADER_SIZE:]
    actual_checksum = fnv1a64(body)
    if actual_checksum != checksum:
        raise ValueError(
            f"checksum mismatch: header={checksum:#018x}, actual={actual_checksum:#018x}"
        )

    pos = 0
    case_id, pos = _read_bytes(body, pos)
    profile, pos = _read_bytes(body, pos)
    cwd, pos = _read_bytes(body, pos)
    stdin, pos = _read_bytes(body, pos)
    argv, pos = _read_list(body, pos)
    envp, pos = _read_list(body, pos)
    fixture_count, pos = _read_u16(body, pos)
    fixtures: list[dict[str, Any]] = []
    for _ in range(fixture_count):
        if pos + 5 > len(body):
            raise ValueError("truncated fixture header")
        kind_code, mode = struct.unpack_from("<BI", body, pos)
        pos += 5
        if kind_code not in FIXTURE_CODE_TO_KIND:
            raise ValueError(f"unknown fixture kind code: {kind_code}")
        path, pos = _read_bytes(body, pos)
        data, pos = _read_bytes(body, pos)
        fixtures.append(
            {
                "kind": FIXTURE_CODE_TO_KIND[kind_code],
                "mode": mode,
                "path": path.decode("utf-8"),
                "data": data,
            }
        )
    if pos != len(body):
        raise ValueError(f"trailing bytes in payload: {len(body) - pos}")

    return {
        "version": version,
        "flags": flags,
        "rounds": rounds,
        "umask": umask,
        "case_id": case_id.decode("utf-8"),
        "profile": profile.decode("utf-8"),
        "cwd": cwd.decode("utf-8"),
        "stdin": stdin,
        "argv": [a.decode("utf-8") for a in argv],
        "envp": [e.decode("utf-8") for e in envp],
        "fixtures": fixtures,
    }


def payload_from_manifest_case(entry: dict[str, Any]) -> bytes:
    """Build a KMCP v1 payload directly from a manifest.toml case table."""
    fixtures_cfg = entry.get("fixtures", {})
    return encode_case_payload(
        case_id=entry["id"],
        profile=entry.get("profile", "kernel-min"),
        rounds=int(entry.get("rounds", 2)),
        umask=int(fixtures_cfg.get("umask", 0o022)),
        cwd=fixtures_cfg.get("cwd", "/"),
        stdin=fixtures_cfg.get("stdin", ""),
        argv=fixtures_cfg.get("argv", [entry["id"]]),
        envp=fixtures_cfg.get("envp", []),
        fixtures=fixtures_cfg.get("entries", []),
    )
