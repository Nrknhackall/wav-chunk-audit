"""Read-only RIFF/WAVE chunk boundary and size audit."""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path


def audit(data: bytes) -> list[str]:
    issues: list[str] = []
    if len(data) < 12:
        return ["file: truncated RIFF/WAVE header"]
    if data[:4] != b"RIFF":
        issues.append("file: missing RIFF signature")
    if data[8:12] != b"WAVE":
        issues.append("file: missing WAVE form type")
    declared = struct.unpack_from("<I", data, 4)[0]
    expected = declared + 8
    if expected != len(data):
        issues.append(f"file: RIFF size declares {expected} bytes including header; found {len(data)}")
    if expected < 12:
        return issues + ["file: RIFF size is smaller than the form header"]
    limit = min(expected, len(data))
    offset = 12
    chunks: list[bytes] = []
    while offset < limit:
        if limit - offset < 8:
            issues.append(f"offset {offset}: truncated chunk header ({limit - offset} bytes remain)")
            break
        chunk_id = data[offset:offset + 4]
        size = struct.unpack_from("<I", data, offset + 4)[0]
        chunks.append(chunk_id)
        start = offset + 8
        end = start + size
        if end > limit:
            issues.append(f"offset {offset}: chunk {chunk_id!r} declares {size} data bytes beyond RIFF boundary")
            break
        offset = end
        if size & 1:
            if offset >= limit:
                issues.append(f"offset {offset}: missing pad byte after odd-sized chunk {chunk_id!r}")
                break
            offset += 1
    if b"fmt " not in chunks:
        issues.append("file: missing fmt chunk")
    if b"data" not in chunks:
        issues.append("file: missing data chunk")
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit RIFF/WAVE chunk sizes and boundaries")
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        content = args.file.read_bytes()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    issues = audit(content)
    if issues:
        print("\n".join(issues))
        return 1
    print("WAV audit passed: RIFF size, chunk boundaries, fmt, and data chunks are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
