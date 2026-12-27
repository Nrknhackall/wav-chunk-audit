"""Read-only RIFF/WAVE chunk boundary and size audit."""
from __future__ import annotations

import argparse
import io
import struct
import sys
from pathlib import Path
from typing import BinaryIO


def _audit_stream(stream: BinaryIO, file_size: int) -> list[str]:
    issues: list[str] = []
    if file_size < 12:
        return ["file: truncated RIFF/WAVE header"]
    stream.seek(0)
    header = stream.read(12)
    if len(header) < 12:
        return ["file: truncated RIFF/WAVE header"]
    if header[:4] != b"RIFF":
        issues.append("file: missing RIFF signature")
    if header[8:12] != b"WAVE":
        issues.append("file: missing WAVE form type")
    declared = struct.unpack_from("<I", header, 4)[0]
    expected = declared + 8
    if expected != file_size:
        issues.append(f"file: RIFF size declares {expected} bytes including header; found {file_size}")
    if expected < 12:
        return issues + ["file: RIFF size is smaller than the form header"]
    limit = min(expected, file_size)
    offset = 12
    has_fmt = False
    has_data = False
    while offset < limit:
        if limit - offset < 8:
            issues.append(f"offset {offset}: truncated chunk header ({limit - offset} bytes remain)")
            break
        stream.seek(offset)
        chunk_header = stream.read(8)
        if len(chunk_header) < 8:
            issues.append(f"offset {offset}: truncated chunk header ({limit - offset} bytes remain)")
            break
        chunk_id = chunk_header[:4]
        size = struct.unpack_from("<I", chunk_header, 4)[0]
        has_fmt = has_fmt or chunk_id == b"fmt "
        has_data = has_data or chunk_id == b"data"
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
    if not has_fmt:
        issues.append("file: missing fmt chunk")
    if not has_data:
        issues.append("file: missing data chunk")
    return issues


def audit(data: bytes) -> list[str]:
    """Audit byte content while sharing the seek-based parser used for files."""
    return _audit_stream(io.BytesIO(data), len(data))


def audit_file(path: Path) -> list[str]:
    """Inspect a file by seeking over chunk payloads instead of loading them."""
    with path.open("rb") as stream:
        stream.seek(0, 2)
        file_size = stream.tell()
        return _audit_stream(stream, file_size)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit RIFF/WAVE chunk sizes and boundaries")
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        issues = audit_file(args.file)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if issues:
        print("\n".join(issues))
        return 1
    print("WAV audit passed: RIFF size, chunk boundaries, fmt, and data chunks are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
