"""Integrity-checked ZIP diagnostic package reading and causal trace analysis.

The uploader publishes an immutable artifact only after its size and SHA-256
match the values registered with the task.  This module is the read side:

  * the published file is opened once, checked against the *registered* size
    and digest, snapshotted and parsed from that snapshot, then the descriptor
    and path are re-checked.  Any change detected before, during or after
    parsing aborts the whole request, so callers never see a partial result;
  * every ZIP entry is decompressed exactly once, with a hard cumulative
    limit of 32 MiB (declared and actually read), which also validates entry
    CRCs so a corrupt archive is reported instead of partially parsed;
  * JSONL records are validated, duplicate event ids are merged only when
    their content is identical, and conflicting duplicates or parent cycles
    reject the query;
  * the first error on each branch is derived from parent/child causality,
    never from a cross-node timestamp comparison.  Independent error branches
    therefore have no unique first error, and a missing parent makes the
    conclusion incomplete.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import math
import os
import stat
import tempfile
import zipfile
import zlib
from typing import Any, BinaryIO

MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB, all entries together
MAX_ZIP_ENTRIES = 10_000
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
READ_SIZE = 1024 * 1024
JSONL_SUFFIXES = (".jsonl", ".ndjson")
SUPPORTED_COMPRESSION = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
    }
)
CORE_FIELDS = ("trace_id", "event_id", "parent_id", "node", "time", "status")

TIME_NOTE = (
    "节点时钟可能偏移；time 仅按日志原样展示，不用于跨节点判定先后。"
    "每条错误分支上的最早错误由父子因果关系确定。"
)


class DiagnosticsError(Exception):
    """Expected, reportable failure.  The caller must return no partial data."""

    def __init__(self, status_code: int, code: str, detail: str,
                 extra: dict | None = None):
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail
        self.extra = extra or {}

    def payload(self) -> dict:
        body = {"error": self.code, "detail": self.detail, "partial": False}
        body.update(self.extra)
        return body


def _meta(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _corrupt(detail: str) -> DiagnosticsError:
    return DiagnosticsError(422, "corrupt_zip", detail)


def _read_snapshot(fd: int, expected_size: int, expected_sha256: str,
                   spool: BinaryIO) -> None:
    """Copy the open descriptor to *spool* while hashing it.

    The descriptor is stat'ed before and after the copy; the spool is the
    exact byte stream that was hashed, so parsing it guarantees the result
    belongs to one artifact and not to a file that changed in between.
    """
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode):
        raise DiagnosticsError(500, "artifact_not_regular",
                               "published artifact is not a regular file")
    if before.st_size != expected_size:
        raise DiagnosticsError(
            409, "artifact_size_mismatch",
            "published artifact size does not match the registered size",
            {"expected_size": expected_size, "actual_size": before.st_size},
        )
    if before.st_size > MAX_ARTIFACT_BYTES:
        raise DiagnosticsError(
            413, "artifact_too_large",
            f"published artifact exceeds {MAX_ARTIFACT_BYTES} bytes",
        )

    digest = hashlib.sha256()
    total = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        try:
            buf = os.read(fd, READ_SIZE)
        except OSError as exc:
            raise DiagnosticsError(500, "artifact_unreadable",
                                   f"cannot read published artifact: {exc}")
        if not buf:
            break
        total += len(buf)
        if total > MAX_ARTIFACT_BYTES:
            raise DiagnosticsError(
                413, "artifact_too_large",
                f"published artifact exceeds {MAX_ARTIFACT_BYTES} bytes",
            )
        digest.update(buf)
        try:
            spool.write(buf)
        except OSError as exc:
            raise DiagnosticsError(
                500, "artifact_unreadable",
                f"cannot buffer published artifact for verification: {exc}",
            )

    after = os.fstat(fd)
    if _meta(before) != _meta(after) or total != before.st_size:
        raise DiagnosticsError(
            409, "artifact_changed",
            "published artifact changed while it was being verified",
        )
    actual = digest.hexdigest()
    if total != expected_size or actual != expected_sha256.lower():
        raise DiagnosticsError(
            409, "artifact_digest_mismatch",
            "published artifact does not match the registered SHA-256",
            {"expected_sha256": expected_sha256.lower(), "actual_sha256": actual},
        )


def _read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                budget: list[int], keep: bool = False) -> bytes:
    """Decompress one entry, enforcing the global uncompressed budget."""
    if info.flag_bits & 0x1:
        raise _corrupt(f"entry {info.filename!r} is encrypted")
    if info.compress_type not in SUPPORTED_COMPRESSION:
        raise _corrupt(
            f"entry {info.filename!r} uses unsupported compression method"
        )
    out = bytearray()
    try:
        with zf.open(info, "r") as src:
            while True:
                buf = src.read(READ_SIZE)
                if not buf:
                    break
                budget[0] += len(buf)
                if budget[0] > MAX_UNCOMPRESSED_BYTES:
                    raise DiagnosticsError(
                        413, "uncompressed_too_large",
                        "cumulative uncompressed ZIP content exceeds 32 MiB",
                        {"limit_bytes": MAX_UNCOMPRESSED_BYTES},
                    )
                if keep:
                    out.extend(buf)
    except DiagnosticsError:
        raise
    except (zipfile.BadZipFile, OSError, EOFError, ValueError,
            NotImplementedError, RuntimeError, zlib.error,
            lzma.LZMAError) as exc:
        raise _corrupt(f"cannot read ZIP entry {info.filename!r}: {exc}")
    return bytes(out)


def _parse_zip(spool: BinaryIO) -> list[dict]:
    """Validate every entry and return normalised JSONL records."""
    spool.seek(0)
    try:
        zf = zipfile.ZipFile(spool, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError,
            ValueError) as exc:
        raise _corrupt(f"not a readable ZIP archive: {exc}")

    records: list[dict] = []
    with zf:
        try:
            infos = zf.infolist()
        except (zipfile.BadZipFile, OSError, EOFError) as exc:
            raise _corrupt(f"cannot read ZIP directory: {exc}")
        if len(infos) > MAX_ZIP_ENTRIES:
            raise DiagnosticsError(
                413, "too_many_zip_entries",
                f"ZIP contains more than {MAX_ZIP_ENTRIES} entries",
            )
        declared = sum(i.file_size for i in infos if not i.is_dir())
        if declared > MAX_UNCOMPRESSED_BYTES:
            raise DiagnosticsError(
                413, "uncompressed_too_large",
                "declared cumulative uncompressed ZIP content exceeds 32 MiB",
                {"limit_bytes": MAX_UNCOMPRESSED_BYTES,
                 "declared_bytes": declared},
            )

        budget = [0]
        for info in infos:
            if info.is_dir():
                continue
            is_jsonl = info.filename.lower().endswith(JSONL_SUFFIXES)
            data = _read_entry(zf, info, budget, keep=is_jsonl)
            if not is_jsonl:
                continue
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise DiagnosticsError(
                    422, "invalid_jsonl",
                    f"{info.filename} is not valid UTF-8: {exc}",
                )
            for line_no, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise DiagnosticsError(
                        422, "invalid_jsonl",
                        f"{info.filename}:{line_no} is not valid JSON: {exc}",
                    )
                records.append(
                    _normalise(obj, f"{info.filename}:{line_no}")
                )

        if budget[0] > MAX_UNCOMPRESSED_BYTES:  # defensive; reads enforce it
            raise DiagnosticsError(
                413, "uncompressed_too_large",
                "cumulative uncompressed ZIP content exceeds 32 MiB",
                {"limit_bytes": MAX_UNCOMPRESSED_BYTES},
            )
    return records


def _record_error(where: str, detail: str) -> DiagnosticsError:
    return DiagnosticsError(422, "invalid_record", f"{where}: {detail}")


def _normalise(obj: Any, where: str) -> dict:
    """Validate one JSONL record, preserving unknown fields for display."""
    if not isinstance(obj, dict):
        raise _record_error(where, "record must be a JSON object")
    missing = [f for f in CORE_FIELDS if f not in obj]
    if missing:
        raise _record_error(where, f"missing fields: {', '.join(missing)}")
    for field in ("trace_id", "event_id", "node", "status"):
        value = obj[field]
        if not isinstance(value, str) or not value.strip():
            raise _record_error(where, f"{field} must be a non-empty string")
    parent_id = obj["parent_id"]
    if parent_id is not None and (
            not isinstance(parent_id, str) or not parent_id.strip()):
        raise _record_error(
            where, "parent_id must be null or a non-empty string")
    time = obj["time"]
    if isinstance(time, bool) or not isinstance(time, (str, int, float)):
        raise _record_error(where, "time must be a string or a number")
    if isinstance(time, float) and not math.isfinite(time):
        raise _record_error(where, "time must be finite")
    extra = {k: v for k, v in obj.items() if k not in CORE_FIELDS}
    return {
        "trace_id": obj["trace_id"],
        "event_id": obj["event_id"],
        "parent_id": parent_id,
        "node": obj["node"],
        "time": time,
        "status": obj["status"],
        "extra": extra,
        "where": where,
    }


def _fingerprint(record: dict) -> str:
    content = {k: record[k] for k in CORE_FIELDS}
    content["extra"] = record["extra"]
    return json.dumps(
        content, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        default=str,
    )


def _merge_record_list(records: list[dict], trace_id: str):
    """Merge duplicate event ids; reject content conflicts.

    Returns (nodes_by_id, merged_count).  Conflict details are attached to
    the raised error so the caller can report them without returning data.
    """
    nodes: dict[str, dict] = {}
    merged = 0
    conflicts: dict[str, list[str]] = {}
    for record in records:
        if record["trace_id"] != trace_id:
            continue
        event_id = record["event_id"]
        print_identity = _fingerprint(record)
        existing = nodes.get(event_id)
        if existing is None:
            nodes[event_id] = {
                "record": record,
                "fingerprint": print_identity,
                "occurrences": 1,
            }
        elif existing["fingerprint"] == print_identity:
            existing["occurrences"] += 1
            merged += 1
        else:
            conflicts.setdefault(event_id, []).append(record["where"])
            conflicts[event_id].append(existing["record"]["where"])
    if conflicts:
        raise DiagnosticsError(
            409, "conflicting_event_ids",
            "duplicate event_id records have different content;"
            " refusing to analyse the trace",
            {"conflicting_event_ids": sorted(conflicts)},
        )
    return nodes, merged


def _find_cycle(nodes: dict[str, dict]) -> list[str] | None:
    done: set[str] = set()
    for start in sorted(nodes):
        if start in done:
            continue
        path: list[str] = []
        seen: dict[str, int] = {}
        current = start
        while True:
            if current in done:
                break
            if current in seen:
                return path[seen[current]:]
            seen[current] = len(path)
            path.append(current)
            parent = nodes[current]["record"]["parent_id"]
            if parent is None or parent not in nodes:
                break
            current = parent
        done.update(path)
    return None


def _is_error(record: dict) -> bool:
    return record["status"].strip().lower() == "error"


def _node_payload(node: dict, **fields) -> dict:
    record = node["record"]
    payload = {
        "event_id": record["event_id"],
        "parent_id": record["parent_id"],
        "trace_id": record["trace_id"],
        "node": record["node"],
        "time": record["time"],
        "status": record["status"],
        "extra": record["extra"],
    }
    payload.update(fields)
    return payload


def build_trace(records: list[dict], trace_id: str) -> dict:
    """Build the causal tree for *trace_id* and mark branch-first errors."""
    nodes, merged = _merge_record_list(records, trace_id)
    if not nodes:
        raise DiagnosticsError(
            404, "trace_not_found",
            f"trace {trace_id!r} has no events in this package",
        )

    cycle = _find_cycle(nodes)
    if cycle:
        raise DiagnosticsError(
            409, "parent_cycle",
            "parent_id relationships form a cycle; refusing to analyse"
            " the trace",
            {"cycle": cycle},
        )

    missing_parents = []
    children: dict[str, list[str]] = {nid: [] for nid in nodes}
    roots: list[str] = []
    for event_id in sorted(nodes):
        node = nodes[event_id]
        parent = node["record"]["parent_id"]
        if parent in nodes:
            children[parent].append(event_id)
        else:
            roots.append(event_id)
            if parent is not None:
                missing_parents.append(
                    {"event_id": event_id, "parent_id": parent,
                     "node": node["record"]["node"]}
                )

    # Iterative depth-first walk.  Timestamps are never compared across
    # nodes: the earliest error on a path is the first error reached from
    # the root in parent/child order.
    details: dict[str, dict] = {}
    stack = [(root, 0, True, None) for root in reversed(roots)]
    while stack:
        event_id, depth, inherited_complete, inherited_error = stack.pop()
        record = nodes[event_id]["record"]
        parent = record["parent_id"]
        path_complete = inherited_complete and (
            parent is None or parent in nodes
        )
        error = _is_error(record)
        branch_first = error and inherited_error is None
        earliest = inherited_error or (event_id if error else None)
        details[event_id] = {
            "depth": depth,
            "path_complete": path_complete,
            "error": error,
            "branch_first_error": branch_first,
            "earliest_error_on_path": earliest,
            "missing_parent_id": (
                parent if parent is not None and parent not in nodes else None
            ),
        }
        for child in reversed(children.get(event_id, [])):
            stack.append((child, depth + 1, path_complete, earliest))

    # Aggregate error descendants bottom-up (deeper nodes first).
    subtree_errors = {nid: (1 if details[nid]["error"] else 0) for nid in nodes}
    for event_id in sorted(nodes, key=lambda n: details[n]["depth"],
                           reverse=True):
        parent = nodes[event_id]["record"]["parent_id"]
        if parent in subtree_errors:
            subtree_errors[parent] += subtree_errors[event_id]

    first_errors = []
    for event_id in sorted(nodes):
        info = details[event_id]
        if not info["branch_first_error"]:
            continue
        record = nodes[event_id]["record"]
        first_errors.append({
            "event_id": event_id,
            "node": record["node"],
            "time": record["time"],
            "path_complete": info["path_complete"],
            "error_events_on_branch": subtree_errors[event_id],
        })

    complete = not missing_parents
    uncertain = any(not e["path_complete"] for e in first_errors)
    unique_first = None
    if complete and not uncertain and len(first_errors) == 1:
        unique_first = first_errors[0]["event_id"]

    if missing_parents:
        status = "incomplete"
        message = (
            f"结论不完整：缺少 {len(missing_parents)} 个父事件，"
            "无法排除上游还有更早的错误。"
        )
        if len(first_errors) > 1:
            message += (
                f"已按现有因果链标出 {len(first_errors)} 条错误分支上最早的"
                " status=error 事件。"
            )
    elif not first_errors:
        status = "no_errors"
        message = "未发现 status=error 事件。"
    elif len(first_errors) > 1:
        status = "multiple_independent_branches"
        message = (
            f"存在 {len(first_errors)} 条互不依赖的错误分支，"
            "不能判定唯一首发；已分别标出每条分支上最早的错误。"
        )
    else:
        status = "unique"
        message = "所有错误都位于同一条因果分支上，首发错误唯一。"

    notes = []
    if missing_parents:
        notes.append(
            f"缺少 {len(missing_parents)} 个父事件，因果链不完整，"
            "无法排除上游还有更早的错误。"
        )
    if not first_errors:
        notes.append("未发现 status=error 事件。")
    elif len(first_errors) > 1:
        notes.append(
            f"存在 {len(first_errors)} 条互不依赖的错误分支，"
            "不能判定唯一首发；已分别标出每条分支上最早的错误。"
        )
    elif unique_first:
        notes.append("所有错误都位于同一条因果分支上，首发错误唯一。")
    elif uncertain:
        notes.append("最早错误所在分支的父链缺失，无法确认其为首发。")
    if merged:
        notes.append(f"已合并 {merged} 条内容相同的重复事件记录。")

    payload_events: list[dict] = []
    payload_by_id: dict[str, dict] = {}
    for event_id in sorted(nodes, key=lambda n: (details[n]["depth"], n)):
        info = details[event_id]
        event = _node_payload(
            nodes[event_id],
            depth=info["depth"],
            error=info["error"],
            branch_first_error=info["branch_first_error"],
            earliest_error_on_path=info["earliest_error_on_path"],
            path_complete=info["path_complete"],
            missing_parent_id=info["missing_parent_id"],
            occurrences=nodes[event_id]["occurrences"],
            children_ids=[],
        )
        payload_events.append(event)
        payload_by_id[event_id] = event
    for event_id in sorted(nodes):
        parent = nodes[event_id]["record"]["parent_id"]
        if parent in payload_by_id:
            payload_by_id[parent]["children_ids"].append(event_id)

    return {
        "trace_id": trace_id,
        "artifact_verified": True,
        "status": status,
        "conclusion": message,
        "event_count": len(nodes),
        "node_count": len({n["record"]["node"] for n in nodes.values()}),
        "nodes": sorted({n["record"]["node"] for n in nodes.values()}),
        "merged_duplicate_records": merged,
        "complete": complete,
        "missing_parents": missing_parents,
        "first_errors": first_errors,
        "independent_error_branches": len(first_errors),
        "unique_first_error": unique_first,
        "notes": notes,
        "node_clock_note": TIME_NOTE,
        "root_ids": roots,
        # Flat, depth-ordered events.  The client reconstructs the tree from
        # children_ids, so even a very deep trace never needs recursive JSON.
        "events": payload_events,
    }


def trace_index(records: list[dict]) -> list[dict]:
    """Summarise traces; flags conflicts/cycles without raising."""
    grouped: dict[str, list[dict]] = {}
    for record in records:
        grouped.setdefault(record["trace_id"], []).append(record)
    result = []
    for trace_id in sorted(grouped):
        group = grouped[trace_id]
        first_by_id: dict[str, dict] = {}
        conflict = False
        for record in group:
            event_id = record["event_id"]
            fingerprint = _fingerprint(record)
            existing = first_by_id.get(event_id)
            if existing is None:
                first_by_id[event_id] = {
                    "record": record, "fingerprint": fingerprint,
                }
            elif existing["fingerprint"] != fingerprint:
                conflict = True
        result.append({
            "trace_id": trace_id,
            "records": len(group),
            "event_count": len(first_by_id),
            "node_count": len({r["node"] for r in group}),
            "error_records": sum(1 for r in group if _is_error(r)),
            "has_conflicting_event_ids": conflict,
            "has_parent_cycle": (
                None if conflict else _find_cycle(first_by_id) is not None
            ),
        })
    return result


def read_artifact(path, expected_size: int,
                  expected_sha256: str) -> list[dict]:
    """Verify *path* against registered values and parse the same bytes.

    The artifact is copied to a private spool while being hashed; parsing
    operates on that spool, so a result can never mix bytes from two
    versions.  The path is re-checked after parsing; any observed change
    aborts the request instead of returning partial results.
    """
    expected_sha256 = expected_sha256.lower()
    with tempfile.TemporaryFile(mode="w+b") as spool:
        try:
            fd = os.open(
                str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            )
        except FileNotFoundError:
            raise DiagnosticsError(
                409, "artifact_missing",
                "published artifact is missing on disk",
            )
        except OSError as exc:
            raise DiagnosticsError(
                500, "artifact_unreadable",
                f"cannot open published artifact: {exc}",
            )
        try:
            initial = _meta(os.fstat(fd))
            _read_snapshot(fd, expected_size, expected_sha256, spool)
        finally:
            os.close(fd)

        try:
            on_disk = _meta(os.stat(str(path)))
        except FileNotFoundError:
            raise DiagnosticsError(
                409, "artifact_changed",
                "published artifact disappeared during verification",
            )
        except OSError as exc:
            raise DiagnosticsError(
                500, "artifact_unreadable",
                f"cannot stat published artifact: {exc}",
            )
        if on_disk != initial:
            raise DiagnosticsError(
                409, "artifact_changed",
                "published artifact changed during verification",
            )

        records = _parse_zip(spool)

        try:
            after = _meta(os.stat(str(path)))
        except FileNotFoundError:
            raise DiagnosticsError(
                409, "artifact_changed",
                "published artifact disappeared during parsing",
            )
        except OSError as exc:
            raise DiagnosticsError(
                500, "artifact_unreadable",
                f"cannot stat published artifact: {exc}",
            )
        if after != initial:
            raise DiagnosticsError(
                409, "artifact_changed",
                "published artifact changed while it was being parsed",
            )
        return records
