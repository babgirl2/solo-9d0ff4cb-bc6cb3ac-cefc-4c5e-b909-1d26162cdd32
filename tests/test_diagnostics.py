"""Diagnostics tests: integrity verification of the published artifact and
causal-chain analysis of JSONL events.

Each test publishes a real ZIP through the normal chunk upload + finalize
flow, then reads it back through the analysis API.
"""
import hashlib
import io
import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app import diagnostics
from app import main as main_mod
from app.main import CHUNK_SIZE, create_app


def make_client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path / "data"))


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def publish(client: TestClient, data: bytes, filename="diag.zip") -> str:
    r = client.post(
        "/api/tasks",
        json={"filename": filename, "size": len(data), "sha256": sha256(data)},
    )
    assert r.status_code == 201, r.text
    tid = r.json()["task_id"]
    for i in range(0, len(data), CHUNK_SIZE):
        chunk = data[i:i + CHUNK_SIZE]
        rr = client.put(f"/api/tasks/{tid}/chunks/{i // CHUNK_SIZE}", content=chunk)
        assert rr.status_code == 200, rr.text
    r = client.post(f"/api/tasks/{tid}/finalize")
    assert r.status_code == 200, r.text
    return tid


def zip_bytes(files: dict[str, bytes], compression=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def jsonl(records) -> bytes:
    return ("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n").encode()


def event(event_id, parent_id, node, time, status="ok", trace_id="t1", **extra):
    return {
        "trace_id": trace_id, "event_id": event_id, "parent_id": parent_id,
        "node": node, "time": time, "status": status, **extra,
    }


def get_trace(client, tid, trace_id):
    return client.get(f"/api/tasks/{tid}/traces/{trace_id}")


def causal_tree_data() -> bytes:
    """root -> a (error) -> a1 (error); root -> b (ok) -> b1 (error).

    Node clocks are deliberately inconsistent: the child errors carry
    earlier timestamps than their parents, so only causality can identify
    the branch-first errors.
    """
    records = [
        event("root", None, "gw-1", "2026-01-01T00:00:00Z"),
        event("a", "root", "api-1", "2026-01-01T00:00:10Z", "error"),
        event("a1", "a", "db-1", "2026-01-01T00:00:01Z", "error"),
        event("b", "root", "api-2", "2026-01-01T00:00:20Z"),
        event("b1", "b", "db-2", "2026-01-01T00:00:02Z", "error"),
        event("c", "root", "api-3", "2026-01-01T00:00:30Z"),
    ]
    return zip_bytes({"logs/trace.jsonl": jsonl(records)})


def test_trace_branch_first_errors_ignore_clock_skew(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())

    r = get_trace(c, tid, "t1")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["artifact_verified"] is True
    assert body["complete"] is True
    assert body["event_count"] == 6
    # Two independent branches under root, each with its own first error.
    firsts = {e["event_id"] for e in body["first_errors"]}
    assert firsts == {"a", "b1"}, body
    assert body["unique_first_error"] is None
    assert body["independent_error_branches"] == 2
    assert any("互不依赖" in n for n in body["notes"])

    flat = {e["event_id"]: e for e in body["events"]}
    assert flat["root"]["branch_first_error"] is False
    assert flat["a"]["branch_first_error"] is True
    assert flat["a1"]["branch_first_error"] is False
    assert flat["a1"]["earliest_error_on_path"] == "a"
    assert flat["b1"]["branch_first_error"] is True
    assert flat["a1"]["depth"] == 2
    assert flat["root"]["children_ids"] == ["a", "b", "c"]


def test_single_branch_unique_first_error(tmp_path):
    c = make_client(tmp_path)
    records = [
        event("root", None, "gw", "2026-01-01T00:00:00Z"),
        event("x", "root", "n1", "2026-01-01T00:00:05Z"),
        event("y", "x", "n2", "2026-01-01T00:00:01Z", "error"),
        event("z", "y", "n3", "2026-01-01T00:00:02Z", "error"),
    ]
    tid = publish(c, zip_bytes({"t.jsonl": jsonl(records)}))
    body = get_trace(c, tid, "t1").json()
    assert body["unique_first_error"] == "y"
    assert body["independent_error_branches"] == 1
    assert body["first_errors"][0]["error_events_on_branch"] == 2


def test_missing_parent_marks_incomplete(tmp_path):
    c = make_client(tmp_path)
    records = [
        event("root", None, "gw", "2026-01-01T00:00:00Z"),
        # parent "ghost" is not in the package
        event("orphan", "ghost", "n1", "2026-01-01T00:00:05Z", "error"),
        event("child", "orphan", "n2", "2026-01-01T00:00:06Z"),
    ]
    tid = publish(c, zip_bytes({"t.jsonl": jsonl(records)}))
    body = get_trace(c, tid, "t1").json()
    assert body["complete"] is False
    assert body["missing_parents"] == [
        {"event_id": "orphan", "parent_id": "ghost", "node": "n1"}
    ]
    assert body["first_errors"][0]["event_id"] == "orphan"
    assert body["first_errors"][0]["path_complete"] is False
    assert body["unique_first_error"] is None
    assert any("不完整" in n for n in body["notes"])
    starts = {e["event_id"]: e for e in body["events"]}
    orphan = starts["orphan"]
    assert orphan["path_complete"] is False
    assert orphan["missing_parent_id"] == "ghost"


def test_identical_duplicates_merged_conflicts_rejected(tmp_path):
    c = make_client(tmp_path)
    same = event("e1", None, "n1", "2026-01-01T00:00:00Z", "error")
    data = zip_bytes({
        "a.jsonl": jsonl([same, event("e2", "e1", "n2", "2026-01-01T00:00:01Z")]),
        "b.jsonl": jsonl([same]),  # identical duplicate, different file
    })
    tid = publish(c, data)
    body = get_trace(c, tid, "t1").json()
    assert body["event_count"] == 2
    assert body["merged_duplicate_records"] == 1
    flat = {e["event_id"]: e for e in body["events"]}["e1"]
    assert flat["occurrences"] == 2

    conflicted = dict(same, status="ok")
    data = zip_bytes({
        "a.jsonl": jsonl([same]),
        "b.jsonl": jsonl([conflicted]),
    })
    tid = publish(c, data, filename="conflict.zip")
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    body = r.json()
    assert body["error"] == "conflicting_event_ids"
    assert body["conflicting_event_ids"] == ["e1"]
    assert body["partial"] is False
    # List endpoint flags the conflict instead of returning analysis.
    lst = c.get(f"/api/tasks/{tid}/traces").json()["traces"]
    assert lst[0]["has_conflicting_event_ids"] is True


def test_parent_cycle_rejected(tmp_path):
    c = make_client(tmp_path)
    records = [
        event("e1", "e2", "n1", "2026-01-01T00:00:00Z"),
        event("e2", "e1", "n2", "2026-01-01T00:00:01Z", "error"),
    ]
    tid = publish(c, zip_bytes({"t.jsonl": jsonl(records)}))
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    body = r.json()
    assert body["error"] == "parent_cycle"
    assert set(body["cycle"]) == {"e1", "e2"}
    assert body["partial"] is False


def test_self_parent_cycle_rejected(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, zip_bytes({"t.jsonl": jsonl([
        event("e1", "e1", "n1", "2026-01-01T00:00:00Z"),
    ])}))
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409 and r.json()["error"] == "parent_cycle"


def test_trace_not_found(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, zip_bytes({"t.jsonl": jsonl([
        event("e1", None, "n1", "2026-01-01T00:00:00Z")])}))
    assert get_trace(c, tid, "nope").status_code == 404


def test_artifact_digest_mismatch_rejected(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())
    path = tmp_path / "data" / "published" / tid
    data = bytearray(path.read_bytes())
    data[-1] ^= 0xFF  # same size, different bytes
    path.write_bytes(bytes(data))
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    assert r.json()["error"] == "artifact_digest_mismatch"
    assert r.json()["partial"] is False
    assert c.get(f"/api/tasks/{tid}/traces").status_code == 409


def test_artifact_size_mismatch_rejected(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())
    path = tmp_path / "data" / "published" / tid
    path.write_bytes(path.read_bytes() + b"extra")
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    assert r.json()["error"] == "artifact_size_mismatch"


def test_artifact_changed_during_parse(tmp_path, monkeypatch):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())
    path = tmp_path / "data" / "published" / tid
    original_parse = diagnostics._parse_zip

    def parse_then_change(spool):
        records = original_parse(spool)
        data = bytearray(path.read_bytes())
        data[0] ^= 0xFF
        path.write_bytes(bytes(data))  # file changes while it is parsed
        return records

    monkeypatch.setattr(diagnostics, "_parse_zip", parse_then_change)
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    body = r.json()
    assert body["error"] == "artifact_changed"
    assert body["partial"] is False
    assert "events" not in body


def test_artifact_changed_after_verify_before_parse(tmp_path, monkeypatch):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())
    path = tmp_path / "data" / "published" / tid
    original_parse = diagnostics._parse_zip

    def change_then_parse(spool):
        moved = path.with_suffix(".moved")
        path.replace(moved)          # different inode at the path
        path.write_bytes(moved.read_bytes())
        return original_parse(spool)

    monkeypatch.setattr(diagnostics, "_parse_zip", change_then_parse)
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    assert r.json()["error"] == "artifact_changed"
    assert r.json()["partial"] is False


def test_corrupt_zip_rejected(tmp_path):
    c = make_client(tmp_path)
    payload = b"PK\x03\x04this is not really a zip" + b"\x00" * 200
    tid = publish(c, payload, filename="broken.zip")
    r = get_trace(c, tid, "t1")
    assert r.status_code == 422
    assert r.json()["error"] == "corrupt_zip"
    assert r.json()["partial"] is False
    assert c.get(f"/api/tasks/{tid}/traces").status_code == 422


def test_corrupt_entry_crc_rejected(tmp_path):
    c = make_client(tmp_path)
    data = zip_bytes({"t.jsonl": jsonl([event("e1", None, "n", "1")])},
                     compression=zipfile.ZIP_STORED)
    tid = publish(c, data)
    path = tmp_path / "data" / "published" / tid
    raw = bytearray(path.read_bytes())
    # Flip a byte of the stored JSON payload (after local header) and
    # re-register the size+hash so integrity passes but CRC fails.
    idx = raw.find(b'"e1"')
    raw[idx] ^= 0x01
    tampered = bytes(raw)
    conn = main_mod.connect(tmp_path / "data" / "uploader.db")
    try:
        conn.execute(
            "UPDATE tasks SET size = ?, sha256 = ? WHERE id = ?",
            (len(tampered), sha256(tampered), tid),
        )
    finally:
        conn.close()
    path.write_bytes(tampered)
    r = get_trace(c, tid, "t1")
    assert r.status_code == 422
    assert r.json()["error"] == "corrupt_zip"


def test_uncompressed_budget_declared(tmp_path):
    c = make_client(tmp_path)
    big = b"x" * (diagnostics.MAX_UNCOMPRESSED_BYTES + 1)
    data = zip_bytes({"big.bin": big, "t.jsonl": jsonl([
        event("e1", None, "n", "1", "error")])})
    assert len(data) < diagnostics.MAX_UNCOMPRESSED_BYTES  # highly compressible
    tid = publish(c, data, filename="big.zip")
    r = get_trace(c, tid, "t1")
    assert r.status_code == 413
    assert r.json()["error"] == "uncompressed_too_large"
    assert r.json()["partial"] is False


def test_uncompressed_budget_counts_non_jsonl_actual_bytes(tmp_path):
    """The per-entry read loop, not just declared sizes, enforces the limit."""
    c = make_client(tmp_path)
    data = zip_bytes(
        {"big.bin": b"y" * 2048}, compression=zipfile.ZIP_STORED)
    tid = publish(c, data)
    original = diagnostics.MAX_UNCOMPRESSED_BYTES
    diagnostics.MAX_UNCOMPRESSED_BYTES = 1024
    try:
        # No JSONL records at all: without a budget failure this would
        # return an empty trace list rather than an error.
        r = c.get(f"/api/tasks/{tid}/traces")
    finally:
        diagnostics.MAX_UNCOMPRESSED_BYTES = original
    assert r.status_code == 413
    assert r.json()["error"] == "uncompressed_too_large"


def test_invalid_jsonl_rejected_without_partial(tmp_path):
    c = make_client(tmp_path)
    data = zip_bytes({"t.jsonl": jsonl([event("e1", None, "n", "1")])
                      + b"{not json}\n"})
    tid = publish(c, data)
    r = get_trace(c, tid, "t1")
    assert r.status_code == 422
    assert r.json()["error"] == "invalid_jsonl"
    assert "events" not in r.json()


def test_invalid_record_rejected(tmp_path):
    c = make_client(tmp_path)
    broken = {"trace_id": "t1", "event_id": "e1", "node": "n"}
    tid = publish(c, zip_bytes({"t.jsonl": jsonl([broken])}))
    r = get_trace(c, tid, "t1")
    assert r.status_code == 422
    assert r.json()["error"] == "invalid_record"
    assert "parent_id" in r.json()["detail"]


def test_non_jsonl_entries_ignored_and_extra_fields_preserved(tmp_path):
    c = make_client(tmp_path)
    data = zip_bytes({
        "meta/readme.txt": b"hello",
        "logs/t.jsonl": jsonl([
            event("e1", None, "n1", "2026-01-01T00:00:00Z",
                  service="api", latency_ms=12)]),
    })
    tid = publish(c, data)
    body = get_trace(c, tid, "t1").json()
    node = body["events"][0]
    assert node["extra"] == {"service": "api", "latency_ms": 12}


def test_trace_list_and_filters(tmp_path):
    c = make_client(tmp_path)
    data = zip_bytes({"a.jsonl": jsonl([
        event("e1", None, "n1", "1", "error", trace_id="t1"),
        event("e2", None, "n2", "2", trace_id="t2"),
    ])})
    tid = publish(c, data)
    traces = c.get(f"/api/tasks/{tid}/traces").json()["traces"]
    assert [t["trace_id"] for t in traces] == ["t1", "t2"]
    by_id = {t["trace_id"]: t for t in traces}
    assert by_id["t1"]["error_records"] == 1
    assert by_id["t1"]["node_count"] == 1
    # Requesting t1 must not leak t2's events.
    body = get_trace(c, tid, "t1").json()
    assert body["event_count"] == 1


def test_unpublished_task_not_analyzable(tmp_path):
    c = make_client(tmp_path)
    r = c.post("/api/tasks", json={
        "filename": "x.zip", "size": 1, "sha256": sha256(b"x")})
    tid = r.json()["task_id"]
    assert c.get(f"/api/tasks/{tid}/traces").status_code == 409
    assert get_trace(c, tid, "t1").status_code == 409
    assert get_trace(c, "0" * 32, "t1").status_code == 404


def test_artifact_missing(tmp_path):
    c = make_client(tmp_path)
    tid = publish(c, causal_tree_data())
    (tmp_path / "data" / "published" / tid).unlink()
    r = get_trace(c, tid, "t1")
    assert r.status_code == 409
    assert r.json()["error"] == "artifact_missing"


def test_deep_chain_has_no_recursion_limit(tmp_path):
    c = make_client(tmp_path)
    count = 3000
    records = [
        event(f"e{i}", None if i == 0 else f"e{i - 1}",
              f"n{i % 5}", str(i), "error" if i == count - 1 else "ok")
        for i in range(count)
    ]
    tid = publish(c, zip_bytes({"deep.jsonl": jsonl(records)}))
    body = get_trace(c, tid, "t1").json()
    assert body["event_count"] == count
    assert body["unique_first_error"] == f"e{count - 1}"
    depths = [e["depth"] for e in body["events"]]
    assert max(depths) == count - 1


def test_index_page_contains_trace_ui(tmp_path):
    c = make_client(tmp_path)
    r = c.get("/")
    assert r.status_code == 200
    assert "trace_id" in r.text and "32 MiB" in r.text
