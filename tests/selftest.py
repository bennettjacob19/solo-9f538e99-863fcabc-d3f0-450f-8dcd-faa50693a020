"""End-to-end style tests for the cold-volume recovery service.

Run with the project root on PYTHONPATH and a stdlib-only test runner::

    python -m tests.selftest          # or: python tests/selftest.py
"""

from __future__ import annotations

import io
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import merkle  # noqa: E402
from app.store import (  # noqa: E402
    BODY_MISMATCH, PENDING, PROOF_INVALID, VERIFIED, RecoveryError,
    RecoveryStore, StorageError, VerifiedError,
)
from app.web import create_app  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} {detail}")


def make_chunks(n: int, size: int = 64) -> list[bytes]:
    return [f"log-chunk-{i:04d}".encode().ljust(size, b".") for i in range(n)]


def proof_for(levels, level, index):
    path, idx = [], index
    for lev in range(level, len(levels) - 1):
        path.append(levels[lev][idx ^ 1])
        idx //= 2
    return path


# ---------------------------------------------------------------- merkle math
def test_merkle_math() -> None:
    print("[merkle math]")
    check("power of two predicate",
          merkle.is_power_of_two(1) and merkle.is_power_of_two(4096)
          and not merkle.is_power_of_two(0) and not merkle.is_power_of_two(6))
    check("height", merkle.tree_height(16) == 4
          and merkle.tree_height(2) == 1)
    chunks = make_chunks(8)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]

    # valid proof at every level/index authenticates
    ok = True
    for level in range(4):
        for idx in range(1 << (3 - level)):
            p = proof_for(levels, level, idx)
            ok &= merkle.verify_subtree_proof(
                8, level, idx, levels[level][idx], p, root)
            lo, hi = merkle.subtree_span(8, level, idx)
            ok &= (lo, hi) == (idx * (1 << level), (idx + 1) * (1 << level))
    check("every subtree proof verifies + spans correct", ok)

    # tampered digest fails
    bad = bytes(x ^ 0x01 for x in levels[2][0])
    check("tampered subtree digest rejected",
          not merkle.verify_subtree_proof(
              8, 2, 0, bad, proof_for(levels, 2, 0), root))
    # wrong path length rejected
    try:
        merkle.verify_subtree_proof(8, 2, 0, levels[2][0], [], root)
        check("short path rejected", False)
    except merkle.MerkleError:
        check("short path rejected", True)
    # leaf-vs-node domain separation: internal hash cannot equal a leaf hash
    check("domain separation holds",
          merkle.leaf_digest(levels[1][0]) != levels[2][0])


# --------------------------------------------------------------- store rules
def fresh_store() -> RecoveryStore:
    tmp = tempfile.mkdtemp(prefix="recovery-test-")
    return RecoveryStore(tmp)


def test_store_lifecycle() -> None:
    print("[store lifecycle]")
    st = fresh_store()
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]

    for bad_n in (0, 3, 7, 4097, 1):
        try:
            st.initialize(bad_n, root.hex())
            check(f"reject leaf_count={bad_n}", False)
        except RecoveryError:
            check(f"reject leaf_count={bad_n}", True)
    try:
        st.initialize(8, "abc")
        check("reject bad root hex", False)
    except RecoveryError:
        check("reject bad root hex", True)
    st.initialize(n, root.hex())
    try:
        st.initialize(n, root.hex())
        check("double init rejected", False)
    except RecoveryError:
        check("double init rejected", True)

    # proof for subtree L2#0 (leaves 0..3) arrives BEFORE bodies
    p = proof_for(levels, 2, 0)
    rep = st.upload_proof(2, 0, levels[2][0], p)
    check("early proof is pending", rep["status"] == PENDING)
    check("proof before bodies does zero digest reads",
          rep["digest_reads"] == 0)

    # upload leaves 0..2: subtree still pending, nothing downloadable
    for i in range(3):
        r = st.upload_chunk(i, chunks[i])
        check(f"chunk {i} not verified yet", not r["verified_now"])
    try:
        st.open_verified_body(0)
        check("download blocked while incomplete", False)
    except RecoveryError:
        check("download blocked while incomplete", True)

    # last body completes subtree -> verified, downloads open
    r = st.upload_chunk(3, chunks[3])
    check("completing body verifies subtree", r["verified_now"]
          and st.leaf_is_verified(0) and st.leaf_is_verified(3))
    check("read budget 4h respected per chunk",
          r["digest_reads"] <= 4 * st.height)
    check("no stored body was re-read", st.counters["body_rereads_total"] == 0)
    check("download returns exact bytes",
          st.open_verified_body(2) == chunks[2])

    # verified chunk cannot be overwritten
    try:
        st.upload_chunk(0, b"nope")
        check("verified overwrite rejected", False)
    except VerifiedError:
        check("verified overwrite rejected", True)


def test_mismatch_and_repair() -> None:
    print("[mismatch + repair]")
    st = fresh_store()
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    st.initialize(n, root.hex())

    # bodies first, then proof: upload a tampered chunk 0
    bad0 = b"tampered-body!!" + bytes(48)
    st.upload_chunk(0, bad0)
    for i in range(1, n):
        st.upload_chunk(i, chunks[i])
    p = proof_for(levels, 1, 0)  # leaves 0..1
    rep = st.upload_proof(1, 0, levels[1][0], p)
    check("digest mismatch flagged on range", rep["status"] == BODY_MISMATCH)
    states = {s["index"]: s for s in st.leaf_states()}
    check("leaf range marked mismatch",
          states[0]["status"] == "mismatch" and states[1]["status"] == "mismatch")
    check("mismatched range not downloadable",
          not st.leaf_is_verified(0))

    # invalid proof (bad path) marks the range proof_invalid
    bad_path = [bytes(32)] + p[1:]
    rep = st.upload_proof(1, 1, levels[1][1], bad_path)
    check("invalid proof rejected + marked", rep["status"] == PROOF_INVALID)
    check("invalid proof still zero digest reads", rep["digest_reads"] == 0)

    # re-upload the good unverified chunk 0 -> anchor flips to verified
    before = st.counters["chunk_overwrites"]
    rep = st.upload_chunk(0, chunks[0])
    check("unverified chunk re-upload accepted",
          st.counters["chunk_overwrites"] == before + 1)
    check("repair flips subtree to verified", rep["verified_now"])
    check("mismatch cleared",
          all(s["status"] != "mismatch" for s in st.leaf_states()
              if s["index"] in (0, 1)))
    check("repaired body exact", st.open_verified_body(0) == chunks[0])

    # replacing an unverified chunk does not corrupt sibling state
    st2 = fresh_store()
    st2.initialize(n, root.hex())
    st2.upload_chunk(0, bad0)
    st2.upload_chunk(0, chunks[0])  # overwrite while unverified
    st2.upload_chunk(1, chunks[1])
    st2.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    check("overwrite path ends verified", st2.leaf_is_verified(0))


def test_read_budget_and_no_body_reread() -> None:
    print("[read budget + no body re-read]")
    n = 4096
    st = fresh_store()
    chunks = make_chunks(n, size=32)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex())
    h = st.height
    check("height of 4096 leaves", h == 12)

    # plant a sentinel: any read of a stored body file during upload fails
    real_open = io.open
    bodies = st.bodies_dir

    def guarded_open(file, mode="r", *a, **kw):
        if str(file).startswith(str(bodies)) and any(
                ch in mode for ch in ("r", "+")):
            raise AssertionError(f"stored body was re-opened: {file} mode={mode}")
        return real_open(file, mode, *a, **kw)

    import builtins
    builtins.open = guarded_open
    try:
        observed = []
        # fill leaves 0..511; measure every upload
        for i in range(512):
            r = st.upload_chunk(i, chunks[i])
            observed.append(r["digest_reads"])
        # one mid-tree overwrite of an unverified leaf
        st.upload_chunk(10, chunks[10])
    finally:
        builtins.open = real_open

    check("all uploads within 4h budget", max(observed) <= 4 * h)
    check("actual reads <= h (one sibling per level)", max(observed) <= h)
    check("body re-read counter stays zero",
          st.counters["body_rereads_total"] == 0)

    # whole-root proof completes the entire volume once all bodies exist
    for i in range(512, n):
        st.upload_chunk(i, chunks[i])
    rep = st.upload_proof(h, 0, levels[-1][0], [])
    check("root-level proof verifies full volume", rep["status"] == VERIFIED)
    check("every leaf verified",
          all(s["status"] == "verified" for s in st.leaf_states()))


def test_persistence_across_restart() -> None:
    print("[persistence across restart]")
    data_dir = tempfile.mkdtemp(prefix="recovery-restart-")
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)

    st = RecoveryStore(data_dir)
    st.initialize(n, levels[-1][0].hex())
    st.upload_proof(2, 1, levels[2][1], proof_for(levels, 2, 1))  # leaves 4..7
    for i in (4, 5, 7):  # note 6 missing: pending survives restart
        st.upload_chunk(i, chunks[i])
    st.upload_chunk(0, chunks[0])  # unverified, no anchor
    reads_before = st.counters["digest_reads_total"]
    st.close()

    st2 = RecoveryStore(data_dir)
    check("root survives restart", st2.root_hex == levels[-1][0].hex())
    check("counters survive restart",
          st2.counters["digest_reads_total"] == reads_before)
    check("verified/pending anchors survive restart",
          {r["index"]: r["status"] for r in st2.subtree_rows()
           if r["level"] == 2} == {1: PENDING})
    check("bodies (unverified too) survive restart",
          st2.committed_body_path(0) is not None
          and st2.committed_body_path(0).is_file()
          and st2.committed_body_path(6) is None)

    # resume: supply missing chunk 6, subtree verifies without re-reading 4/5/7
    before_reread = st2.counters["body_rereads_total"]
    rep = st2.upload_chunk(6, chunks[6])
    check("resumed upload verifies subtree", rep["verified_now"])
    check("resume never re-reads earlier bodies",
          st2.counters["body_rereads_total"] == before_reread == 0)
    check("unverified leaf 0 still resumable",
          not st2.leaf_is_verified(0))
    st2.close()


# ------------------------------------------------------- crash consistency
def test_disk_write_failure() -> None:
    print("[disk-write failure: staging errors leave committed state intact]")
    st = fresh_store()
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex())

    def broken_stage(name, data):
        raise OSError("ENOSPC: no space left on device")

    # A) first upload fails while staging -> still missing, nothing counted
    st._stage_body = broken_stage  # type: ignore[assignment]
    try:
        st.upload_chunk(0, chunks[0])
        check("staging failure raises", False)
    except StorageError:
        check("staging failure raises", True)
    del st._stage_body  # type: ignore[attr-defined]
    states = {s["index"]: s["status"] for s in st.leaf_states()}
    check("failed first upload still missing", states[0] == "missing")
    check("no committed body pairing", st.committed_body_path(0) is None)
    check("no stray body files", list(st.bodies_dir.iterdir()) == [])
    check("counters untouched by failed upload",
          st.counters["chunk_uploads"] == 0
          and st.counters["digest_reads_total"] == 0)

    # B) good upload commits, then a failing re-upload keeps the old body
    st.upload_chunk(0, chunks[0])
    v2 = b"version-2-should-never-stick".ljust(64, b"!")
    st._stage_body = broken_stage  # type: ignore[assignment]
    try:
        st.upload_chunk(0, v2)
        check("re-upload staging failure raises", False)
    except StorageError:
        check("re-upload staging failure raises", True)
    del st._stage_body  # type: ignore[attr-defined]
    check("re-upload failure keeps last committed body",
          st.committed_body_path(0).read_bytes() == chunks[0])
    check("upload counter not advanced by failure",
          st.counters["chunk_uploads"] == 1)

    # C) end-to-end: the retained body is the one that verifies + downloads
    for i in range(1, n):
        st.upload_chunk(i, chunks[i])
    rep = st.upload_proof(2, 0, levels[-1][0], [])
    check("root proof verifies after failed re-upload",
          rep["status"] == VERIFIED)
    check("download returns the committed body",
          st.open_verified_body(0) == chunks[0])


def test_commit_failure_rolls_back() -> None:
    print("[commit failure: rolled back, never adopted by later commits]")
    st = fresh_store()
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex())
    for i in range(3):
        st.upload_chunk(i, chunks[i])
    uploads_before = st.counters["chunk_uploads"]
    reads_before = st.counters["digest_reads_total"]

    def fail_commit():
        raise sqlite3.OperationalError("simulated commit failure")

    st._commit_tx = fail_commit  # type: ignore[assignment]
    try:
        st.upload_chunk(3, chunks[3])
        check("commit failure surfaces as StorageError", False)
    except StorageError:
        check("commit failure surfaces as StorageError", True)
    del st._commit_tx  # type: ignore[attr-defined]

    states = {s["index"]: s["status"] for s in st.leaf_states()}
    check("chunk of failed commit stays missing", states[3] == "missing")
    check("no body pairing from failed commit",
          st.committed_body_path(3) is None)
    check("staged body discarded after rollback",
          all(not p.name.startswith("00000003")
              for p in st.bodies_dir.iterdir()))
    check("counters reflect committed results only",
          st.counters["chunk_uploads"] == uploads_before
          and st.counters["digest_reads_total"] == reads_before)

    # The service kept running: the next proof upload must commit its own
    # work only -- the failed chunk upload must not come along for the ride.
    rep = st.upload_proof(1, 1, levels[1][1], proof_for(levels, 1, 1))
    check("proof after failed commit stays pending (bug would verify)",
          rep["status"] == PENDING)
    check("proof itself committed fine", st.counters["proof_uploads"] == 1)
    check("failed upload still invisible",
          st.leaf_states()[3]["status"] == "missing"
          and not st.leaf_is_verified(3))

    # Restart: the failed upload must not materialize from the DB either.
    data_dir = st.data_dir
    st.close()
    st2 = RecoveryStore(data_dir)
    check("failed upload absent after restart",
          st2.leaf_states()[3]["status"] == "missing"
          and st2.counters["chunk_uploads"] == uploads_before)
    rep = st2.upload_chunk(3, chunks[3])
    check("re-upload after failure verifies subtree", rep["verified_now"])
    st2.close()


def _child_upload_then_exit(data_dir: str, idx: int, body: bytes,
                            mode: str) -> None:
    """Child process: upload one chunk and die at the commit boundary."""
    st = RecoveryStore(data_dir)
    if mode == "before":
        st._commit_tx = lambda: os._exit(31)  # type: ignore[assignment]
    else:
        orig_commit = st._commit_tx

        def commit_then_exit():
            orig_commit()
            os._exit(32)

        st._commit_tx = commit_then_exit  # type: ignore[assignment]
    try:
        st.upload_chunk(idx, body)
    finally:
        os._exit(0)


def _run_child(ctx, data_dir, idx, body, mode) -> int:
    p = ctx.Process(
        target=_child_upload_then_exit, args=(data_dir, idx, body, mode)
    )
    p.start()
    p.join(60)
    return p.exitcode


def test_process_exit_around_commit() -> None:
    print("[process exit before/after commit]")
    ctx = multiprocessing.get_context("fork")
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    data_dir = tempfile.mkdtemp(prefix="recovery-exit-")
    st = RecoveryStore(data_dir)
    st.initialize(n, levels[-1][0].hex())
    st.close()

    # exit BEFORE commit, first upload -> still missing, orphan reclaimed
    code = _run_child(ctx, data_dir, 0, chunks[0], "before")
    check("child died at commit point", code == 31)
    st = RecoveryStore(data_dir)
    check("uncommitted first upload is missing",
          st.leaf_states()[0]["status"] == "missing")
    check("staged orphan reclaimed at restart",
          list(st.bodies_dir.iterdir()) == [])
    check("counters not advanced", st.counters["chunk_uploads"] == 0)
    st.close()

    # exit AFTER commit (receipt lost) -> new body retained
    code = _run_child(ctx, data_dir, 0, chunks[0], "after")
    check("child died after commit", code == 32)
    st = RecoveryStore(data_dir)
    check("committed upload survives restart",
          st.leaf_states()[0]["status"] == "stored")
    check("committed body retained",
          st.committed_body_path(0).read_bytes() == chunks[0])
    check("committed counter retained", st.counters["chunk_uploads"] == 1)
    st.close()

    # overwrite + exit BEFORE commit -> previously committed body kept
    v2 = b"overwrite-v2".ljust(64, b"~")
    code = _run_child(ctx, data_dir, 0, v2, "before")
    check("child died before overwrite commit", code == 31)
    st = RecoveryStore(data_dir)
    check("aborted overwrite keeps previous committed body",
          st.committed_body_path(0).read_bytes() == chunks[0])
    check("staged v2 reclaimed, exactly one body file",
          len(list(st.bodies_dir.iterdir())) == 1)
    check("digest still pairs the old body",
          st._get_digest(0, 0, count=False) == merkle.leaf_digest(chunks[0]))
    st.close()

    # overwrite + exit AFTER commit -> new version kept, digest pairs it
    code = _run_child(ctx, data_dir, 0, v2, "after")
    check("child died after overwrite commit", code == 32)
    st = RecoveryStore(data_dir)
    check("committed overwrite keeps new body",
          st.committed_body_path(0).read_bytes() == v2)
    check("old generation reclaimed, exactly one body file",
          len(list(st.bodies_dir.iterdir())) == 1)
    check("digest pairs the new body",
          st._get_digest(0, 0, count=False) == merkle.leaf_digest(v2))
    # repair back to the sealed content and verify end-to-end
    st.upload_chunk(0, chunks[0])
    for i in range(1, n):
        st.upload_chunk(i, chunks[i])
    rep = st.upload_proof(2, 0, levels[-1][0], [])
    check("volume verifies after crash cycles", rep["status"] == VERIFIED)
    check("download exact after crash cycles",
          st.open_verified_body(0) == chunks[0])
    st.close()


def test_legacy_volume_migration() -> None:
    print("[legacy volume migration]")
    data_dir = Path(tempfile.mkdtemp(prefix="recovery-legacy-"))
    bodies = data_dir / "bodies"
    bodies.mkdir(parents=True)
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)

    # Hand-build a pre-upgrade volume: fixed-name bodies, digests, no
    # bodies table. Chunk 2's file is a crash leftover (no committed
    # digest); chunk 3 left a stale staging tmp file.
    (bodies / "00000000.bin").write_bytes(chunks[0])
    (bodies / "00000001.bin").write_bytes(chunks[1])
    (bodies / "00000002.bin").write_bytes(b"orphan-never-committed")
    (bodies / "00000003.bin.tmp").write_bytes(b"partial-stage")
    conn = sqlite3.connect(data_dir / "recovery.db")
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE digests (level INTEGER NOT NULL, idx INTEGER NOT NULL,
            digest BLOB NOT NULL, PRIMARY KEY (level, idx));
        CREATE TABLE anchors (level INTEGER NOT NULL, idx INTEGER NOT NULL,
            status TEXT NOT NULL, digest BLOB NOT NULL,
            path_json TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL,
            PRIMARY KEY (level, idx));
        CREATE TABLE counters (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
    """)
    conn.executemany("INSERT INTO meta VALUES(?, ?)", [
        ("leaf_count", str(n)), ("root", levels[-1][0].hex()),
        ("created_at", "1.0"),
    ])
    conn.execute("INSERT INTO digests VALUES(0, 0, ?)", (leaves[0],))
    conn.execute("INSERT INTO digests VALUES(0, 1, ?)", (leaves[1],))
    conn.execute("INSERT INTO digests VALUES(1, 0, ?)", (levels[1][0],))
    conn.execute("INSERT INTO counters VALUES('chunk_uploads', 2)")
    conn.commit()
    conn.close()

    st = RecoveryStore(data_dir)
    states = {s["index"]: s["status"] for s in st.leaf_states()}
    check("legacy bodies adopted from committed digests",
          states[0] == "stored" and states[1] == "stored")
    check("uncommitted legacy file treated as missing",
          states[2] == "missing")
    check("orphan body reclaimed", not (bodies / "00000002.bin").exists())
    check("stale staging file reclaimed",
          not (bodies / "00000003.bin.tmp").exists())
    check("legacy counters survive", st.counters["chunk_uploads"] == 2)
    check("adopted pairing kept on disk",
          st.committed_body_path(0).name == "00000000.bin")

    # The adopted volume is fully usable: finish it and verify end-to-end.
    st.upload_chunk(2, chunks[2])
    st.upload_chunk(3, chunks[3])
    rep = st.upload_proof(2, 0, levels[-1][0], [])
    check("legacy volume verifies end-to-end", rep["status"] == VERIFIED)
    check("legacy body downloads byte-exact",
          st.open_verified_body(1) == chunks[1])
    st.close()


def test_committed_body_file_vanishes() -> None:
    print("[committed body file lost -> rollback to missing at restart]")
    st = fresh_store()
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    st.initialize(n, levels[-1][0].hex())
    for i in range(n):
        st.upload_chunk(i, chunks[i])
    st.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    check("subtree verified before loss", st.leaf_is_verified(0))
    victim = st.committed_body_path(1)
    victim.unlink()  # external damage to a committed body
    data_dir = st.data_dir
    st.close()

    st2 = RecoveryStore(data_dir)
    states = {s["index"]: s["status"] for s in st2.leaf_states()}
    check("lost committed body rolls back to missing",
          states[1] == "missing")
    check("sibling body unaffected", states[0] == "stored")
    check("anchor downgraded off verified", not st2.leaf_is_verified(0))
    check("anchor now pending",
          {r["index"]: r["status"] for r in st2.subtree_rows()
           if r["level"] == 1}[0] == PENDING)
    check("unrelated subtree digest intact",
          st2._get_digest(1, 1, count=False) == levels[1][1])
    rep = st2.upload_chunk(1, chunks[1])
    check("re-upload re-verifies subtree",
          rep["verified_now"] and st2.leaf_is_verified(0))
    st2.close()



def test_flask_end_to_end() -> None:
    print("[flask end-to-end + restart]")
    data_dir = tempfile.mkdtemp(prefix="recovery-web-")
    app = create_app(data_dir)
    client = app.test_client()

    check("healthz", client.get("/healthz").get_json()["ok"])
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0].hex()

    r = client.post("/init", json={"leaf_count": n, "root": root})
    check("init json", r.status_code == 200 and r.get_json()["ok"])
    r = client.post("/init", json={"leaf_count": n, "root": root})
    check("re-init refused", r.status_code == 400)
    r = client.post("/init", json={"leaf_count": 6, "root": root})
    check("non-power-of-two refused at HTTP layer", r.status_code == 400)

    # proofs first
    for j in range(2):
        r = client.post("/proofs", json={
            "level": 2, "index": j,
            "digest": levels[2][j].hex(),
            "path": [p.hex() for p in proof_for(levels, 2, j)],
        }, headers={"Accept": "application/json"})
        check(f"proof L2#{j} pending",
              r.status_code == 200
              and r.get_json()["report"]["status"] == PENDING)

    # bodies via multipart
    for i, body in enumerate(chunks):
        r = client.post(
            "/chunks",
            data={"index": str(i),
                  "body": (io.BytesIO(body), f"chunk_{i}.bin")},
            content_type="multipart/form-data",
            headers={"X-Requested-With": "fetch"},
        )
        check(f"chunk {i} upload 2xx", r.status_code == 200)
    snap = client.get("/snapshot").get_json()
    check("all verified via proofs-first",
          snap["counts"]["verified"] == n)

    # download works and is exact
    r = client.get("/download/3")
    check("verified download 200 + exact",
          r.status_code == 200 and r.data == chunks[3])
    r = client.get("/download/999",
                   headers={"X-Requested-With": "fetch"})
    check("out-of-range download refused", r.status_code == 403)

    # verified overwrite -> 409
    r = client.post(
        "/chunks",
        data={"index": "0", "body": (io.BytesIO(b"x"), "x.bin")},
        content_type="multipart/form-data",
        headers={"X-Requested-With": "fetch"},
    )
    check("verified overwrite HTTP 409", r.status_code == 409)

    # HTML page renders
    r = client.get("/")
    check("status page renders", r.status_code == 200
          and "冷卷 Merkle 恢复台".encode() in r.data)

    # simulate process restart: new app, same data directory
    app.extensions["recovery_store"].close()
    app2 = create_app(data_dir)
    c2 = app2.test_client()
    snap = c2.get("/snapshot").get_json()
    check("state survives app restart", snap["counts"]["verified"] == n)
    check("counters survive app restart",
          snap["counters"]["chunk_uploads"] == n)
    r = c2.get("/download/0")
    check("download after restart exact", r.data == chunks[0])
    app2.extensions["recovery_store"].close()


def test_flask_storage_error() -> None:
    print("[flask: storage failure -> 500, committed state unchanged]")
    data_dir = tempfile.mkdtemp(prefix="recovery-web-fail-")
    app = create_app(data_dir)
    client = app.test_client()
    store = app.extensions["recovery_store"]
    n = 4
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    r = client.post("/init", json={"leaf_count": n,
                                   "root": levels[-1][0].hex()})
    check("init ok", r.status_code == 200)

    def fail_commit():
        raise sqlite3.OperationalError("simulated commit failure")

    store._commit_tx = fail_commit  # type: ignore[assignment]
    r = client.post(
        "/chunks",
        data={"index": "0", "body": (io.BytesIO(chunks[0]), "c0.bin")},
        content_type="multipart/form-data",
        headers={"X-Requested-With": "fetch"},
    )
    check("commit failure -> HTTP 500", r.status_code == 500)
    del store._commit_tx  # type: ignore[attr-defined]
    snap = client.get("/snapshot").get_json()
    check("snapshot shows committed state (still missing)",
          snap["counts"]["missing"] == n
          and snap["counters"]["chunk_uploads"] == 0)

    # retry succeeds and the failed attempt never took effect
    r = client.post(
        "/chunks",
        data={"index": "0", "body": (io.BytesIO(chunks[0]), "c0.bin")},
        content_type="multipart/form-data",
        headers={"X-Requested-With": "fetch"},
    )
    check("retry after failure succeeds", r.status_code == 200)
    snap = client.get("/snapshot").get_json()
    check("retry counted exactly once",
          snap["counters"]["chunk_uploads"] == 1
          and snap["counts"]["stored"] == 1)
    app.extensions["recovery_store"].close()


def main() -> int:
    t0 = time.time()
    test_merkle_math()
    test_store_lifecycle()
    test_mismatch_and_repair()
    test_read_budget_and_no_body_reread()
    test_persistence_across_restart()
    test_disk_write_failure()
    test_commit_failure_rolls_back()
    test_process_exit_around_commit()
    test_legacy_volume_migration()
    test_committed_body_file_vanishes()
    test_flask_end_to_end()
    test_flask_storage_error()
    print(f"\n{PASS} passed, {FAIL} failed, {time.time() - t0:.1f}s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
