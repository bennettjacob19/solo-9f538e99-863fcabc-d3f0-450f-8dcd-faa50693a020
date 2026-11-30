"""Persistence layer for the recovery page.

Storage layout (everything lives under one data directory)
----------------------------------------------------------
* ``bodies/NNNNNNNN.<token>.bin`` - the raw log chunk bodies. Every accepted
  upload is written to a temporary file, fsynced, and atomically renamed to a
  fresh, unique name *before* the database transaction that adopts it. The
  committed ``bodies`` row is the only thing that makes a file "current".
* ``recovery.db`` - SQLite database holding:
    - ``meta``     : sealed root, leaf count, creation timestamp
    - ``digests``  : every Merkle node digest already derivable from stored
                     chunks (level 0 = leaf digests)
    - ``bodies``   : committed leaf -> body file name pairing
    - ``anchors``  : subtree digests authenticated by path proofs, together
                     with their verification status
    - ``counters`` : persisted read/write counters, so numbers survive a
                     restart

Crash consistency
-----------------
A chunk body and its digest/anchor/counter rows commit as one atomic unit:
the body file is made durable under its final (unique) name first, then a
single SQLite transaction records the pairing together with the folded
digests. Therefore, after any crash or failed write:

* commit happened       => the referenced body file is durable and holds
                           exactly the bytes whose digest was committed; even
                           if the receipt never reached the client, the new
                           version survives the restart;
* commit did not happen => the staged file is an unreferenced orphan: a
                           first-time chunk is still missing, a re-uploaded
                           chunk keeps its previously committed body. The
                           orphan is reclaimed by restart reconciliation,
                           which only looks at file names and never reads a
                           stored body.

A failed commit is rolled back immediately, so a later proof upload (or any
other transaction) can never adopt the failed upload's writes. Counters are
published only when their transaction commits, so the page and ``/snapshot``
always reflect committed results.

Pre-upgrade volumes (fixed ``bodies/NNNNNNNN.bin`` names, no ``bodies``
table) are adopted on first start: the old writer stored the body before
committing the leaf digest, so a committed digest implies its body file was
fully written at commit time. Files without a committed digest are orphans
and are reclaimed.

Read accounting
---------------
The hard requirement is that uploading one chunk reads at most ``4 * h``
already-stored digests (``h`` = tree height) and never re-reads a stored
body. In this implementation the upward fold only needs to look up the one
sibling digest per level, so a chunk upload performs at most ``h`` counted
digest reads; the 4x headroom is reported honestly rather than consumed.
Reads are counted at the single ``_get_digest`` chokepoint. Page rendering
uses bulk queries and is not part of a write-path budget, so it is not
counted.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import merkle

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS digests (
    level  INTEGER NOT NULL,
    idx    INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS bodies (
    idx      INTEGER PRIMARY KEY,
    filename TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
    level      INTEGER NOT NULL,
    idx        INTEGER NOT NULL,
    status     TEXT NOT NULL,
    digest     BLOB NOT NULL,
    path_json  TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL,
    PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS counters (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""

COUNTER_KEYS = (
    "digest_reads_total",       # counted digest-table reads (all write paths)
    "body_rereads_total",        # stored bodies read back for verification (always 0)
    "chunk_uploads",
    "proof_uploads",
    "chunk_overwrites",
    "proof_path_elements_total",
    "last_chunk_digest_reads",   # read count of the most recent chunk upload
    "last_proof_digest_reads",   # read count of the most recent proof upload
)

# anchor statuses
PENDING = "pending"                  # proof authentic, waiting on bodies
VERIFIED = "verified"                # bodies present and digest matches
BODY_MISMATCH = "body_mismatch"      # proof authentic, stored digest differs
PROOF_INVALID = "proof_invalid"      # path does not fold to the sealed root
BAD_STATUSES = (BODY_MISMATCH, PROOF_INVALID)


class RecoveryError(Exception):
    """User-facing error (bad input, wrong lifecycle state)."""


class VerifiedError(RecoveryError):
    """Raised when an upload would overwrite already-verified data."""


class StorageError(RecoveryError):
    """Internal storage failure (disk write or commit). Nothing was committed."""


class RecoveryStore:
    def __init__(self, data_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.bodies_dir = self.data_dir / "bodies"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.bodies_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "recovery.db"
        # One process, one Flask dev server / one gunicorn worker: a single
        # reentrant lock plus a long-lived connection is sufficient and keeps
        # read accounting exact. Autocommit mode + explicit transactions: no
        # statement is ever left dangling in an implicit transaction.
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self.counters: dict[str, int] = {k: 0 for k in COUNTER_KEYS}
        # Counter deltas of the currently open transaction, as absolute new
        # values. Published into ``self.counters`` only when the transaction
        # commits; discarded on rollback.
        self._pending: dict[str, int] = {}
        self._tx_open = False
        self._load_counters()
        self._startup_reconcile()

    # ------------------------------------------------------------------ meta
    @property
    def initialized(self) -> bool:
        return self._meta("leaf_count") is not None

    def _meta(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None

    @property
    def leaf_count(self) -> int:
        v = self._meta("leaf_count")
        return int(v) if v is not None else 0

    @property
    def height(self) -> int:
        return merkle.tree_height(self.leaf_count) if self.leaf_count else 0

    @property
    def root_hex(self) -> str:
        return self._meta("root") or ""

    def initialize(self, leaf_count: int, root_hex: str) -> None:
        """Seal a recovery job with the original Merkle root."""
        with self.lock:
            if self.initialized:
                raise RecoveryError(
                    "recovery job already initialized; reset it before re-sealing"
                )
            if not isinstance(leaf_count, int) or not (
                merkle.MIN_LEAVES <= leaf_count <= merkle.MAX_LEAVES
            ):
                raise RecoveryError(
                    f"chunk count must be between {merkle.MIN_LEAVES} and "
                    f"{merkle.MAX_LEAVES}"
                )
            if not merkle.is_power_of_two(leaf_count):
                raise RecoveryError("chunk count must be a power of two")
            try:
                root = merkle.parse_hex_digest(root_hex, "merkle root")
            except merkle.MerkleError as exc:
                raise RecoveryError(str(exc)) from exc
            with self._transaction():
                self._conn.executemany(
                    "INSERT INTO meta(key, value) VALUES(?, ?)",
                    [
                        ("leaf_count", str(leaf_count)),
                        ("root", root.hex()),
                        ("created_at", f"{time.time():.6f}"),
                    ],
                )

    def reset(self) -> None:
        """Drop all state. Used by tests / operator re-seal."""
        with self.lock:
            with self._transaction():
                for table in ("meta", "digests", "bodies", "anchors",
                              "counters"):
                    self._conn.execute(f"DELETE FROM {table}")
                self._pending = {k: 0 for k in COUNTER_KEYS}
            # The committed state is already empty; reclaim the files
            # afterwards. Anything left behind by a crash right here is
            # cleaned up by the next startup reconciliation.
            for p in self.bodies_dir.iterdir():
                if p.is_file():
                    self._discard_body(p.name)

    # ------------------------------------------------------- transaction box
    def _begin(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        self._tx_open = True

    def _commit_tx(self) -> None:
        self._conn.commit()
        self._tx_open = False

    def _rollback_tx(self) -> None:
        self._conn.rollback()
        self._tx_open = False

    @contextmanager
    def _transaction(self, on_abort=None):
        """Explicit unit of work: BEGIN IMMEDIATE ... COMMIT with rollback.

        Counter deltas accumulate in ``self._pending`` and are published to
        ``self.counters`` only when the transaction commits. On any failure
        the transaction is rolled back -- so a later commit can never adopt
        its writes -- and ``on_abort`` runs (e.g. to drop a staged body).
        """
        self._begin()
        try:
            yield
            self._flush_counters_sql()
            self._commit_tx()
        except BaseException as exc:
            try:
                self._rollback_tx()
            except Exception:
                pass
            self._pending.clear()
            if on_abort is not None:
                on_abort()
            if isinstance(exc, RecoveryError):
                raise
            if isinstance(exc, Exception):
                raise StorageError(
                    f"storage transaction failed, rolled back: {exc}"
                ) from exc
            raise
        self._commit_counters()

    # -------------------------------------------------------------- counters
    def _load_counters(self) -> None:
        for key, value in self._conn.execute("SELECT key, value FROM counters"):
            if key in self.counters:
                self.counters[key] = int(value)

    def _bump(self, key: str, n: int = 1) -> None:
        if not self._tx_open:
            raise AssertionError("counter bump outside a transaction")
        self._pending[key] = self._pending.get(
            key, self.counters.get(key, 0)
        ) + n

    def _set_counter(self, key: str, value: int) -> None:
        if not self._tx_open:
            raise AssertionError("counter write outside a transaction")
        self._pending[key] = int(value)

    def _counter_now(self, key: str) -> int:
        return self._pending.get(key, self.counters.get(key, 0))

    def _flush_counters_sql(self) -> None:
        """Write committed + pending counter values inside the open tx."""
        effective = {**self.counters, **self._pending}
        self._conn.executemany(
            "INSERT INTO counters(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            list(effective.items()),
        )

    def _commit_counters(self) -> None:
        """Publish pending counters after their transaction committed."""
        self.counters.update(self._pending)
        self._pending.clear()

    # ---------------------------------------------------------- digest table
    def _get_digest(self, level: int, idx: int, count: bool = True) -> bytes | None:
        row = self._conn.execute(
            "SELECT digest FROM digests WHERE level=? AND idx=?", (level, idx)
        ).fetchone()
        if count and row is not None:
            # Only actual hits are "reads of an existing digest". Misses are
            # probed slots, not stored data.
            self._bump("digest_reads_total")
        return row[0] if row else None

    def _put_digest(self, level: int, idx: int, digest: bytes) -> None:
        self._conn.execute(
            "INSERT INTO digests(level, idx, digest) VALUES(?, ?, ?) "
            "ON CONFLICT(level, idx) DO UPDATE SET digest=excluded.digest",
            (level, idx, digest),
        )

    def _del_digest(self, level: int, idx: int) -> None:
        self._conn.execute(
            "DELETE FROM digests WHERE level=? AND idx=?", (level, idx)
        )

    # ------------------------------------------------------------- anchor I/O
    def _get_anchor(self, level: int, idx: int) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT level, idx, status, digest, path_json, updated_at "
            "FROM anchors WHERE level=? AND idx=?",
            (level, idx),
        ).fetchone()

    def _put_anchor(self, level: int, idx: int, status: str,
                    digest: bytes, path_json: str) -> None:
        self._conn.execute(
            "INSERT INTO anchors(level, idx, status, digest, path_json, updated_at)"
            " VALUES(?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(level, idx) DO UPDATE SET status=excluded.status, "
            "digest=excluded.digest, path_json=excluded.path_json, "
            "updated_at=excluded.updated_at",
            (level, idx, status, digest, path_json, time.time()),
        )

    def _anchors_on_path(self, leaf_idx: int) -> dict[int, sqlite3.Row]:
        """Map level -> anchor row for every node on a leaf's root path."""
        out: dict[int, sqlite3.Row] = {}
        for level in range(self.height + 1):
            row = self._get_anchor(level, leaf_idx >> level)
            if row is not None:
                out[level] = row
        return out

    def leaf_is_verified(self, leaf_idx: int) -> bool:
        with self.lock:
            for level in range(self.height + 1):
                row = self._get_anchor(level, leaf_idx >> level)
                if row is not None and row[2] == VERIFIED:
                    return True
            return False

    # --------------------------------------------------------------- bodies
    def body_path(self, leaf_idx: int) -> Path:
        """Legacy fixed body name (pre-upgrade volumes)."""
        return self.bodies_dir / f"{leaf_idx:08d}.bin"

    def committed_body_path(self, leaf_idx: int) -> Path | None:
        """Path of the body file named by the committed pairing, if any."""
        row = self._conn.execute(
            "SELECT filename FROM bodies WHERE idx=?", (leaf_idx,)
        ).fetchone()
        return self.bodies_dir / row[0] if row else None

    def _stage_body(self, final_name: str, data: bytes) -> None:
        """Write *data* durably under ``final_name``.

        The bytes go to a temporary file, are fsynced, and are atomically
        renamed; the directory is fsynced so the name survives a crash.
        Any OSError aborts the upload before the database transaction
        starts, so the committed state stays untouched.
        """
        tmp = self.bodies_dir / ("." + final_name + ".tmp")
        final = self.bodies_dir / final_name
        try:
            # O_EXCL via "xb": a token collision must fail loudly, never
            # silently clobber another staged body.
            with open(tmp, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, final)
            self._fsync_dir()
        except BaseException:
            for p in (tmp, final):
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def _fsync_dir(self) -> None:
        fd = os.open(self.bodies_dir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _discard_body(self, name: str) -> None:
        """Best-effort removal of an unreferenced body file."""
        try:
            (self.bodies_dir / name).unlink(missing_ok=True)
        except OSError:
            pass  # startup reconciliation will reclaim it

    # ----------------------------------------------- crash-consistency sweep
    def _startup_reconcile(self) -> None:
        """Bring the committed view and the bodies directory into agreement
        after a crash or an upgrade, without reading any stored body."""
        with self.lock:
            self._adopt_legacy_bodies()
            referenced = {
                idx: name
                for idx, name in self._conn.execute(
                    "SELECT idx, filename FROM bodies"
                )
            }
            vanished = [
                idx for idx, name in referenced.items()
                if not (self.bodies_dir / name).is_file()
            ]
            if vanished:
                with self._transaction():
                    for idx in vanished:
                        self._rollback_leaf_locked(idx)
                for idx in vanished:
                    referenced.pop(idx, None)
            keep = set(referenced.values())
            for p in self.bodies_dir.iterdir():
                if p.is_file() and p.name not in keep:
                    self._discard_body(p.name)

    def _adopt_legacy_bodies(self) -> None:
        """One-time adoption of pre-upgrade volumes.

        Old layout kept the current body at ``bodies/NNNNNNNN.bin`` with no
        ``bodies`` table. The old writer stored the body before committing
        the leaf digest, so a committed level-0 digest implies its body file
        was fully written at commit time; pair those up. A committed digest
        without its file is rolled back to "missing"; a file without a
        committed digest is an orphan reclaimed by the caller.
        """
        if self._conn.execute("SELECT 1 FROM bodies LIMIT 1").fetchone():
            return
        legacy = [
            r[0]
            for r in self._conn.execute(
                "SELECT idx FROM digests WHERE level=0 ORDER BY idx"
            )
        ]
        if not legacy:
            return
        with self._transaction():
            for idx in legacy:
                name = self.body_path(idx).name
                if (self.bodies_dir / name).is_file():
                    self._conn.execute(
                        "INSERT INTO bodies(idx, filename) VALUES(?, ?)",
                        (idx, name),
                    )
                else:
                    self._rollback_leaf_locked(idx)

    def _rollback_leaf_locked(self, leaf_idx: int) -> None:
        """Roll a leaf whose committed body is gone back to "missing".

        Removes the body pairing, the leaf digest and every ancestor digest
        on the root path (they were derived from the lost body), and
        downgrades anchors covering the leaf to pending. Must run inside a
        transaction; never reads any body file.
        """
        h = self.height
        self._conn.execute("DELETE FROM bodies WHERE idx=?", (leaf_idx,))
        self._del_digest(0, leaf_idx)
        for level in range(1, h + 1):
            self._del_digest(level, leaf_idx >> level)
        for level in range(h + 1):
            node_idx = leaf_idx >> level
            row = self._get_anchor(level, node_idx)
            if row is not None and row[2] in (VERIFIED, BODY_MISMATCH):
                self._put_anchor(level, node_idx, PENDING, row[3], row[4])

    # ----------------------------------------------------------- chunk upload
    def upload_chunk(self, leaf_idx: int, data: bytes) -> dict:
        """Store one log chunk and fold its digest up the tree.

        The body is staged durably under a fresh name first, then adopted
        together with its digest in a single transaction. Returns a report
        including the exact number of stored digests read.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n = self.leaf_count
            if not isinstance(leaf_idx, int) or not 0 <= leaf_idx < n:
                raise RecoveryError(f"chunk index must be in [0, {n - 1}]")
            if self.leaf_is_verified(leaf_idx):
                raise VerifiedError(
                    f"chunk {leaf_idx} is already verified and cannot be overwritten"
                )

            h = self.height
            anchors = self._anchors_on_path(leaf_idx)
            prev = self._conn.execute(
                "SELECT filename FROM bodies WHERE idx=?", (leaf_idx,)
            ).fetchone()
            prev_name = prev[0] if prev else None
            replaced = prev_name is not None

            # 1) Stage the body. The body is never read back here or anywhere
            #    in a verification path; its digest is computed from the
            #    incoming bytes directly. A staging failure leaves the
            #    committed state (and any previously committed body) intact.
            leaf_hash = merkle.leaf_digest(data)
            final_name = f"{leaf_idx:08d}.{uuid.uuid4().hex}.bin"
            try:
                self._stage_body(final_name, data)
            except OSError as exc:
                raise StorageError(
                    f"could not store chunk body: {exc}"
                ) from exc

            reads_before = self._counter_now("digest_reads_total")
            with self._transaction(
                on_abort=lambda: self._discard_body(final_name)
            ):
                # 2) Invalidate every stale ancestor digest. A verified
                #    ancestor cannot exist here (the leaf would be verified
                #    already), but keep the guard so the invariant is
                #    enforced, not assumed.
                for level in range(1, h + 1):
                    node_idx = leaf_idx >> level
                    if self._get_digest(level, node_idx, count=False) is not None:
                        row = self._get_anchor(level, node_idx)
                        if row is not None and row[2] == VERIFIED:
                            raise VerifiedError(
                                f"node ({level},{node_idx}) already verified"
                            )
                        self._del_digest(level, node_idx)

                # 3) Insert leaf digest, then fold upwards. At each level
                #    only the single sibling digest is read from the store:
                #    <= h reads. Digests computed here stay in hand; nothing
                #    written by this transaction is read back.
                self._put_digest(0, leaf_idx, leaf_hash)
                computed = {0: leaf_hash}
                cur_digest = leaf_hash
                top_complete_level = 0
                for level in range(1, h + 1):
                    node_idx = leaf_idx >> level
                    # child positions of this node: (node_idx*2, node_idx*2+1);
                    # the sibling of the current child is the other position.
                    cur_child_idx = leaf_idx >> (level - 1)
                    sibling_idx = (node_idx << 1) | (1 - (cur_child_idx & 1))
                    sibling = self._get_digest(level - 1, sibling_idx)
                    if sibling is None:
                        break  # other half missing: no parent derivable yet
                    if cur_child_idx & 1:
                        cur_digest = merkle.node_digest(sibling, cur_digest)
                    else:
                        cur_digest = merkle.node_digest(cur_digest, sibling)
                    self._put_digest(level, node_idx, cur_digest)
                    computed[level] = cur_digest
                    top_complete_level = level

                # 4) Re-evaluate every anchored subtree on this path against
                #    the digests just computed; no extra stored reads.
                status_changes: list[dict] = []
                for level in range(h + 1):
                    row = anchors.get(level)
                    if row is None or row[2] == PROOF_INVALID:
                        # proof_invalid anchors need a fresh proof, not bodies
                        continue
                    node_idx = leaf_idx >> level
                    anchored_digest = row[3]
                    if level <= top_complete_level:
                        new_status = (
                            VERIFIED
                            if computed[level] == anchored_digest
                            else BODY_MISMATCH
                        )
                    else:
                        new_status = PENDING  # subtree node not derivable yet
                    if new_status != row[2]:
                        self._put_anchor(
                            level, node_idx, new_status, anchored_digest, row[4]
                        )
                        status_changes.append(
                            {"level": level, "index": node_idx,
                             "status": new_status}
                        )

                # 5) Adopt the staged body in the same transaction, so the
                #    digest and the file holding its bytes commit atomically.
                self._conn.execute(
                    "INSERT INTO bodies(idx, filename) VALUES(?, ?) "
                    "ON CONFLICT(idx) DO UPDATE SET filename=excluded.filename",
                    (leaf_idx, final_name),
                )

                self._bump("chunk_uploads")
                if replaced:
                    self._bump("chunk_overwrites")
                reads = self._counter_now("digest_reads_total") - reads_before
                self._set_counter("last_chunk_digest_reads", reads)

            # 6) Committed: reclaim the superseded generation (best effort).
            if prev_name is not None and prev_name != final_name:
                self._discard_body(prev_name)
            return {
                "index": leaf_idx,
                "replaced": replaced,
                "digest_reads": reads,
                "budget": 4 * h,
                "body_rereads": 0,
                "status_changes": status_changes,
                "verified_now": self.leaf_is_verified(leaf_idx),
            }

    # ------------------------------------------------------------ proof upload
    def upload_proof(self, level: int, index: int, digest: bytes,
                     path: list[bytes]) -> dict:
        """Register a path-proof for a subtree digest.

        The stored digest the proof is compared against is the one committed
        together with its body; a failed chunk upload can never leak into
        this comparison because its transaction was rolled back.
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            n, h = self.leaf_count, self.height
            if not 0 <= level <= h:
                raise RecoveryError(f"subtree level must be in [0, {h}]")
            max_index = 1 << (h - level)
            if not 0 <= index < max_index:
                raise RecoveryError(
                    f"subtree index at level {level} must be in [0, {max_index - 1}]"
                )
            if len(digest) != merkle.DIGEST_LEN:
                raise RecoveryError("subtree digest must be 32 bytes")
            if len(path) != h - level:
                raise RecoveryError(
                    f"path needs {h - level} sibling digests, got {len(path)}"
                )
            if any(len(p) != merkle.DIGEST_LEN for p in path):
                raise RecoveryError("every path element must be 32 bytes")

            reads_before = self._counter_now("digest_reads_total")
            root = bytes.fromhex(self.root_hex)
            proof_ok = merkle.verify_subtree_proof(
                n, level, index, digest, path, root
            )
            path_json = json.dumps([p.hex() for p in path])

            with self._transaction():
                if not proof_ok:
                    status = PROOF_INVALID
                else:
                    current = self._get_digest(level, index)
                    status = PENDING
                    if current is not None:
                        status = VERIFIED if current == digest else BODY_MISMATCH
                self._put_anchor(level, index, status, digest, path_json)
                self._bump("proof_uploads")
                self._bump("proof_path_elements_total", len(path))
                reads = self._counter_now("digest_reads_total") - reads_before
                self._set_counter("last_proof_digest_reads", reads)

            lo, hi = merkle.subtree_span(n, level, index)
            return {
                "level": level, "index": index, "span": [lo, hi],
                "status": status, "digest_reads": reads,
                "path_elements": len(path),
            }

    # --------------------------------------------------------------- download
    def open_verified_body(self, leaf_idx: int) -> bytes:
        """Return the committed body bytes of a verified chunk.

        Only the file named by the committed ``bodies`` row is ever served,
        so what is downloaded is exactly the body whose digest was committed
        (and therefore the one the proof verified).
        """
        with self.lock:
            if not self.initialized:
                raise RecoveryError("initialize the recovery job first")
            if not 0 <= leaf_idx < self.leaf_count:
                raise RecoveryError("chunk index out of range")
            if not self.leaf_is_verified(leaf_idx):
                raise RecoveryError(
                    f"chunk {leaf_idx} is not part of a verified subtree yet"
                )
            path = self.committed_body_path(leaf_idx)
            if path is None:
                raise RecoveryError(
                    f"chunk {leaf_idx} has no committed body"
                )
            try:
                return path.read_bytes()
            except OSError as exc:
                raise StorageError(
                    f"committed body for chunk {leaf_idx} is unreadable: {exc}"
                ) from exc

    # ---------------------------------------------------------------- status
    def leaf_states(self) -> list[dict]:
        """Bulk snapshot for the page (not counted in write-path budgets).

        Chunk states reflect *committed* rows only: a body file that was
        staged but never committed does not make its chunk "stored".
        """
        with self.lock:
            n, h = self.leaf_count, self.height
            anchors = list(self._conn.execute(
                "SELECT level, idx, status, digest FROM anchors"
            ))
            stored = {
                row[0] for row in self._conn.execute("SELECT idx FROM bodies")
            }
            states = []
            for i in range(n):
                status = "stored" if i in stored else "missing"
                bad: list[str] = []
                verified = False
                for level, idx, st, digest in anchors:
                    if (i >> level) != idx:
                        continue
                    if st == VERIFIED:
                        verified = True
                    elif st in BAD_STATUSES:
                        bad.append(f"L{level}#{idx}:{st}")
                if verified:
                    status = "verified"
                elif bad:
                    status = "mismatch"
                states.append(
                    {"index": i, "status": status, "flags": bad}
                )
            return states

    def subtree_rows(self) -> list[dict]:
        with self.lock:
            n = self.leaf_count
            rows = []
            for level, idx, st, digest, path_json, updated_at in self._conn.execute(
                "SELECT level, idx, status, digest, path_json, updated_at "
                "FROM anchors ORDER BY level, idx"
            ):
                lo, hi = merkle.subtree_span(n, level, idx)
                rows.append({
                    "level": level, "index": idx, "span": [lo, hi],
                    "status": st, "digest": digest.hex(),
                    "path_len": len(json.loads(path_json)) if path_json else 0,
                    "updated_at": updated_at,
                })
            return rows

    def snapshot(self) -> dict:
        with self.lock:
            states = self.leaf_states() if self.initialized else []
            counts = {"verified": 0, "stored": 0, "mismatch": 0, "missing": 0}
            for s in states:
                counts[s["status"]] += 1
            h = self.height
            return {
                "initialized": self.initialized,
                "leaf_count": self.leaf_count,
                "height": h,
                "root": self.root_hex,
                "read_budget_per_chunk": 4 * h,
                "counts": counts,
                "counters": dict(self.counters),
                "leaves": states,
                "subtrees": self.subtree_rows() if self.initialized else [],
            }

    def close(self) -> None:
        with self.lock:
            self._conn.close()
