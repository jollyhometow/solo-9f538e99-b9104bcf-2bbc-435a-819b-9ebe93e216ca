"""End-to-end style tests for the cold-volume recovery service.

Run with the project root on PYTHONPATH and a stdlib-only test runner::

    python -m tests.selftest          # or: python tests/selftest.py
"""

from __future__ import annotations

import io
import json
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
    RecoveryStore, VerifiedError,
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


def test_misrouted_proof_keeps_valid_proof() -> None:
    print("[misrouted proof: reject, never overwrite]")
    st = fresh_store()
    n = 16
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    st.initialize(n, root.hex())
    h = st.height

    # subtree L2#0 covers leaves 0..3; accept the genuine proof first
    good_path = proof_for(levels, 2, 0)
    rep = st.upload_proof(2, 0, levels[2][0], good_path)
    check("genuine proof pending", rep["status"] == PENDING
          and rep["accepted"] and not rep["rejected"])

    # bodies of the subtree arrive; it becomes verified and downloadable
    for i in range(4):
        st.upload_chunk(i, chunks[i])
    check("subtree verified before misroute", st.leaf_is_verified(0))

    # operator misroutes a proof to the same subtree: wrong sibling path,
    # and a bogus subtree digest that does not belong to this tree at all
    bogus_digest = bytes((i + 7) for i in range(32))
    bad_path = [bytes(32)] + good_path[1:]
    rep = st.upload_proof(2, 0, bogus_digest, bad_path)
    check("misrouted proof rejected at store",
          rep["rejected"] and not rep["accepted"]
          and rep["status"] == PROOF_INVALID)
    check("rejection reports previous proof kept",
          rep["kept_previous_proof"] is True
          and rep["effective_status"] == VERIFIED
          and rep["accepted_digest"] == levels[2][0].hex())
    check("rejected digest surfaced in report",
          rep["rejected_digest"] == bogus_digest.hex()
          and rep["rejected_count"] == 1)
    check("rejection does zero digest reads", rep["digest_reads"] == 0)

    row = {r["index"]: r for r in st.subtree_rows() if r["level"] == 2}[0]
    check("accepted anchor untouched by rejection",
          row["status"] == VERIFIED and row["digest"] == levels[2][0].hex()
          and row["path_len"] == h - 2)
    check("rejected digest kept in banner",
          row["rejected_digest"] == bogus_digest.hex()
          and row["rejected_count"] == 1 and row["rejected_at"] is not None)
    check("rejection counter bumped",
          st.counters["proof_rejections_total"] == 1)

    # verified bodies stay downloadable and still refuse overwrites
    check("verified chunk still downloadable after rejection",
          st.open_verified_body(1) == chunks[1])
    try:
        st.upload_chunk(0, b"overwrite attempt")
        check("verified chunk still protected", False)
    except VerifiedError:
        check("verified chunk still protected", True)

    # a second misroute updates only the banner, never the anchor
    bogus2 = bytes((i + 11) for i in range(32))
    rep = st.upload_proof(2, 0, bogus2, bad_path)
    check("second rejection keeps valid proof",
          rep["kept_previous_proof"] and rep["rejected_count"] == 2)
    row = {r["index"]: r for r in st.subtree_rows() if r["level"] == 2}[0]
    check("banner holds latest rejected digest",
          row["rejected_digest"] == bogus2.hex()
          and row["rejected_count"] == 2 and row["status"] == VERIFIED)
    check("rejection counter accumulates",
          st.counters["proof_rejections_total"] == 2)

    # repaired/re-sent bodies of OTHER unverified leaves still fold against
    # the originally accepted proof (anchor digest was never clobbered)
    st.upload_proof(2, 1, levels[2][1], proof_for(levels, 2, 1))
    st.upload_proof(2, 2, levels[2][2], proof_for(levels, 2, 2))
    st.upload_proof(2, 3, levels[2][3], proof_for(levels, 2, 3))
    for i in range(4, 16):
        st.upload_chunk(i, chunks[i])
    check("remaining subtrees verify against their accepted proofs",
          all(st.leaf_is_verified(i) for i in range(n)))
    check("banners do not change leaf verification",
          sum(1 for s in st.leaf_states() if s["proof_rejected"]) == 4
          and all(s["status"] == "verified" for s in st.leaf_states()))

    # re-sending the genuine proof is accepted and CLEARS the banner, even
    # though nothing about the bodies changed
    rep = st.upload_proof(2, 0, levels[2][0], good_path)
    check("re-sent valid proof accepted", rep["accepted"]
          and rep["status"] == VERIFIED and rep["rejected_count"] == 0)
    row = {r["index"]: r for r in st.subtree_rows() if r["level"] == 2}[0]
    check("banner cleared by accepted proof",
          row["rejected_digest"] is None and row["rejected_count"] == 0)
    leaf0 = {s["index"]: s for s in st.leaf_states()}[0]
    check("leaf rejection flag cleared", not leaf0["proof_rejected"])
    check("rejection total counter is historical (not decremented)",
          st.counters["proof_rejections_total"] == 2)


def test_invalid_only_subtree_and_pending_banner() -> None:
    print("[invalid-only subtree + banner survives pending/mismatch]")
    st = fresh_store()
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)
    root = levels[-1][0]
    st.initialize(n, root.hex())

    # subtree L2#1 only ever receives an invalid proof: it stays flagged
    good = proof_for(levels, 2, 1)
    bad_path = [bytes(32)] + good[1:]
    rep = st.upload_proof(2, 1, levels[2][1], bad_path)
    check("invalid-only subtree marked proof_invalid",
          rep["status"] == PROOF_INVALID and not rep["kept_previous_proof"])
    states = {s["index"]: s for s in st.leaf_states()}
    check("invalid-only range marked error",
          all(states[i]["status"] == "mismatch"
              and states[i]["proof_rejected"] for i in range(4, 8)))
    check("unaffected range not flagged",
          all(not states[i]["proof_rejected"] for i in range(0, 4)))

    # bodies arriving do not repair a proof_invalid anchor
    for i in range(4, 8):
        st.upload_chunk(i, chunks[i])
    check("bodies do not clear proof_invalid",
          not st.leaf_is_verified(4))
    row = {r["index"]: r for r in st.subtree_rows() if r["level"] == 2}[1]
    check("invalid-only banner retained", row["rejected_digest"] is not None)

    # now a valid proof arrives: banner clears, subtree verifies
    rep = st.upload_proof(2, 1, levels[2][1], good)
    check("valid proof flips invalid-only subtree",
          rep["accepted"] and rep["status"] == VERIFIED)
    check("invalid-only banner cleared",
          {r["index"]: r for r in st.subtree_rows()
           if r["level"] == 2}[1]["rejected_digest"] is None)

    # a rejection while a proof is accepted but bodies are pending/mismatched
    # keeps the accepted proof and clears only on the next valid proof
    st2 = fresh_store()
    st2.initialize(n, root.hex())
    st2.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))  # pending
    st2.upload_proof(1, 0, bytes(32),
                     [bytes(32)] * (st2.height - 1))  # misroute
    row = {r["index"]: r for r in st2.subtree_rows() if r["level"] == 1}[0]
    check("misroute on pending anchor preserves pending proof",
          row["status"] == PENDING and row["digest"] == levels[1][0].hex()
          and row["rejected_count"] == 1)
    # body mismatch case: wrong body for leaf 0, valid proof already anchored
    st2.upload_chunk(0, b"wrong-body" + bytes(54))
    st2.upload_chunk(1, chunks[1])
    row = {r["index"]: r for r in st2.subtree_rows() if r["level"] == 1}[0]
    check("body mismatch still detected via preserved proof",
          row["status"] == BODY_MISMATCH)
    st2.upload_chunk(0, chunks[0])  # repair body
    check("repair verifies against preserved proof", st2.leaf_is_verified(0))
    # banner remains until another valid proof for THIS subtree arrives
    row = {r["index"]: r for r in st2.subtree_rows() if r["level"] == 1}[0]
    check("banner persists across body repair",
          row["rejected_digest"] is not None)
    st2.upload_proof(1, 0, levels[1][0], proof_for(levels, 1, 0))
    row = {r["index"]: r for r in st2.subtree_rows() if r["level"] == 1}[0]
    check("valid proof clears banner even after repair",
          row["rejected_digest"] is None and row["status"] == VERIFIED)


def test_rejection_persistence_and_migration() -> None:
    print("[rejection persistence + legacy volume migration]")
    data_dir = tempfile.mkdtemp(prefix="recovery-rej-")
    n = 8
    chunks = make_chunks(n)
    leaves = [merkle.leaf_digest(c) for c in chunks]
    levels = merkle.build_levels(leaves)

    st = RecoveryStore(data_dir)
    st.initialize(n, levels[-1][0].hex())
    good = proof_for(levels, 2, 0)
    st.upload_proof(2, 0, levels[2][0], good)          # accepted, pending
    bogus = bytes(range(32))
    st.upload_proof(2, 0, bogus, [bytes(32)] + good[1:])  # rejected
    st.upload_proof(2, 1, levels[2][1],
                    [bytes(32)] + proof_for(levels, 2, 1)[1:])  # invalid-only
    st.upload_chunk(0, chunks[0])
    st.close()

    st2 = RecoveryStore(data_dir)
    rows = {(r["level"], r["index"]): r for r in st2.subtree_rows()}
    r0 = rows[(2, 0)]
    check("accepted proof survives restart",
          r0["status"] == PENDING and r0["digest"] == levels[2][0].hex())
    check("rejection banner survives restart",
          r0["rejected_digest"] == bogus.hex() and r0["rejected_count"] == 1)
    check("invalid-only anchor survives restart",
          rows[(2, 1)]["status"] == PROOF_INVALID
          and rows[(2, 1)]["rejected_count"] == 1)
    check("rejection counter survives restart",
          st2.counters["proof_rejections_total"] == 2)
    snap = st2.snapshot()
    check("snapshot lists subtrees with rejection",
          {t["index"] for t in snap["subtrees_with_rejection"]} == {0, 1})
    st2.close()

    # legacy volume: build an old-schema database by hand (no rejected_*
    # columns, including a proof_invalid row written by the old code)
    legacy_dir = tempfile.mkdtemp(prefix="recovery-legacy-")
    conn = sqlite3.connect(str(Path(legacy_dir) / "recovery.db"))
    conn.executescript(
        "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "CREATE TABLE digests(level INTEGER NOT NULL, idx INTEGER NOT NULL, "
        "digest BLOB NOT NULL, PRIMARY KEY(level, idx));"
        "CREATE TABLE anchors(level INTEGER NOT NULL, idx INTEGER NOT NULL, "
        "status TEXT NOT NULL, digest BLOB NOT NULL, path_json TEXT NOT NULL "
        "DEFAULT '', updated_at REAL NOT NULL, PRIMARY KEY(level, idx));"
        "CREATE TABLE counters(key TEXT PRIMARY KEY, value INTEGER NOT NULL);"
    )
    conn.executemany("INSERT INTO meta(key,value) VALUES(?,?)", [
        ("leaf_count", str(n)), ("root", levels[-1][0].hex()),
        ("created_at", "1.0"),
    ])
    legacy_digest = bytes((x ^ 0x55) for x in levels[2][0])
    conn.execute("INSERT INTO anchors VALUES(?,?,?,?,?,?)",
                 (2, 0, PROOF_INVALID, legacy_digest, "[]", 2.0))
    conn.execute("INSERT INTO counters VALUES(?,?)",
                 ("proof_rejections_total", 1))
    conn.commit()
    conn.close()

    st3 = RecoveryStore(legacy_dir)  # triggers _migrate()
    cols = {r[1] for r in st3._conn.execute("PRAGMA table_info(anchors)")}
    check("legacy schema gains rejection columns",
          {"rejected_digest", "rejected_path_json", "rejected_at",
           "rejected_count"} <= cols)
    row = {r["index"]: r for r in st3.subtree_rows() if r["level"] == 2}[0]
    check("legacy proof_invalid backfilled as rejected banner",
          row["status"] == PROOF_INVALID
          and row["rejected_digest"] == legacy_digest.hex()
          and row["rejected_count"] == 1)
    check("legacy counter preserved",
          st3.counters["proof_rejections_total"] == 1)
    # valid proof after upgrade clears the backfilled banner
    st3.upload_proof(2, 0, levels[2][0], good)
    row = {r["index"]: r for r in st3.subtree_rows() if r["level"] == 2}[0]
    check("post-migration valid proof clears banner",
          row["rejected_digest"] is None and row["status"] == PENDING)
    st3.close()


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
          st2.body_path(0).is_file() and st2.body_path(6).exists() is False)

    # resume: supply missing chunk 6, subtree verifies without re-reading 4/5/7
    before_reread = st2.counters["body_rereads_total"]
    rep = st2.upload_chunk(6, chunks[6])
    check("resumed upload verifies subtree", rep["verified_now"])
    check("resume never re-reads earlier bodies",
          st2.counters["body_rereads_total"] == before_reread == 0)
    check("unverified leaf 0 still resumable",
          not st2.leaf_is_verified(0))
    st2.close()


# ------------------------------------------------------------------- Flask e2e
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

    # misrouted proof over an already verified subtree: HTTP 400, the
    # accepted proof survives and the rejection banner is exposed
    good_l2_0 = [p.hex() for p in proof_for(levels, 2, 0)]
    bogus = bytes((i + 3) for i in range(32)).hex()
    r = client.post("/proofs", json={
        "level": 2, "index": 0, "digest": bogus,
        "path": [bytes(32).hex()] + good_l2_0[1:],
    }, headers={"Accept": "application/json"})
    check("misrouted proof HTTP 400 + report",
          r.status_code == 400
          and r.get_json()["report"]["kept_previous_proof"]
          and r.get_json()["report"]["rejected_digest"] == bogus)
    snap = client.get("/snapshot").get_json()
    t0 = next(t for t in snap["subtrees"]
              if t["level"] == 2 and t["index"] == 0)
    check("snapshot shows accepted digest + rejected digest together",
          t0["status"] == VERIFIED and t0["rejected_digest"] == bogus
          and t0["rejected_count"] == 1)
    check("snapshot rejection summary populated",
          any(x["index"] == 0 and x["level"] == 2
              for x in snap["subtrees_with_rejection"]))
    check("leaf body verification still verified after rejection",
          all(s["status"] == "verified" for s in snap["leaves"][:4]))
    # HTML form upload of a proof is also rejected (redirect + flash), and
    # the rendered page contains the rejected-digest column
    form_bogus = bytes((i + 9) for i in range(32)).hex()
    r = client.post("/proofs", data={
        "level": "2", "index": "0", "digest": form_bogus,
        "path": json.dumps([bytes(32).hex()] + good_l2_0[1:]),
    })
    check("form-encoded misroute redirects with flash", r.status_code == 302)
    page = client.get("/").data.decode()
    check("page renders rejection banner next to accepted result",
          "最近拒收证明摘要" in page and form_bogus[:16] in page
          and "已接受摘要" in page)
    # re-sent valid proof via form clears the banner
    r = client.post("/proofs", data={
        "level": "2", "index": "0",
        "digest": levels[2][0].hex(),
        "path": json.dumps(good_l2_0),
    })
    check("form-encoded valid proof accepted", r.status_code == 302)
    snap = client.get("/snapshot").get_json()
    t0 = next(t for t in snap["subtrees"]
              if t["level"] == 2 and t["index"] == 0)
    check("banner cleared through HTML form flow",
          t0["rejected_digest"] is None and t0["status"] == VERIFIED)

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


def main() -> int:
    t0 = time.time()
    test_merkle_math()
    test_store_lifecycle()
    test_mismatch_and_repair()
    test_read_budget_and_no_body_reread()
    test_misrouted_proof_keeps_valid_proof()
    test_invalid_only_subtree_and_pending_banner()
    test_rejection_persistence_and_migration()
    test_persistence_across_restart()
    test_flask_end_to_end()
    print(f"\n{PASS} passed, {FAIL} failed, {time.time() - t0:.1f}s")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
