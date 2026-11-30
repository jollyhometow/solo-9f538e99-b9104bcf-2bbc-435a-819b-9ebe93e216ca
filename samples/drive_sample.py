#!/usr/bin/env python3
"""Drive the recovery page through a multi-batch sample shipment.

Two mandatory arrival orders are supported:

    bodies-first  : all chunk bodies first, proofs afterwards
    proofs-first  : all subtree proofs first, bodies afterwards

In both orders the final state must be identical: every chunk becomes
"verified" and every verified download returns byte-identical content.

A "mixed" order (round-robin batches as generated) and an optional tamper
demonstration are also provided.

Standard library only; talks plain HTTP via urllib.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path


class Client:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def _request(self, method: str, path: str,
                 data: bytes | None = None,
                 content_type: str = "application/json",
                 accept_json: bool = True):
        headers = {"X-Requested-With": "fetch"}
        if accept_json:
            headers["Accept"] = "application/json"
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                return resp.status, (json.loads(body) if body else {})
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            try:
                detail = json.loads(payload)
            except json.JSONDecodeError:
                detail = {"error": payload}
            return exc.code, detail

    @staticmethod
    def _multipart(fields: list[tuple[str, str]],
                   files: list[tuple[str, str, bytes]]) -> tuple[bytes, str]:
        boundary = "----recoverysample" + uuid.uuid4().hex
        buf = io.BytesIO()
        for name, value in fields:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                      .encode())
            buf.write(value.encode() + b"\r\n")
        for name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(
                f'Content-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\n'.encode())
            buf.write(b"Content-Type: application/octet-stream\r\n\r\n")
            buf.write(content + b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode())
        return buf.getvalue(), f"multipart/form-data; boundary={boundary}"

    def reset(self) -> dict:
        _, body = self._request("POST", "/reset", b"{}")
        return body

    def init(self, leaf_count: int, root: str) -> dict:
        _, body = self._request("POST", "/init",
                                json.dumps({"leaf_count": leaf_count,
                                            "root": root}).encode())
        return body

    def upload_chunk(self, index: int, body: bytes) -> dict:
        data, ctype = self._multipart(
            [("index", str(index))],
            [("body", f"chunk_{index:08d}.bin", body)],
        )
        status, payload = self._request("POST", "/chunks", data, ctype)
        if status != 200:
            raise RuntimeError(f"POST /chunks {index} -> HTTP {status}: {payload}")
        return payload

    def upload_chunk_raw(self, index: int, body: bytes) -> tuple[int, dict]:
        """Multipart chunk upload returning the raw status (for 409 checks)."""
        data, ctype = self._multipart(
            [("index", str(index))],
            [("body", f"chunk_{index:08d}.bin", body)],
        )
        return self._request("POST", "/chunks", data, ctype)

    def upload_proof(self, proof: dict) -> dict:
        status, payload = self._request(
            "POST", "/proofs", json.dumps(proof).encode())
        if status != 200:
            raise RuntimeError(f"POST /proofs -> HTTP {status}: {payload}")
        return payload

    def upload_proof_form(self, proof: dict) -> tuple[int, dict]:
        """Same proof through the browser form (urlencoded), like the page."""
        form = urllib.parse.urlencode({
            "level": proof["level"],
            "index": proof["index"],
            "digest": proof["digest"],
            "path": json.dumps(proof["path"]),
        }).encode()
        return self._request(
            "POST", "/proofs", form,
            "application/x-www-form-urlencoded")

    def snapshot(self) -> dict:
        _, body = self._request("GET", "/snapshot", accept_json=True)
        return body

    def download(self, index: int) -> bytes:
        req = urllib.request.Request(
            self.base + f"/download/{index}",
            headers={"X-Requested-With": "fetch"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read()


def run_misroute(base_url: str, sample_dir: Path, phase: int) -> None:
    """Misrouted-proof recovery, split around a service restart.

    phase 1 (fresh volume):
      seal -> valid proof + full bodies for subtree L2#0 (verified) ->
      misrouted proof for the same subtree (rejected, HTTP 400, valid proof
      kept) -> verified chunk still downloadable, overwrite still 409 ->
      a second subtree that only ever sees an invalid proof stays flagged.
    Then restart the container/process (keeps the same SQLite volume) and
    run phase 2: every result above must still be present; re-sending the
    genuine proofs clears the rejection banners and the whole volume
    verifies; all downloads are byte-identical.
    """
    c = Client(base_url)
    manifest = json.loads((sample_dir / "manifest.json").read_text())
    n, h = manifest["leaf_count"], manifest["height"]
    root = manifest["root"]
    budget = 4 * h
    proofs = [
        json.loads((sample_dir / p).read_text())
        for p in manifest["proof_files"]
    ]
    chunk_file = {
        i: sample_dir / f"chunks/chunk_{i:08d}.bin" for i in range(n)
    }

    def subtree(snap: dict, level: int, index: int) -> dict:
        return next(t for t in snap["subtrees"]
                    if t["level"] == level and t["index"] == index)

    if phase == 1:
        print(f"== misroute phase 1: seal + verify L2#0 then misroute (n={n}) ==")
        c.reset()
        c.init(n, root)

        # genuine proof for L2#0 through the *browser form* encoding
        status, payload = c.upload_proof_form(proofs[0])
        assert status == 200 and payload["report"]["accepted"], payload
        print(f"  valid proof L2#0 via form -> {payload['report']['status']}")

        # complete subtree L2#0 bodies; it must verify and open downloads
        max_reads = 0
        for i in range(4):
            rep = c.upload_chunk(i, chunk_file[i].read_bytes())["report"]
            max_reads = max(max_reads, rep["digest_reads"])
            assert rep["body_rereads"] == 0
        snap = c.snapshot()
        assert all(s["status"] == "verified" for s in snap["leaves"][:4]), snap
        print("  subtree L2#0 verified; downloads open")

        # misrouted proof for the SAME subtree: random digest, bogus first
        # sibling, remaining path copied from the genuine proof
        good_path = proofs[0]["path"]
        bogus_digest = hashlib.sha256(b"misrouted").hexdigest()
        misroute = {
            "level": 2, "index": 0, "digest": bogus_digest,
            "path": [bytes(32).hex()] + good_path[1:],
        }
        status, payload = c.upload_proof_form(misroute)
        assert status == 400, ("misrouted proof must be refused with 400",
                               status, payload)
        rep = payload["report"]
        assert rep["rejected"] and rep["kept_previous_proof"], rep
        assert rep["rejected_digest"] == bogus_digest
        print("  misrouted proof rejected HTTP 400; accepted proof kept")

        snap = c.snapshot()
        t0 = subtree(snap, 2, 0)
        assert t0["status"] == "verified", t0
        assert t0["digest"] == proofs[0]["digest"], "accepted digest clobbered"
        assert t0["rejected_digest"] == bogus_digest, t0
        assert t0["rejected_count"] == 1
        assert snap["counters"]["proof_rejections_total"] == 1
        assert all(s["status"] == "verified" for s in snap["leaves"][:4])
        print("  snapshot: L2#0 still verified, rejected digest listed")

        # verified chunk still downloadable byte-identical, overwrite 409
        assert c.download(0) == chunk_file[0].read_bytes()
        status, payload = c.upload_chunk_raw(0, b"must-not-overwrite")
        assert status == 409, (status, payload)
        print("  verified chunk downloaded exact; overwrite refused HTTP 409")

        # a subtree that only receives an invalid proof stays flagged
        bad_only = {
            "level": 2, "index": 1,
            "digest": proofs[1]["digest"],
            "path": [bytes(32).hex()] + proofs[1]["path"][1:],
        }
        status, payload = c.upload_proof_form(bad_only)
        assert status == 400 and payload["report"]["status"] == "proof_invalid"
        snap = c.snapshot()
        t1 = subtree(snap, 2, 1)
        assert t1["status"] == "proof_invalid" and t1["rejected_count"] == 1
        assert all(snap["leaves"][i]["status"] == "mismatch"
                   for i in range(4, 8))
        print("  invalid-only subtree L2#1 marked proof_invalid")

        print(f"  max digest reads per chunk so far = {max_reads} <= {budget}")
        print("  phase 1 done -> now RESTART the service (same data volume), "
              "then run --phase 2")
        return

    # phase 2 runs after the restart
    print("== misroute phase 2: state after restart, then clear banners ==")
    snap = c.snapshot()
    assert snap["initialized"], "sealed job must survive restart"
    t0 = subtree(snap, 2, 0)
    t1 = subtree(snap, 2, 1)
    assert t0["status"] == "verified"
    assert t0["digest"] == proofs[0]["digest"]
    assert t0["rejected_digest"] is not None, "rejection banner lost on restart"
    assert t1["status"] == "proof_invalid"
    assert snap["counters"]["proof_rejections_total"] == 2
    assert c.download(0) == chunk_file[0].read_bytes()
    print("  restart kept: verification results, banners, counters, downloads")

    # remaining bodies arrive; invalid-only subtree must NOT auto-heal
    for i in range(4, n):
        c.upload_chunk(i, chunk_file[i].read_bytes())
    snap = c.snapshot()
    assert subtree(snap, 2, 1)["status"] == "proof_invalid", snap
    print("  bodies do not repair an invalid-only subtree")

    # genuine proofs re-sent through the form: banners clear, whole volume
    # verifies (L2#0 banner clears even though its bodies never changed)
    for p in proofs:
        status, payload = c.upload_proof_form(p)
        assert status == 200 and payload["report"]["accepted"], payload
    snap = c.snapshot()
    assert snap["counts"]["verified"] == n, snap["counts"]
    assert all(t["rejected_digest"] is None for t in snap["subtrees"]), snap
    assert snap["counters"]["proof_rejections_total"] == 2  # historical total
    print("  valid proofs cleared banners; all", n, "chunks verified")

    print("== verify every download matches the sealed sample body ==")
    for i in range(n):
        assert c.download(i) == chunk_file[i].read_bytes(), i
    print(f"  {n} downloads byte-identical")
    print(f"\nOK: misroute recovery across restart (budget 4h={budget})")


def run(base_url: str, sample_dir: Path, mode: str,
        tamper: bool) -> None:
    c = Client(base_url)
    manifest = json.loads((sample_dir / "manifest.json").read_text())
    n, h = manifest["leaf_count"], manifest["height"]
    root = manifest["root"]
    budget = 4 * h

    print(f"== reset + seal (n={n}, h={h}, budget 4h={budget}) ==")
    c.reset()
    c.init(n, root)

    batches = [
        json.loads((sample_dir / f"batches/batch_{b:02d}.json").read_text())
        for b in range(manifest["batches"])
    ]
    all_chunks = [(c_["index"], sample_dir / c_["file"])
                  for b in batches for c_ in b["chunks"]]
    all_proofs = [
        json.loads((sample_dir / p).read_text())
        for b in batches for p in b["proofs"]
    ]

    max_reads = 0

    def send_chunks() -> None:
        nonlocal max_reads
        for idx, path in all_chunks:
            body = path.read_bytes()
            if tamper and idx == 0:
                body = b"TAMPERED-" + body[9:]
            rep = c.upload_chunk(idx, body)["report"]
            max_reads = max(max_reads, rep["digest_reads"])
            flag = " VERIFIED" if rep["verified_now"] else ""
            print(f"  chunk {idx:3d}: reads={rep['digest_reads']:2d}/"
                  f"{budget} body_rereads={rep['body_rereads']}{flag}")
            assert rep["body_rereads"] == 0
            assert rep["digest_reads"] <= budget

    def send_proofs() -> None:
        for p in all_proofs:
            rep = c.upload_proof(p)["report"]
            lo, hi = rep["span"]
            print(f"  proof L{rep['level']}#{rep['index']} "
                  f"range=[{lo},{hi}) -> {rep['status']}")

    print(f"== order: {mode} (tamper={tamper}) ==")
    if mode == "bodies-first":
        send_chunks()
        send_proofs()
    elif mode == "proofs-first":
        send_proofs()
        send_chunks()
    elif mode == "mixed":
        for b in batches:
            for p_file in b["proofs"]:
                rep = c.upload_proof(
                    json.loads((sample_dir / p_file).read_text()))["report"]
                print(f"  proof L{rep['level']}#{rep['index']} -> "
                      f"{rep['status']}")
            for c_ in b["chunks"]:
                idx = c_["index"]
                body = (sample_dir / c_["file"]).read_bytes()
                if tamper and idx == 0:
                    body = b"TAMPERED-" + body[9:]
                rep = c.upload_chunk(idx, body)["report"]
                max_reads = max(max_reads, rep["digest_reads"])
                print(f"  chunk {idx:3d}: reads={rep['digest_reads']:2d}/"
                      f"{budget} verified={rep['verified_now']}")
    else:
        raise SystemExit(f"unknown mode {mode}")

    snap = c.snapshot()
    counts = snap["counts"]
    print("\n== final snapshot ==")
    print(json.dumps({
        "counts": counts,
        "counters": snap["counters"],
        "max_per_chunk_digest_reads": max_reads,
        "budget_4h": budget,
    }, indent=2))

    if tamper:
        assert counts["mismatch"] >= 1, "tampered range must be flagged"
        print("\n== tamper demonstration: mismatched range present; "
              "re-uploading good chunk 0 ==")
        good = (sample_dir / "chunks/chunk_00000000.bin").read_bytes()
        rep = c.upload_chunk(0, good)["report"]
        print("  repair report:", rep)
        snap = c.snapshot()
        counts = snap["counts"]

    assert counts["verified"] == n, (
        f"expected all {n} verified, got {counts}")
    assert counts["mismatch"] == 0 and counts["missing"] == 0

    print("\n== verify every download matches the sealed sample body ==")
    for idx, path in all_chunks:
        got = c.download(idx)
        assert got == path.read_bytes(), f"download mismatch at {idx}"
    print(f"  {n} downloads byte-identical; max digest reads per chunk "
          f"= {max_reads} <= {budget} (4h)")

    print("\n== verified chunk must reject overwrite ==")
    try:
        c.upload_chunk(0, b"should be rejected")
    except RuntimeError as exc:
        assert "HTTP 409" in str(exc)
        print("  rejected with HTTP 409 as expected")
    else:
        raise AssertionError("verified chunk was overwritten!")

    print(f"\nOK: mode={mode} tamper={tamper}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--sample", default="sample_data")
    ap.add_argument("--mode", choices=["bodies-first", "proofs-first",
                                       "mixed", "misroute"], required=True)
    ap.add_argument("--tamper", action="store_true",
                    help="corrupt chunk 0 first, then repair it")
    ap.add_argument("--phase", type=int, choices=(1, 2), default=1,
                    help="misroute mode only: 1 before restart, 2 after")
    args = ap.parse_args()
    if args.mode == "misroute":
        run_misroute(args.url, Path(args.sample), args.phase)
    else:
        run(args.url, Path(args.sample), args.mode, args.tamper)


if __name__ == "__main__":
    main()
