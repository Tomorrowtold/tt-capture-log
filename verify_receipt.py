#!/usr/bin/env python3
"""Verify a TT capture receipt without trusting TT. Standard library only.

  python3 -I verify_receipt.py RECEIPT.json HEADS.jsonl [PAGE_BYTES_FILE]

Checks, and prints PASS or the first failure:
 1. the row and salt hash to the leaf (RFC 9162 leaf hash of the canonical JSON);
 2. the inclusion proof links that leaf to the receipt's root;
 3. that root is a head in the public heads.jsonl, and every head in that file is
    consistent with the one before it (no rewritten history);
 4. if page bytes are given: their sha256 equals the row's sha256 (the bytes are the ones captured).
What it does NOT check: that the page says what TT's rule reads it as saying (that is the
compute layer), or that the server showed everyone the same bytes (that needs several witnesses).
"""
import hashlib, json, sys
H = lambda b: hashlib.sha256(b).digest()
leaf_hash = lambda d: H(b"\x00" + d)
node_hash = lambda l, r: H(b"\x01" + l + r)
KNOWN = {"receipt_version": "tt-capture-receipt/1", "leaf_version": "tt-capture-leaf/1", "log_format": "tt-capture-log/1"}
FIELDS = ["fetched_at_utc","url","part_class","maker","sku","http_status","content_type","bytes",
          "sha256","content_hash","last_modified","etag","error","mode","witness","ua"]

def incl(idx, size, lh, proof, root):
    if idx >= size: return False
    fn, sn, r = idx, size - 1, lh
    for p in proof:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1: fn >>= 1; sn >>= 1
        else: r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def cons(m, n, old, new, proof):
    if m == n: return old == new and not proof
    if m == 0: return True
    if m & (m - 1) == 0: proof = [old] + proof
    if not proof: return False
    fn, sn = m - 1, n - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr); sr = node_hash(c, sr)
            while fn and not fn & 1: fn >>= 1; sn >>= 1
        else: sr = node_hash(sr, c)
        fn >>= 1; sn >>= 1
    return fr == old and sr == new and sn == 0

def main(rp, hp, bp=None):
    r = json.load(open(rp))
    for k, v in KNOWN.items():
        if r.get(k) != v: return f"FAIL: unknown {k} {r.get(k)!r}; this verifier knows {v}"
    leaf = json.dumps({"row": {k: r["row"].get(k, "") or "" for k in FIELDS}, "salt": r["salt"], "v": r["leaf_version"]},
                      sort_keys=True, separators=(",", ":")).encode()
    if not incl(r["leaf_index"], r["tree_size"], leaf_hash(leaf), [bytes.fromhex(p) for p in r["inclusion_proof"]],
                bytes.fromhex(r["root_sha256"])): return "FAIL: leaf is not in the tree with this root"
    heads = [json.loads(x) for x in open(hp) if x.strip()]
    if any(h.get("log_format") != KNOWN["log_format"] for h in heads): return "FAIL: a head has an unknown log_format"
    if not any(h["tree_size"] == r["tree_size"] and h["root_sha256"] == r["root_sha256"] for h in heads):
        return "FAIL: this root is not a published head"
    for a, b in zip(heads, heads[1:]):
        if b["tree_size"] < a["tree_size"]: return f"FAIL: head {b['tree_size']} shrinks the log"
        if not cons(a["tree_size"], b["tree_size"], bytes.fromhex(a["root_sha256"]), bytes.fromhex(b["root_sha256"]),
                    [bytes.fromhex(p) for p in b.get("consistency_from_prev", [])]):
            return f"FAIL: head {b['tree_size']} is not consistent with head {a['tree_size']}"
    if bp:
        if hashlib.sha256(open(bp, "rb").read()).hexdigest() != r["row"]["sha256"]:
            return "FAIL: these bytes are not the captured bytes"
    return "PASS: captured " + r["row"]["url"] + " at " + r["row"]["fetched_at_utc"] + (" (bytes match)" if bp else "")

if __name__ == "__main__":
    if len(sys.argv) < 3: sys.exit(__doc__)
    m = main(*sys.argv[1:4]); print(m); sys.exit(0 if m.startswith("PASS") else 1)
