# Tomorrow Told capture log

Tomorrow Told (TT) captures public datasheet pages from drone-part makers' own websites. Every capture is one leaf in this append-only Merkle log, using the hashing of RFC 9162 (Certificate Transparency v2). This repository publishes **hashes only**:

- `leaf_hashes.txt`: one leaf hash per capture, in the order captures reached the log.
- `heads.jsonl`: every published head (tree size, root, time logged), each with a consistency proof from the head before it.
- `heads/*.ots`: OpenTimestamps proofs that a head existed no later than its Bitcoin-anchored time.
- `verify_receipt.py`: a standalone verifier that uses Python's standard library only.

## What this lets anyone check without trusting TT

1. **TT can't rewrite capture history.** Every head is consistent with every earlier head. If a past capture were deleted, altered or reordered, the proofs would fail.
2. **TT can't backdate a capture.** A head's OpenTimestamps proof shows it existed by a time anchored in Bitcoin, which TT doesn't control.
3. **A TT record points to a real capture.** When TT publishes a record, it gives a receipt: the capture row, its random salt, and an inclusion proof. `python3 verify_receipt.py receipt.json heads.jsonl [page_file]` returns PASS only if that exact capture is in this log, under a published head, and (if you supply the page) the bytes are the ones captured.

## What it does not prove (said plainly)

- That a page means what TT's rule reads it as meaning. That is checked by TT's published rule and checker, not by this log.
- That a website showed everyone the same bytes. A site can serve different visitors different pages. TT records which witness fetched each capture, so this can be compared, but the log alone doesn't close it.
- That a capture TT alone made is genuine. It proves the capture was logged and when, not that the server sent it.
- Why a leaf has a salt: so the public log doesn't reveal which makers TT watches until a record is published.

## Entry format, version tt-capture-leaf/1

The format is versioned. Every leaf carries `"v": "tt-capture-leaf/1"`, every head carries `"log_format": "tt-capture-log/1"`, and every receipt names both. A verifier refuses any version it doesn't know, so a future format can never be confused with this one.

`leaf = SHA-256(0x00 || canonical_json({"row": ROW, "salt": SALT, "v": "tt-capture-leaf/1"}))`, where ROW holds the fields `fetched_at_utc, url, part_class, maker, sku, http_status, content_type, bytes, sha256, content_hash, last_modified, etag, error, mode, witness, ua` (missing values are empty strings). Canonical JSON means sorted keys, with no spaces after `,` or `:`. Interior node = `SHA-256(0x01 || left || right)`.

Anyone may publish a log in this format for their own claims. This is a working method, openly specified. It becomes a protocol only when others use it.
