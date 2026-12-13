# Offline Renter Proof

A small standard-library Python tool for organizing move-in and move-out photos, receipts, and repair requests by room, sealing a SHA-256 manifest, verifying changed/missing/extra files, and making a plain text or HTML report.

No server, account, uploads, AI, or geotag harvesting. Originals are read, never modified.

## Honest limits

A local hash manifest only shows files match the manifest you kept. It is not tamper-proof timestamping; the local clock and photo metadata can be wrong or altered. This is not legal advice and makes no claim to win a dispute or satisfy any court.

## Use

    python3 renter_proof.py --help
    python3 renter_proof.py init my-packet
    python3 renter_proof.py seal my-packet --dry-run
    python3 renter_proof.py seal my-packet
    python3 renter_proof.py verify my-packet
    python3 renter_proof.py report my-packet --html

Tests: `python3 -m unittest -v`

Personal use is free under the included Silvermoon Dual License; commercial use requires a license.
