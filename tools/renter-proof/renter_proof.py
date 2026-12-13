#!/usr/bin/env python3
"""Offline renter proof packet: organize move-in/out files and detect changes.

Honest limits: a local hash manifest only shows files match the manifest
you kept. It is NOT tamper-proof timestamping; the local clock and photo
metadata can be wrong or altered. No trusted timestamp authority. This is
not legal advice and makes no claim to win a dispute or satisfy any court.

Standard library only. No server, account, uploads, or geotag harvesting.
Original files are only read, never modified.
"""
import argparse
import hashlib
import html
import json
import os
import sys
import time

MANIFEST = "MANIFEST.jsonl"
EXCLUDED_ROOT = {MANIFEST, "REPORT.txt", "REPORT.html"}
DEFAULT_ROOMS = ["entry", "living-room", "kitchen", "bathroom", "bedroom",
                 "exterior", "receipts-and-requests", "other"]
LIMITS = (
    "LIMITS: A local hash manifest only shows files match the manifest you\n"
    "kept. It is NOT tamper-proof timestamping; the local clock and photo\n"
    "metadata can be wrong or altered. Not legal advice; no claim this wins\n"
    "a dispute or satisfies any court. Its value is organization plus later\n"
    "change detection, nothing stronger.\n")


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def scan(root):
    """Return (entries, skipped). Entries sorted by relative POSIX path."""
    entries, skipped = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        # Never follow symlinked directories; confess them instead.
        for name in list(dirnames):
            if os.path.islink(os.path.join(dirpath, name)):
                skipped.append(os.path.relpath(
                    os.path.join(dirpath, name), root) + " (symlinked dir)")
                dirnames.remove(name)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if "/" not in rel and rel in EXCLUDED_ROOT:
                continue
            if os.path.islink(path) or not os.path.isfile(path):
                skipped.append(rel + " (not a regular file)")
                continue
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            st = os.stat(path)
            entries.append({"path": rel, "size": st.st_size,
                            "mtime": iso(st.st_mtime), "sha256": h.hexdigest()})
    entries.sort(key=lambda e: e["path"])
    return entries, skipped


def read_manifest(root):
    path = os.path.join(root, MANIFEST)
    with open(path, encoding="utf-8") as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    if not lines:
        raise ValueError("manifest is empty")
    records = [json.loads(ln) for ln in lines]
    commit = records[-1]
    if not commit.get("commit"):
        raise ValueError("manifest has no commit line last (incomplete seal?)")
    entries = records[:-1]
    if commit.get("count") != len(entries):
        raise ValueError("manifest count %r does not match %d entries"
                         % (commit.get("count"), len(entries)))
    return entries, commit


def cmd_init(args):
    rooms = args.rooms or DEFAULT_ROOMS
    os.makedirs(args.dir, exist_ok=True)
    for room in rooms:
        os.makedirs(os.path.join(args.dir, room), exist_ok=True)
    checklist = os.path.join(args.dir, "CHECKLIST.txt")
    if os.path.exists(checklist):
        print("kept existing CHECKLIST.txt")
    else:
        with open(checklist, "w", encoding="utf-8") as fh:
            fh.write("Move-in / move-out checklist\n\n" + LIMITS + "\n")
            for room in rooms:
                fh.write("[ ] %s: wide photos, close-ups of existing damage, "
                         "appliances/fixtures, meter or readings if relevant\n"
                         % room)
            fh.write("\nNotes (date each note yourself):\n")
        print("wrote CHECKLIST.txt")
    print("initialized %s (%d folders)" % (args.dir, len(rooms)))
    return 0


def cmd_seal(args):
    entries, skipped = scan(args.dir)
    for s in skipped:
        print("skipped: %s" % s)
    print("%d files, %d bytes" % (len(entries),
                                  sum(e["size"] for e in entries)))
    if args.dry_run:
        print("dry-run: nothing written")
        return 0
    dest = os.path.join(args.dir, MANIFEST)
    tmp = dest + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for e in entries:
            fh.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
        # Count/commit mark written last: a truncated seal is detectable.
        fh.write(json.dumps({"commit": True, "count": len(entries),
                             "sealed_at_local_clock": iso(time.time())},
                            sort_keys=True) + "\n")
    os.replace(tmp, dest)
    print("sealed: %s" % dest)
    return 0


def cmd_verify(args):
    sealed, commit = read_manifest(args.dir)
    current, skipped = scan(args.dir)
    sealed_by = {e["path"]: e for e in sealed}
    current_by = {e["path"]: e for e in current}
    problems = 0
    # Continue and confess per file; never stop at the first problem.
    for path in sorted(set(sealed_by) | set(current_by)):
        if path not in current_by:
            print("missing: %s" % path); problems += 1
        elif path not in sealed_by:
            print("extra:   %s" % path); problems += 1
        elif sealed_by[path]["sha256"] != current_by[path]["sha256"]:
            print("changed: %s" % path); problems += 1
    for s in skipped:
        print("skipped: %s" % s)
    print("manifest sealed_at_local_clock=%s count=%d problems=%d"
          % (commit.get("sealed_at_local_clock"), commit["count"], problems))
    print(LIMITS, end="")
    return 1 if problems else 0


def cmd_report(args):
    entries, commit = read_manifest(args.dir)
    if args.html:
        name = "REPORT.html"
        rows = "".join(
            "<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>\n"
            % (html.escape(e["path"]), e["size"], html.escape(e["mtime"]),
               html.escape(e["sha256"])) for e in entries)
        body = ("<!DOCTYPE html>\n<meta charset=\"utf-8\">\n"
                "<title>Renter proof packet</title>\n"
                "<h1>Renter proof packet</h1>\n<pre>%s</pre>\n"
                "<p>Sealed (local clock): %s &middot; %d files</p>\n"
                "<table border=\"1\"><tr><th>Path</th><th>Bytes</th>"
                "<th>Modified (UTC)</th><th>SHA-256</th></tr>\n%s</table>\n"
                % (html.escape(LIMITS),
                   html.escape(str(commit.get("sealed_at_local_clock"))),
                   commit["count"], rows))
    else:
        name = "REPORT.txt"
        lines = ["Renter proof packet", "", LIMITS,
                 "Sealed (local clock): %s   Files: %d"
                 % (commit.get("sealed_at_local_clock"), commit["count"]), ""]
        lines += ["%s  %d bytes  %s  %s" % (e["path"], e["size"], e["mtime"],
                                            e["sha256"]) for e in entries]
        body = "\n".join(lines) + "\n"
    dest = os.path.join(args.dir, name)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(body)
    print("wrote %s" % dest)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("init"); a.add_argument("dir")
    a.add_argument("--rooms", nargs="*", help="folder names (default set)")
    a.set_defaults(fn=cmd_init)
    a = sub.add_parser("seal"); a.add_argument("dir")
    a.add_argument("--dry-run", action="store_true"); a.set_defaults(fn=cmd_seal)
    a = sub.add_parser("verify"); a.add_argument("dir")
    a.set_defaults(fn=cmd_verify)
    a = sub.add_parser("report"); a.add_argument("dir")
    a.add_argument("--html", action="store_true"); a.set_defaults(fn=cmd_report)
    args = p.parse_args(argv)
    if args.cmd != "init" and not os.path.isdir(args.dir):
        print("error: not a directory: %s" % args.dir, file=sys.stderr)
        return 2
    try:
        return args.fn(args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
