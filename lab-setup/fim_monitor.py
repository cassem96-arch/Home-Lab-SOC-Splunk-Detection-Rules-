#!/usr/bin/env python3
"""Victim-side file integrity / malware monitor (soc-lab).
Polls the victim's monitored directories, hashes every new or changed file
(SHA-256 + MD5), scans it with ClamAV (clamscan) and appends one key=value
event per file to the malware/FIM log that Splunk monitors."""
import hashlib, os, subprocess, sys, time, socket
from datetime import datetime, timezone

WATCH = sys.argv[1] if len(sys.argv) > 1 else "/workspace/soc-lab/victim-fs/home/svc_backup/Downloads"
LOG = sys.argv[2] if len(sys.argv) > 2 else "/workspace/soc-lab/victim-logs/malware_fim.log"
HOST = "victim-linux-01"
seen = {}

def digest(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def clam(path):
    p = subprocess.run(["clamscan", "--no-summary", "--stdout", path], capture_output=True, text=True)
    out = p.stdout.strip().splitlines()
    line = out[-1] if out else ""
    if p.returncode == 1 and line.endswith(" FOUND"):
        return "infected", line.rsplit(": ", 1)[1].replace(" FOUND", "")
    if p.returncode == 0:
        return "clean", "none"
    return "error", (p.stderr.strip().splitlines() or ["unknown"])[-1].replace('"', "'")

def emit(**kv):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    body = " ".join('%s="%s"' % (k, v) for k, v in kv.items())
    with open(LOG, "a") as f:
        f.write("%s host=%s %s\n" % (ts, HOST, body))

emit(event_type="fim_start", watch_dir=WATCH, scanner="clamscan")
while True:
    for root, _, files in os.walk(WATCH):
        for name in files:
            path = os.path.join(root, name)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            key = (st.st_mtime_ns, st.st_size)
            if seen.get(path) == key:
                continue
            seen[path] = key
            sha = digest(path, "sha256"); md5 = digest(path, "md5")
            verdict, sig = clam(path)
            emit(event_type="file_scan", file_path=path, file_size=st.st_size, sha256=sha, md5=md5,
                 scanner="ClamAV", verdict=verdict, signature=sig,
                 owner_uid=st.st_uid)
    time.sleep(2)
