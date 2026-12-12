#!/usr/bin/env bash
# simulate_attacks.sh - runs the 3 home-lab attack simulations against the victim.
# Run from the ATTACKER side (the Splunk host). Only point it at a lab machine you own.
#   VICTIM_IP      victim address              (default 10.66.0.10)
#   VICTIM_USER    real account on the victim  (default svc_backup)
#   EICAR_DIR      monitored folder on the victim. If the victim is a separate VM,
#                  run section 3 ON the victim (or copy the file there via scp).
set -euo pipefail
VICTIM_IP="${VICTIM_IP:-10.66.0.10}"
VICTIM_USER="${VICTIM_USER:-svc_backup}"
ATTEMPTS="${ATTEMPTS:-12}"
EICAR_DIR="${EICAR_DIR:-/workspace/soc-lab/victim-fs/home/svc_backup/Downloads}"

echo "[*] $(date -u +%FT%TZ) Simulation 1 - SSH brute force (T1110.001): $ATTEMPTS wrong passwords for $VICTIM_USER@$VICTIM_IP"
for i in $(seq 1 "$ATTEMPTS"); do
  if sshpass -p "WrongPass-$i" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 -o LogLevel=ERROR \
    "$VICTIM_USER@$VICTIM_IP" true 2>/dev/null; then echo "    attempt $i unexpectedly succeeded"; else echo "    attempt $i failed (expected)"; fi
  sleep 0.5
done

echo "[*] $(date -u +%FT%TZ) Simulation 2 - Nmap TCP connect scan (T1046): ports 1-200 on $VICTIM_IP"
nmap -sT -Pn -p 1-200 "$VICTIM_IP"

echo "[*] $(date -u +%FT%TZ) Simulation 3 - EICAR test file (T1204.002) dropped in $EICAR_DIR"
mkdir -p "$EICAR_DIR"
# Official harmless EICAR antivirus test string (68 bytes, no trailing newline)
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$EICAR_DIR/invoice_update.com"
sha256sum "$EICAR_DIR/invoice_update.com"
md5sum    "$EICAR_DIR/invoice_update.com"
echo "[*] $(date -u +%FT%TZ) Done. The victim's FIM/ClamAV monitor will log the detection; check index=soc_lab in Splunk."
