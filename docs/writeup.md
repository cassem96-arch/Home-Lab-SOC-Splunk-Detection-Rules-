# Home Lab SOC: Detecting 3 Attacks in Splunk (1-page write-up)

**Analyst:** Elliot J. Cassem · **SIEM:** Splunk Enterprise 10.0.0 (Enterprise Trial license) · **Date:** 12 Dec 2026 (times below are UTC)

## Objective
Show the core SOC analyst workflow end-to-end: collect logs from a victim machine, run three real attacks against it, write detection rules in SPL, and confirm the alerts fire.

## Lab architecture (honest summary)
| Role | What it really was |
|---|---|
| Attacker + SIEM | Debian 13 Linux host (8 vCPU, 15 GB RAM) running Splunk Enterprise 10.0.0, `nmap 7.95`, `sshpass`. IP on lab link: **10.66.0.1** |
| Victim `victim-linux-01` | An **isolated Linux network namespace** (own interface + IP **10.66.0.10**, own OpenSSH 10.0p2 server, real account `svc_backup`), joined to the host by a veth pair. The host had no VirtualBox / nested virtualization, so this replaced the VM. It shares the host kernel; it is not a full VM. |
| Victim telemetry | rsyslog -> `auth.log` (sshd), `tcpdump` inbound TCP-SYN sensor -> `network_scan.log`, Python FIM + ClamAV 1.4.6 -> `malware_fim.log` |
| Ingestion | Splunk file monitors -> `index=soc_lab` (sourcetypes `linux_secure`, `soc_netflow`, `soc_malware_fim`) |

Desktop replication steps with a VirtualBox VM are in [virtualbox_setup.md](virtualbox_setup.md).

## Simulations, detections and results
| # | Attack (MITRE ATT&CK) | What was run | Detection logic (SPL) | Real result |
|---|---|---|---|---|
| 1 | SSH brute force (T1110.001) | 12 wrong-password logins as `svc_backup` via `sshpass`, 06:26:22-06:26:57 | `Failed password` events, >= **10** from one `src_ip` in a **5-min** bin | **12** failures from 10.66.0.1 within 32.7 s -> **fired** |
| 2 | Nmap port scan (T1046) | `nmap -sT -Pn -p 1-200 10.66.0.10` | inbound SYNs, `streamstats time_window=60s dc(dest_port)` >= **20** per `src_ip` | **200** distinct ports (1-200; 212 SYNs total incl. the 12 SSH connections); nmap found only 22/tcp open -> **fired** |
| 3 | Malicious file / EICAR (T1204.002) | EICAR test string written to `/home/svc_backup/Downloads/invoice_update.com` (lab path under `/workspace/soc-lab/victim-fs`) | SHA-256 `275a021b…51fd0f` OR MD5 `44d88612…abb02f` OR signature `Eicar*` | FIM logged SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`, ClamAV verdict **infected / Eicar-Test-Signature** -> **fired** |

All three saved searches are scheduled (`*/5 * * * *`, range -24h), trigger on *number of results > 0*, are throttled 24 h per entity, and are tracked. Splunk's `alerts/fired_alerts` endpoint recorded **one triggered alert for each rule** at 06:28:51 UTC (see `evidence/fired_alerts.json`).

## Findings and lessons learned
- **A modern OpenSSH defends itself.** On the first run, OpenSSH 10's `PerSourcePenalties` dropped the attacker after 7 failures ("drop connection … penalty: failed authentication"), so only 7 of 12 attempts were logged (kept in `evidence/run1_…`). For the lab, penalties were turned off and the index was cleared before the final run. In production, keep penalties on **and** alert on the `penalty` lines. They are a strong brute-force signal by themselves.
- **The source matters.** The scan rule uses packet-level SYNs because a TCP connect scan of closed ports leaves no trace in application logs.
- **Hash IOCs are exact, signatures are not.** Changing one byte defeats the hash rule; the ClamAV signature clause gives broader coverage. Rule 3 keeps both.
- **Tuning ideas:** add allow-lists for vulnerability scanners, map fields to CIM (`Authentication`, `Network_Traffic`, `Malware`), and add a "success after many failures" correlation rule.
