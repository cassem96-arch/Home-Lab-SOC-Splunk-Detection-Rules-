# Home Lab SOC: Splunk Detection Rules

A small, fully reproducible SOC lab. Three real attacks were run against a Linux victim. Its logs went into **Splunk Enterprise 10.0.0**, and three SPL detection rules raised real alerts. Every log line, alert and screenshot in this repo comes from that run. Nothing is mocked.

| | |
|---|---|
| SIEM | Splunk Enterprise 10.0.0 (Enterprise Trial license; Splunk Free cannot run scheduled alerts) |
| Victim | `victim-linux-01`, 10.66.0.10: isolated Linux network namespace with OpenSSH 10.0p2, rsyslog, a tcpdump SYN sensor and a FIM + ClamAV monitor |
| Attacker | Splunk host, 10.66.0.1: `sshpass`, `nmap 7.95`, EICAR test file |
| Index | `soc_lab`. Sourcetypes: `linux_secure`, `soc_netflow`, `soc_malware_fim` |

> **Architecture note:** The lab host is a cloud Linux machine without VirtualBox or nested virtualization. So the "victim VM" is a separate Linux network namespace, with its own interface, IP, SSH daemon and user account, connected to the Splunk/attacker host by a virtual Ethernet link. It shares the host kernel. Steps to rebuild the same lab with a **VirtualBox VM** on a desktop PC are in [docs/virtualbox_setup.md](docs/virtualbox_setup.md).

## At a glance

| | |
|---|---|
| **Goal** | Detect real attacks in Linux logs with SIEM detection rules, the core SOC analyst skill. |
| **Method** | Ran 3 attack simulations (SSH brute force, Nmap port scan, EICAR drop) against an isolated Linux victim, sent its auth, network and FIM logs to Splunk Enterprise 10.0.0 (index `soc_lab`), and wrote 3 scheduled SPL rules mapped to MITRE ATT&CK. |
| **Findings** | All 3 rules fired on the real run (12 Dec 2026, UTC):<br>• 12 `Failed password` events for `svc_backup` from 10.66.0.1 in 32.7 s (T1110.001)<br>• 200 distinct TCP ports (1-200) probed, threshold 20 in 60 s (T1046)<br>• EICAR file flagged by SHA-256 and ClamAV `Eicar-Test-Signature` (T1204.002)<br>Proof: [evidence/fired_alerts.json](evidence/fired_alerts.json) |
| **Screenshot** | SOC dashboard below and in [Screenshots](#screenshots)<br>![SOC dashboard](screenshots/01_soc_dashboard.png) |
| **How to run** | See [Reproduce](#reproduce): `install_splunk.sh` → `setup_victim_netns.sh` → `simulate_attacks.sh`. |

## Results (real run, 12 Dec 2026, UTC)
| Rule | MITRE | Observed | Alert |
|---|---|---|---|
| [SOC_Rule_01_Brute_Force_Failed_SSH_Logins](rules/01_brute_force_failed_logins.spl) | T1110.001 | 12 `Failed password` events for `svc_backup` from 10.66.0.1 in 32.7 s | Fired |
| [SOC_Rule_02_Nmap_Port_Scan_Detection](rules/02_nmap_port_scan.spl) | T1046 | 200 distinct TCP ports (1-200) probed by 10.66.0.1, threshold 20 in 60 s | Fired |
| [SOC_Rule_03_EICAR_Malware_Hash_Detection](rules/03_eicar_malware_hash.spl) | T1204.002 | `invoice_update.com`, SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`, ClamAV `Eicar-Test-Signature` | Fired |

Proof that the alerts fired: [evidence/fired_alerts.json](evidence/fired_alerts.json), exported from Splunk's `alerts/fired_alerts` REST endpoint.

## Screenshots
| | |
|---|---|
| SOC overview dashboard | ![dashboard](screenshots/01_soc_dashboard.png) |
| Activity -> Triggered Alerts | ![triggered alerts](screenshots/02_triggered_alerts.png) |
| Rule 1 firing: SSH brute force | ![rule1](screenshots/03_rule01_brute_force.png) |
| Rule 2 firing: Nmap scan | ![rule2](screenshots/04_rule02_nmap_scan.png) |
| Rule 3 firing: EICAR hash | ![rule3](screenshots/05_rule03_eicar.png) |

## Repo layout
```
rules/        3 SPL detection rules (identical to the deployed saved searches)
splunk/       inputs.conf, props.conf, indexes.conf, savedsearches.conf, soc_home_lab_overview.xml
scripts/      simulate_attacks.sh: runs all 3 attack simulations
lab-setup/    install_splunk.sh, setup_victim_netns.sh, victim sshd/rsyslog configs, fim_monitor.py
sample-logs/  the real victim logs from the final run (auth, SYN sensor, FIM)
evidence/     fired_alerts.json, simulation console output, first-run OpenSSH penalty log
docs/         writeup.md (1-page analyst write-up), virtualbox_setup.md
screenshots/  Splunk Web screenshots
```

## Reproduce
```bash
./lab-setup/install_splunk.sh                 # Splunk Enterprise 10.0.0 + index/inputs/props
sudo ./lab-setup/setup_victim_netns.sh        # run from lab-setup/ to build the victim
./scripts/simulate_attacks.sh                 # 12 failed SSH logins, nmap 1-200, EICAR drop
```
Then load `splunk/savedsearches.conf` and `splunk/soc_home_lab_overview.xml` into the search app and open **Activity -> Triggered Alerts**.

Read the analyst write-up: **[docs/writeup.md](docs/writeup.md)**

*Only run these simulations against machines you own. EICAR is a harmless industry-standard antivirus test string, not malware.*
