# Replicating this lab with VirtualBox on a desktop PC

This repo's evidence was produced on a cloud Linux host with no VirtualBox / nested virtualization,
so the victim was a network-namespace-isolated Linux environment (see README "Architecture").
The same detections work unchanged on a classic two-machine VirtualBox lab:

1. **Install VirtualBox** (virtualbox.org) and download the Ubuntu Server 24.04 LTS ISO.
2. **Create the victim VM**: New -> Name `victim-linux-01`, Type Linux / Ubuntu 64-bit, 2 vCPU, 2 GB RAM, 20 GB disk -> attach the ISO -> install (enable OpenSSH server during setup).
3. **Network**: Settings -> Network -> Adapter 1 -> *Host-only Adapter* (`vboxnet0`, e.g. 192.168.56.0/24). This keeps attack traffic off your home LAN. Add Adapter 2 = NAT only if the VM needs internet for packages.
4. **On the victim VM**:
   ```bash
   sudo apt update && sudo apt install -y openssh-server tcpdump clamav python3
   sudo freshclam
   sudo useradd -m -s /bin/bash svc_backup && sudo passwd svc_backup
   # OpenSSH 10+ only: add "PerSourcePenalties no" to /etc/ssh/sshd_config so the lab sees all 10+ failures
   mkdir -p ~/soc && cp fim_monitor.py ~/soc/      # from lab-setup/
   sudo tcpdump -i enp0s3 -nn -l -tttt -Q in 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' >> /var/log/network_scan.log &
   sudo python3 ~/soc/fim_monitor.py /home/svc_backup/Downloads /var/log/malware_fim.log &
   ```
5. **Install Splunk Enterprise on the host PC** (Windows/macOS/Linux installer, Enterprise Trial), create index `soc_lab`, and enable receiving on TCP 9997 (Settings -> Forwarding and receiving).
6. **Install the Splunk Universal Forwarder on the victim VM**, point it at `<host-only IP of your PC>:9997` and add the three monitors from `splunk/inputs.conf` with paths `/var/log/auth.log`, `/var/log/network_scan.log`, `/var/log/malware_fim.log`. Copy `splunk/props.conf` to the indexer (search app).
7. **Attack from the host**: `VICTIM_IP=192.168.56.101 ./scripts/simulate_attacks.sh` (run the EICAR step on the VM itself, e.g. `EICAR_DIR=/home/svc_backup/Downloads`). Windows hosts can run the same commands from WSL, or use Zenmap + PuTTY.
8. Import `splunk/savedsearches.conf` and `splunk/soc_home_lab_overview.xml`, then check **Activity -> Triggered Alerts**.
