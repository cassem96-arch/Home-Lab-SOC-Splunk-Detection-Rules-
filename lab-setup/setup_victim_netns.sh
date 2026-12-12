#!/usr/bin/env bash
# setup_victim_netns.sh - builds the isolated Linux "victim" used in this lab (run as root on Debian/Ubuntu).
# The victim is a separate Linux network namespace (own interface, own IP 10.66.0.10, own sshd),
# connected to the attacker/Splunk host (10.66.0.1) by a veth pair. It shares the host kernel - it is NOT a VM.
set -euo pipefail
LAB=/workspace/soc-lab; L=$LAB/victim-logs; V=$LAB/victim
apt-get install -y openssh-server rsyslog tcpdump clamav nmap sshpass
freshclam || true
mkdir -p "$L" "$V" "$LAB/victim-fs/home/svc_backup/Downloads"
cp sshd_config.victim rsyslog-victim.conf fim_monitor.py "$V/"

# 1) isolated victim network
ip netns add victim
ip link add veth-host type veth peer name veth-victim
ip link set veth-victim netns victim
ip addr add 10.66.0.1/24 dev veth-host && ip link set veth-host up
ip netns exec victim ip addr add 10.66.0.10/24 dev veth-victim
ip netns exec victim ip link set veth-victim up && ip netns exec victim ip link set lo up

# 2) victim syslog -> auth.log (only sshd auth messages, RFC5424-style timestamps, hostname victim-linux-01)
rsyslogd -f "$V/rsyslog-victim.conf" -i "$V/rsyslogd.pid"

# 3) victim sshd on 10.66.0.10:22 with a real local account (set your own password)
id svc_backup >/dev/null 2>&1 || useradd -m -s /bin/bash svc_backup
echo "svc_backup:$(openssl rand -base64 18)" | chpasswd
mkdir -p /run/sshd
ip netns exec victim /usr/sbin/sshd -f "$V/sshd_config.victim"

# 4) network sensor: log every inbound TCP SYN that reaches the victim interface
ip netns exec victim setsid nohup bash -c \
  "tcpdump -i veth-victim -nn -l -tttt -Q in 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst host 10.66.0.10' >> $L/network_scan.log" >/dev/null 2>&1 &

# 5) file-integrity + ClamAV monitor on the victim's Downloads folder
ip netns exec victim setsid nohup python3 "$V/fim_monitor.py" >/dev/null 2>&1 &
chmod 644 "$L"/*.log 2>/dev/null || true
echo "Victim ready: ssh svc_backup@10.66.0.10, logs in $L"
