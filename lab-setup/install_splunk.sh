#!/usr/bin/env bash
# install_splunk.sh - installs Splunk Enterprise 10.0.0 (60-day Enterprise Trial license) as a normal user.
# Note: Splunk Free (the license you can switch to after the trial) does NOT support scheduled alerts,
# so the alerting part of this lab needs the Enterprise Trial (or a Dev/Enterprise license).
set -euo pipefail
LAB=/workspace/soc-lab; mkdir -p "$LAB" && cd "$LAB"
URL=https://download.splunk.com/products/splunk/releases/10.0.0/linux/splunk-10.0.0-e8eb0c4654f8-linux-amd64.tgz
wget -O splunk.tgz "$URL"; wget -O splunk.tgz.sha512 "$URL.sha512"
echo "$(cut -d' ' -f2 splunk.tgz.sha512)  splunk.tgz" | sha512sum -c -
tar xzf splunk.tgz
read -rsp "New Splunk admin password for socadmin: " PW; echo
printf '[user_info]\nUSERNAME = socadmin\nPASSWORD = %s\n' "$PW" > splunk/etc/system/local/user-seed.conf
cp ../splunk/indexes.conf ../splunk/inputs.conf ../splunk/props.conf splunk/etc/apps/search/local/ 2>/dev/null || true
./splunk/bin/splunk start --accept-license --answer-yes --no-prompt
echo "Splunk Web: http://127.0.0.1:8000  (user socadmin)"
