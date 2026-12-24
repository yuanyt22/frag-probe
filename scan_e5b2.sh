#!/bin/bash
# E5-B2 scan round 2: second-level signed zones - DNSKEY at zone apex, queried
# directly at the zone's authoritative servers (up to 2 NS, stop on authoritative
# answer). Root-server NS entries from NS discovery are filtered out (round-1
# referral artifact fix); aa flag recorded per response.
# Robust by design: no set -e, no pipefail, every dig guarded, CSV always produced.
set +e
set +o pipefail

OUT=scan_e5b2.csv
echo "zone,ns,ip,qtype,size,tc,aa" > "$OUT"

command -v dig >/dev/null 2>&1 || {
  echo "dig missing, installing dnsutils..."
  sudo apt-get update -qq
  sudo apt-get install -y -qq dnsutils
}
command -v dig >/dev/null 2>&1 || {
  echo "FATAL: no dig available"
  cat "$OUT"
  exit 3
}

for z in baidu.com qq.com taobao.com jd.com 163.com bilibili.com \
         icbc.com.cn ccb.com abchina.com boc.cn \
         tsinghua.edu.cn pku.edu.cn fudan.edu.cn sjtu.edu.cn \
         amazon.com google.com microsoft.com apple.com wikipedia.org cloudflare.com netflix.com \
         paypal.com chase.com hsbc.com americanexpress.com \
         mit.edu harvard.edu berkeley.edu nasa.gov whitehouse.gov gov.uk europa.eu \
         debian.org gnupg.org kernel.org \
         in mx; do
  # NS 发现：滤掉根服务器条目（一轮 referral 伪影的修复），最多取 2 个
  NSLIST=$(dig +short NS "$z" @1.1.1.1 +time=2 +tries=1 2>/dev/null \
           | grep -v 'root-servers\.net\.$' | head -2)
  if [ -z "$NSLIST" ]; then
    echo "$z,no-ns,,DNSKEY,fail,,-" >> "$OUT"
    continue
  fi
  wrote=0
  gotaa=0
  for NS in $NSLIST; do
    NS_IP=$(dig +short A "$NS" @1.1.1.1 +time=2 +tries=1 2>/dev/null | head -1)
    if [ -z "$NS_IP" ]; then
      continue
    fi
    R=$(dig @"$NS_IP" "$z" DNSKEY +ignore +bufsize=4096 +time=2 +tries=1 2>&1)
    SIZE=$(printf '%s\n' "$R" | awk '/MSG SIZE/ {print $NF}' | head -1)
    FLAGS=$(printf '%s\n' "$R" | grep -m1 'flags:')
    if printf '%s' "$FLAGS" | grep -qw aa; then AA=aa; else AA=noaa; fi
    if printf '%s' "$FLAGS" | grep -qw tc; then TC=tc; else TC=-; fi
    echo "$z,$NS,$NS_IP,DNSKEY,${SIZE:-fail},$TC,$AA" >> "$OUT"
    wrote=1
    if [ "$AA" = "aa" ]; then
      gotaa=1
      break
    fi
  done
  if [ "$wrote" = "0" ]; then
    echo "$z,ns-no-a,,DNSKEY,fail,,-" >> "$OUT"
  fi
  sleep 0.2
done

echo "---- round2 scan done ----"
cat "$OUT"
