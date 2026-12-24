#!/bin/bash
# E5-B2 scan: find production DNS responses >1472B over UDP (DNSKEY at zone apex,
# queried directly at the zone's first authoritative server).
# Robust by design: no set -e, no pipefail, every dig guarded, CSV always produced.
set +e
set +o pipefail

OUT=scan_e5b2.csv
echo "zone,ns,ip,qtype,size,tc" > "$OUT"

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

for z in . com net org nl se cz br fr de uk jp cn io dev app edu info xyz cloud me co eu us nz ru pl it es ca au ch at be dk fi no is ie pt gr hk tw kr in sg id vn th tr il ae za mx ar cl pe; do
  NS="(root)"
  NS_IP=a.root-servers.net
  if [ "$z" != "." ]; then
    NS=$(dig +short NS "$z" @1.1.1.1 +time=2 +tries=1 2>/dev/null | head -1)
    if [ -z "$NS" ]; then
      echo "$z,no-ns,,DNSKEY,fail,-" >> "$OUT"
      continue
    fi
    NS_IP=$(dig +short A "$NS" @1.1.1.1 +time=2 +tries=1 2>/dev/null | head -1)
    if [ -z "$NS_IP" ]; then
      echo "$z,$NS,no-ip,DNSKEY,fail,-" >> "$OUT"
      continue
    fi
  fi
  R=$(dig @"$NS_IP" "$z" DNSKEY +ignore +bufsize=4096 +time=2 +tries=1 2>&1)
  SIZE=$(printf '%s\n' "$R" | awk '/MSG SIZE/ {print $NF}' | head -1)
  if printf '%s\n' "$R" | grep -m1 'flags:' | grep -qw tc; then
    TC=tc
  else
    TC=-
  fi
  echo "$z,$NS,$NS_IP,DNSKEY,${SIZE:-fail},$TC" >> "$OUT"
  sleep 0.2
done

echo "---- scan done ----"
cat "$OUT"
