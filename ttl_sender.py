#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""⑤TTL定位 · GitHub Actions runner 发送端（Azure 公网出口 → 校园网 101.6.156.170）。

入向 TTL 阶梯：对每个 TTL=1..MAX 交替发三种探测（IP ID 全程唯一，段 50xxx/51xxx，
与 ③ 的 40xxx-43xxx 不重叠）：
  C  对照   : 不分片 100B 整包——同时充当路径测绘（等价 traceroute）
  F  仅首片 : MF=1, off=0（含 UDP 头 + 载荷）
  N  仅非首片: MF=0, off=185（尾片位偏移，与 ③ T1 同构）
判读在本机日志即可完成：路由器对 TTL 耗尽的包回 time-exceeded(11/0)；
N 的应答在第 K 档断掉、而 C/F 继续有应答 → 非首片过滤点在第 K 档之后的下一跳。
（注意：若用整包分片的 ping 做阶梯，首片会替非首片"顶包"继续触发应答，转折点不可见
 ——所以必须像本脚本一样单片分开发。）
用法：sudo python3 ttl_sender.py <目标IP> [目标端口] [MAX_TTL] [REPS]
"""
import sys
import time

from scapy.all import ICMP, IP, UDP, Raw, conf, sr1

conf.verb = 0

TARGET = sys.argv[1]
DPORT = int(sys.argv[2]) if len(sys.argv) > 2 else 53535
MAX_TTL = int(sys.argv[3]) if len(sys.argv) > 3 else 30
REPS = int(sys.argv[4]) if len(sys.argv) > 4 else 2
GAP = 0.25        # 同档三连发间隔
TTL_PAUSE = 0.5   # 档间间隔
TIMEOUT = 1.0     # 等应答时长


def build(ttl, kind, pid):
    if kind == 'C':   # 不分片整包：UDP 头 + 88B 载荷
        return IP(dst=TARGET, ttl=ttl, id=pid) / UDP(sport=44444, dport=DPORT) / Raw(
            b'TTL-C-%02d-%04d' % (ttl, pid % 10000) + b'\x55' * 72)
    if kind == 'F':   # 仅首片：MF=1, off=0
        return IP(dst=TARGET, ttl=ttl, id=pid, proto=17, flags=1, frag=0) / UDP(sport=44444, dport=DPORT) / Raw(
            b'TTL-F-%02d-%04d' % (ttl, pid % 10000) + b'\x41' * 64)
    return IP(dst=TARGET, ttl=ttl, id=pid, proto=17, flags=0, frag=185) / Raw(  # N 仅非首片
        b'TTL-N-%02d-%04d' % (ttl, pid % 10000) + b'\x42' * 78)


def probe(ttl, kind, pid):
    p = build(ttl, kind, pid)
    r = sr1(p, timeout=TIMEOUT)
    head = 'PROBE ttl=%-2d type=%s id=%-5d off=%-3d mf=%d len=%d' % (
        ttl, kind, pid, p[IP].frag * 8, int(bool(p[IP].flags)), len(bytes(p)))
    if r is None or not r.haslayer(IP):
        print(head + ' resp=-', flush=True)
        return
    src = r[IP].src
    if r.haslayer(ICMP):
        ic = r[ICMP]
        qid = -1
        try:
            qid = ic.payload[IP].id   # 差错报文引用的原包 IP 头里的 id
        except Exception:
            pass
        print(head + ' resp=%s icmp=%d/%d qid=%d' % (src, ic.type, ic.code, qid), flush=True)
    else:
        print(head + ' resp=%s icmp=-' % src, flush=True)


for rep in range(REPS):
    print('=== REP %d START %d' % (rep, time.time()), flush=True)
    for ttl in range(1, MAX_TTL + 1):
        base = 50000 + rep * 1000 + ttl * 10
        for i, kind in enumerate(('C', 'F', 'N')):
            probe(ttl, kind, base + i)
            time.sleep(GAP)
        time.sleep(TTL_PAUSE)
    time.sleep(2)
print('TTL-LADDER-DONE %d reps x %d ttl x 3' % (REPS, MAX_TTL), flush=True)
