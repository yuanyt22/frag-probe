#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""③首片探测 · GitHub Actions runner 发送端（Azure 公网出口 → 校园网 101.6.156.170）。

四组探测（IP ID 段互不重叠，便于接收端配对）：
  A0  对照 ×3  : 不分片 100B 整包（id 40100-40102）——证明路径本身通
  F1  仅首片 ×30: MF=1, off=0, 内含 UDP 头 + 98B 载荷（id 41000-41029）
  T1  仅尾片 ×30: MF=0, off=185(=1480B)（id 42000-42029）
  M1  仅中间片 ×30: MF=1, off=100(=800B)（id 43000-43029）
发送间隔 0.15s；每发一个打印一行 SENT 记录（发送证明）。
用法：sudo python3 probe_sender.py <目标IP> [目标端口]
"""
import sys
import time

from scapy.all import IP, UDP, Raw, send

TARGET = sys.argv[1]
DPORT = int(sys.argv[2]) if len(sys.argv) > 2 else 53535
GAP = 0.15
GROUP_PAUSE = 8  # 组间停顿：让接收端按时间窗归因每组的计数器增量


def group(name):
    print('=== GROUP %s START %d' % (name, time.time()), flush=True)


def sent(tag, p):
    send(p, verbose=0)
    print('SENT %-8s id=%-6d off=%-4d mf=%d len=%d' % (
        tag, p[IP].id, p[IP].frag * 8, int(bool(p[IP].flags)), len(bytes(p))), flush=True)
    time.sleep(GAP)


# A0 对照：不分片 100B
group('A0')
for i in range(3):
    p = IP(dst=TARGET, id=40100 + i) / UDP(sport=44444, dport=DPORT) / Raw(
        b'A0-CTRL-%04d' % i + b'\x55' * 88)
    sent('A0', p)

time.sleep(GROUP_PAUSE)

# F1 仅首片：MF=1, off=0（一个数据报的第一片，永无后续）
group('F1')
for i in range(30):
    p = IP(dst=TARGET, id=41000 + i, proto=17, flags=1, frag=0) / UDP(sport=44444, dport=DPORT) / Raw(
        b'FIRSTONLY-%04d' % i + b'\x41' * 80)
    sent('F1', p)

time.sleep(GROUP_PAUSE)

# T1 仅尾片：MF=0, off=185 → 1480B 偏移（2 片数据报的尾片位置）
group('T1')
for i in range(30):
    p = IP(dst=TARGET, id=42000 + i, proto=17, flags=0, frag=185) / Raw(
        b'TAILONLY-%04d' % i + b'\x42' * 86)
    sent('T1', p)

time.sleep(GROUP_PAUSE)

# M1 仅中间片：MF=1, off=100 → 800B 偏移（既非首也非尾）
group('M1')
for i in range(30):
    p = IP(dst=TARGET, id=43000 + i, proto=17, flags=1, frag=100) / Raw(
        b'MIDONLY-%04d' % i + b'\x43' * 86)
    sent('M1', p)

print('ALL-SENT %d packets' % 93, flush=True)
