#!/usr/bin/env python3
"""Measure the relay cost of a socat forward vs a direct connection.

Runs inside the gated container: an echo backend plus a real FORWARD_MAP
entry, then compares direct-vs-forwarded on three axes:
  1. echo RTT per message on an established connection
  2. connection-setup cost (connect+close), which includes socat's fork()
  3. bulk throughput
"""
import socket, time, statistics, sys

HOST = "127.0.0.1"
DIRECT_TCP, FWD_TCP = 9999, 59998
DIRECT_UDP, FWD_UDP = 9998, 59997
ITERS = 200
PAYLOAD = b"x" * 64

def med(v): return statistics.median(v) * 1e6  # us

def rtt(sock, n=ITERS):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        sock.sendall(PAYLOAD)
        sock.recv(len(PAYLOAD))
        ts.append(time.perf_counter() - t0)
    return ts

def conn_setup(port, n=ITERS):
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        s = socket.create_connection((HOST, port))
        ts.append(time.perf_counter() - t0)
        s.close()
    return ts

def throughput(port, mb=64):
    s = socket.create_connection((HOST, port))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    chunk = b"y" * (1 << 16)
    total = mb << 20
    sent = 0
    t0 = time.perf_counter()
    # echo server returns everything; drain while sending
    s.setblocking(False)
    got = 0
    while got < total:
        if sent < total:
            try:
                n = s.send(chunk[:min(len(chunk), total - sent)])
                sent += n
            except BlockingIOError:
                pass
        try:
            got += len(s.recv(1 << 16))
        except BlockingIOError:
            pass
    dt = time.perf_counter() - t0
    s.close()
    return total / dt / (1 << 20)

def udp_rtt(port, n=ITERS):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        s.sendto(PAYLOAD, (HOST, port))
        try:
            s.recvfrom(len(PAYLOAD))
            ts.append(time.perf_counter() - t0)
        except socket.timeout:
            pass
    s.close()
    return ts

def report(name, direct, fwd, unit="µs"):
    if not direct or not fwd:
        print(f"{name:34s} insufficient data (direct={len(direct)} fwd={len(fwd)})")
        return
    d, f = med(direct), med(fwd)
    print(f"{name:34s} direct {d:8.1f}µs   forwarded {f:8.1f}µs   relay cost +{f - d:6.1f}µs")

print(f"== socat forward relay cost ({ITERS} iters) ==")

# --- TCP echo RTT on established connections ---
sd = socket.create_connection((HOST, DIRECT_TCP))
sf = socket.create_connection((HOST, FWD_TCP))
report("TCP echo RTT (established)", rtt(sd), rtt(sf))
sd.close(); sf.close()

# --- TCP connection setup (includes fork) ---
report("TCP connect+close", conn_setup(DIRECT_TCP), conn_setup(FWD_TCP))

# --- Throughput ---
d_tp = throughput(DIRECT_TCP)
f_tp = throughput(FWD_TCP)
print(f"{'TCP throughput (MB/s)':34s} direct {d_tp:8.0f}     forwarded {f_tp:8.0f}     ratio {f_tp / d_tp:5.2f}x")

# --- UDP echo RTT ---
report("UDP datagram RTT", udp_rtt(DIRECT_UDP), udp_rtt(FWD_UDP))
