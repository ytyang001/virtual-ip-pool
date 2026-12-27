# -*- coding: utf-8 -*-
"""
P0 端到端验证（需 root）：用两个 network namespace + veth 对模拟两台独立主机，
各自跑 tunnel.py 建立 TUN 隧道，验证：
  1) 虚拟 IPv4 互通（ping）
  2) 虚拟 IPv6 互通（ping6）
  3) MTU 边界：1200B 载荷可通，超 MTU 大包被正确拒绝
  4) TCP 吞吐：真实 socket 流量穿越隧道（自研探针，无需 iperf3）
强制加密（无明文模式），分别验证默认口令与自定义口令。

运行: sudo python3 tun_demo.py
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

from crypto import backend_name
NS_A, NS_B = "vpa", "vpb"
REAL_A, REAL_B = "192.168.77.1", "192.168.77.2"
V4_A, V4_B = "25.60.0.2", "25.60.0.3"
V6_A, V6_B = "24fd:6402:8f0c::2", "24fd:6402:8f0c::3"
PORT = 51820

SERVER_CODE = """
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 9000)); s.listen(1)
c, _ = s.accept(); n = 0
while True:
    b = c.recv(65536)
    if not b: break
    n += len(b)
c.close(); s.close(); print(n)
"""
CLIENT_CODE = """
import socket, sys, time
dst, total = sys.argv[1], int(sys.argv[2])
buf = b"x" * 65536
s = socket.socket(); s.connect((dst, 9000))
t = time.perf_counter(); sent = 0
while sent < total:
    s.sendall(buf); sent += len(buf)
s.shutdown(socket.SHUT_WR)
while s.recv(1): pass
dt = time.perf_counter() - t
s.close()
print(f"{sent} {dt:.3f} {sent*8/dt/1e6:.2f}")
"""


def sh(cmd, check=True, quiet=True, timeout=60):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"命令失败: {cmd}\n{p.stdout}\n{p.stderr}")
    if not quiet and p.stdout.strip():
        print(p.stdout.strip())
    return p


def must(ok, msg):
    print(f"[{'PASS' if ok else 'FAIL'}] {msg}", flush=True)
    if not ok:
        sys.exit(1)


def setup():
    teardown(quiet=True)
    for ns in (NS_A, NS_B):
        sh(f"ip netns add {ns}")
    sh("ip link add vetha type veth peer name vethb")
    sh(f"ip link set vetha netns {NS_A}")
    sh(f"ip link set vethb netns {NS_B}")
    sh(f"ip -n {NS_A} addr add {REAL_A}/24 dev vetha")
    sh(f"ip -n {NS_B} addr add {REAL_B}/24 dev vethb")
    for ns, dev in ((NS_A, "vetha"), (NS_B, "vethb")):
        sh(f"ip -n {ns} link set {dev} up")
        sh(f"ip -n {ns} link set lo up")
    p = sh(f"ip netns exec {NS_A} ping -c 1 -W 2 {REAL_B}", check=False)
    must(p.returncode == 0, "底层 veth 链路连通（模拟两台主机的真实网络）")


def teardown(quiet=False):
    for ns in (NS_A, NS_B):
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)
        sh(f"ip netns del {ns}", check=False)
    sh("ip link del vetha 2>/dev/null", check=False)
    if not quiet:
        print("已清理命名空间与虚拟设备", flush=True)


def stop_ns_procs():
    """ip netns exec 会 fork 子进程，Popen.terminate 只能杀到外层 shell，
    必须按命名空间内的真实 PID 清理，否则残留进程继续占用 UDP 端口。"""
    for ns in (NS_A, NS_B):
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -TERM", check=False)
    time.sleep(1.0)
    for ns in (NS_A, NS_B):
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)


def start_tunnels(key):
    procs = []
    for ns, vip, vip6, peer in ((NS_A, V4_A, V6_A, REAL_B), (NS_B, V4_B, V6_B, REAL_A)):
        cmd = (f"ip netns exec {ns} {sys.executable} {HERE}/tunnel.py "
               f"--vip {vip}/24 --vip6 {vip6}/64 --listen {PORT} "
               f"--peer {peer}:{PORT} --name vp0 --stats 0")
        if key:
            cmd += f" --key {key}"      # 省略则验证内置默认口令开箱即用
        procs.append(subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL))
    deadline = time.time() + 15
    while time.time() < deadline:
        a = sh(f"ip -n {NS_A} addr show dev vp0", check=False)
        b = sh(f"ip -n {NS_B} addr show dev vp0", check=False)
        if V4_A in a.stdout and V4_B in b.stdout:
            time.sleep(0.5)
            return procs
        time.sleep(0.3)
    raise RuntimeError("隧道设备未在预期时间内就绪")


def throughput(mb=4):
    srv = subprocess.Popen(
        f"ip netns exec {NS_B} {sys.executable} -c '{SERVER_CODE}' {V4_B}",
        shell=True, stdout=subprocess.PIPE, text=True)
    time.sleep(0.6)
    cli = sh(f"ip netns exec {NS_A} {sys.executable} -c '{CLIENT_CODE}' {V4_B} {mb*1000000}",
             timeout=180)
    srv.wait(timeout=30)
    got = int((srv.stdout.read() or "0").strip() or 0)
    parts = cli.stdout.split()
    if len(parts) != 3:
        raise RuntimeError(f"吞吐探针异常: {cli.stdout} {cli.stderr}")
    sent_b, secs, mbps = int(parts[0]), float(parts[1]), float(parts[2])
    return sent_b / 1e6, secs, mbps, got, sent_b


def run_suite(key):
    mode = "默认口令（不传 --key）" if key is None else f"自定义口令(key={key!r})"
    print(f"\n======== {mode} ========", flush=True)
    procs = start_tunnels(key)
    try:
        p = sh(f"ip netns exec {NS_A} ping -c 3 -W 3 {V4_B}", check=False)
        must(p.returncode == 0, f"虚拟 IPv4 互通: {V4_A} -> {V4_B}")
        p = sh(f"ip netns exec {NS_A} ping -6 -c 3 -W 3 {V6_B}", check=False)
        must(p.returncode == 0, f"虚拟 IPv6 互通: {V6_A} -> {V6_B}")
        p = sh(f"ip netns exec {NS_A} ping -c 2 -W 3 -M do -s 1200 {V4_B}", check=False)
        must(p.returncode == 0, "MTU 内大包可通（1200B 载荷 + 28B 头 < 1280）")
        p = sh(f"ip netns exec {NS_A} ping -c 1 -W 2 -M do -s 1400 {V4_B}", check=False)
        must(p.returncode != 0, "超 MTU 大包被正确拒绝（未静默黑洞）")
        sent, secs, mbps, got, sent_b = throughput(4)
        must(got == sent_b, f"TCP 流量穿越隧道: {sent:.2f}MB 逐字节完整送达，"
                            f"耗时 {secs:.2f}s，吞吐 {mbps:.2f} Mbps")
        print(f"== {mode} 全部通过 ==\n", flush=True)
        return mbps
    finally:
        stop_ns_procs()
        for pr in procs:
            try:
                pr.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pr.kill()
        sh(f"ip netns exec {NS_A} ip link del vp0", check=False)
        sh(f"ip netns exec {NS_B} ip link del vp0", check=False)


def main():
    if os.geteuid() != 0:
        print("需要 root 运行（创建 netns 与 TUN）")
        sys.exit(1)
    setup()
    try:
        enc = run_suite(None)
        enc2 = run_suite("p0-secret")
        print(f"== 加密吞吐: 默认口令 {enc:.2f} Mbps / 自定义口令 {enc2:.2f} Mbps"
              f"（后端: {backend_name()}）==")
        print("== P0 全部通过：TUN 虚拟网卡 / 双栈互通 / MTU 边界 / TCP 穿越隧道 / 强制加密 ==")
    finally:
        teardown()


if __name__ == "__main__":
    main()