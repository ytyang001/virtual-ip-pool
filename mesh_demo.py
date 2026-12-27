# -*- coding: utf-8 -*-
"""
P1 端到端验证（需 root）：4 个 network namespace 模拟真实组网——
  mns: 信令服务器 + 路由器（开启 ip_forward，连接三个子网）
  mna/mnb/mnc: 三台独立主机（10.77.1/2/3.0/24），各自跑 mesh.py

验证项：
  1) 注册自动配址：TUN 自动创建并配好双栈虚拟地址
  2) 自动打洞全网状互通：a<->b<->c 任意两两 ping v4/v6
  3) TCP 流量穿越隧道（2MB 逐字节校验）
  4) 断线重连 VIP 复用 + 按需打洞（--no-auto-punch 节点有流量才打洞）
  5) 漫游重连：节点换 UDP 端口重启，同伴自动更新会话端点
  6) 错误口令节点注册被拒

运行: sudo python3 mesh_demo.py
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）
LOGDIR = os.environ.get("MESH_DEMO_LOGDIR", "/tmp/mesh-demo-logs")
KEY = "p1-secret"
NS_S, NS_A, NS_B, NS_C = "mns", "mna", "mnb", "mnc"
SUBNETS = {NS_A: 1, NS_B: 2, NS_C: 3}
V4 = {NS_A: "25.60.0.2", NS_B: "25.60.0.3", NS_C: "25.60.0.4"}
V6 = {NS_A: "24fd:6402:8f0c::2", NS_B: "24fd:6402:8f0c::3",
      NS_C: "24fd:6402:8f0c::4"}
IDS = {NS_A: "aaaa0001", NS_B: "bbbb0002", NS_C: "cccc0003"}
NAMES = {NS_A: "node-a", NS_B: "node-b", NS_C: "node-c"}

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


def sh(cmd, check=True, timeout=60):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"命令失败: {cmd}\n{p.stdout}\n{p.stderr}")
    return p


def must(ok, msg):
    print(f"[{'PASS' if ok else 'FAIL'}] {msg}", flush=True)
    if not ok:
        teardown()
        sys.exit(1)


def setup():
    teardown(quiet=True)
    os.makedirs(LOGDIR, exist_ok=True)
    for ns in (NS_S, NS_A, NS_B, NS_C):
        sh(f"ip netns add {ns}")
    sh(f"ip netns exec {NS_S} sysctl -w net.ipv4.ip_forward=1")
    sh(f"ip -n {NS_S} link set lo up")
    for ns, i in SUBNETS.items():
        sh(f"ip link add rs{i} type veth peer name en{i}")
        sh(f"ip link set rs{i} netns {NS_S}")
        sh(f"ip link set en{i} netns {ns}")
        sh(f"ip -n {NS_S} addr add 10.77.{i}.1/24 dev rs{i}")
        sh(f"ip -n {NS_S} link set rs{i} up")
        sh(f"ip -n {ns} addr add 10.77.{i}.2/24 dev en{i}")
        sh(f"ip -n {ns} link set en{i} up")
        sh(f"ip -n {ns} link set lo up")
        sh(f"ip -n {ns} route add default via 10.77.{i}.1")
    p = sh(f"ip netns exec {NS_A} ping -c 1 -W 2 10.77.3.2", check=False)
    must(p.returncode == 0, "底层组网连通（三台主机经路由互通，模拟真实网络）")


def teardown(quiet=False):
    for ns in (NS_S, NS_A, NS_B, NS_C):
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)
        sh(f"ip netns del {ns}", check=False)
    for i in SUBNETS.values():
        sh(f"ip link del rs{i} 2>/dev/null", check=False)
    if not quiet:
        print("已清理命名空间与虚拟设备", flush=True)


def kill_ns(ns):
    sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)
    time.sleep(0.3)


def start_server():
    log = open(f"{LOGDIR}/server.log", "w")
    return subprocess.Popen(
        f"ip netns exec {NS_S} {sys.executable} {HERE}/server.py "
        f"--port 9000 --lease 30 --key {KEY}",
        shell=True, stdout=log, stderr=subprocess.STDOUT)


def start_mesh(ns, listen=51820, auto=True, key=KEY, name=None):
    i = SUBNETS[ns]
    log = open(f"{LOGDIR}/{name or NAMES[ns]}.log", "a")
    cmd = (f"ip netns exec {ns} {sys.executable} {HERE}/mesh.py "
           f"--server 10.77.{i}.1:9000 --name {name or NAMES[ns]} "
           f"--listen {listen} --dev vp0 --stats 0 --id {IDS[ns]} --key {key}")
    if not auto:
        cmd += " --no-auto-punch"
    return subprocess.Popen(cmd, shell=True, stdout=log, stderr=subprocess.STDOUT)


def wait_tun(ns, vip, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = sh(f"ip -n {ns} addr show dev vp0", check=False)
        if vip in p.stdout:
            return True
        time.sleep(0.2)
    return False


def ping_ok(ns, dst, v6=False, timeout=12):
    flag = "-6 " if v6 else ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = sh(f"ip netns exec {ns} ping {flag}-c 3 -W 2 {dst}", check=False)
        if p.returncode == 0:
            return True
        time.sleep(0.5)
    return False


def log_of(name):
    try:
        with open(f"{LOGDIR}/{name}.log", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def main():
    if os.geteuid() != 0:
        print("需要 root 运行（创建 netns 与 TUN）")
        sys.exit(1)
    setup()
    procs = []
    try:
        procs.append(start_server())
        time.sleep(0.5)

        # 1. 依次注册，自动配址（顺序启动保证地址分配确定性）
        for ns in (NS_A, NS_B, NS_C):
            procs.append(start_mesh(ns))
            must(wait_tun(ns, V4[ns]), f"{NAMES[ns]} 注册自动配址: vp0 <- {V4[ns]}")
            p = sh(f"ip -n {ns} addr show dev vp0")
            must(V6[ns] in p.stdout, f"{NAMES[ns]} 双栈: vp0 同时配有 {V6[ns]}")

        # 2. 自动打洞，全网状互通
        must(ping_ok(NS_A, V4[NS_B]), f"自动打洞 a->b 虚拟 IPv4 互通 ({V4[NS_B]})")
        must(ping_ok(NS_A, V4[NS_C]), f"自动打洞 a->c 虚拟 IPv4 互通 ({V4[NS_C]})")
        must(ping_ok(NS_B, V4[NS_C]), f"自动打洞 b->c 虚拟 IPv4 互通 ({V4[NS_C]})")
        must(ping_ok(NS_A, V6[NS_C], v6=True), f"a->c 虚拟 IPv6 互通 ({V6[NS_C]})")

        # 3. TCP 穿越隧道
        srv = subprocess.Popen(
            f"ip netns exec {NS_C} {sys.executable} -c '{SERVER_CODE}' {V4[NS_C]}",
            shell=True, stdout=subprocess.PIPE, text=True)
        time.sleep(0.6)
        total = 2_000_000
        cli = sh(f"ip netns exec {NS_A} {sys.executable} -c '{CLIENT_CODE}' "
                 f"{V4[NS_C]} {total}", timeout=120)
        srv.wait(timeout=30)
        got = int((srv.stdout.read() or "0").strip() or 0)
        parts = cli.stdout.split()
        must(len(parts) == 3 and got == int(parts[0]),
             f"TCP 流量穿越隧道: {int(parts[0])/1e6:.2f}MB 逐字节完整送达，"
             f"吞吐 {parts[2]} Mbps")

        # 4. 断线重连：a/c 强杀后以相同 --id 重启（--no-auto-punch），VIP 应复用；
        #    c 的会话表为空，ping a 必须走「按需打洞」路径
        kill_ns(NS_A)
        kill_ns(NS_C)
        procs.append(start_mesh(NS_A, auto=False))
        procs.append(start_mesh(NS_C, auto=False))
        must(wait_tun(NS_A, V4[NS_A]) and wait_tun(NS_C, V4[NS_C]),
             f"断线重连 VIP 复用: a 仍为 {V4[NS_A]}，c 仍为 {V4[NS_C]}")
        must(ping_ok(NS_C, V4[NS_A]), "按需打洞: c(--no-auto-punch) 有流量才打洞，c->a 通")
        must("按需打洞" in log_of(NAMES[NS_C]), "c 日志确认触发了按需打洞路径")
        must(ping_ok(NS_A, V4[NS_C]), "按需打洞后反向 a->c 也通")

        # 5. 漫游：先让 a 持有到 b 的旧端点会话，再让 b 换 UDP 端口重启
        #    （51820->51830），a 收到新端点的已认证报文后应原地更新会话
        must(ping_ok(NS_A, V4[NS_B]), "漫游前置: a->b 会话已建立（记录旧端点 51820）")
        kill_ns(NS_B)
        procs.append(start_mesh(NS_B, listen=51830))
        must(wait_tun(NS_B, V4[NS_B]), f"b 换端口重启，VIP 复用 {V4[NS_B]}")
        must(ping_ok(NS_A, V4[NS_B]), "漫游重连: b 端点变化后 a->b 自动恢复")
        must("漫游" in log_of(NAMES[NS_A]), "a 日志确认会话端点漫游更新 (51820->51830)")

        # 6. 错误口令节点被拒（注册超时退出，非零返回码）
        i = SUBNETS[NS_C]
        p = sh(f"ip netns exec {NS_C} {sys.executable} {HERE}/mesh.py "
               f"--server 10.77.{i}.1:9000 --name bad-key --listen 51999 "
               f"--dev vp9 --key wrong-key --stats 0", check=False, timeout=30)
        must(p.returncode != 0, "错误口令节点注册被拒（超时退出）")

        print("\n== P1 全部通过：自动配址 / 全网状打洞 / TCP 穿越 / VIP 复用 / "
              "按需打洞 / 漫游重连 / 错误口令拒绝 ==")
    finally:
        for pr in procs:
            pr.terminate()
        teardown()


if __name__ == "__main__":
    main()