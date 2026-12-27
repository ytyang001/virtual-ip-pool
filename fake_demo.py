# -*- coding: utf-8 -*-
"""
抽象层回归（无需 root、无需 network namespace、纯标准库）。

用 TunDeviceFake + FakeNet 把「设备读写」和「主机网络配置」全部换到内存里，
再接一个真实信令服务器与两个真实 MeshNode，在 Linux 沙箱里跑完整数据面：

  1) TunDevice 接口一致性 / FakeTun 读写 / FakeNet 命令契约
  2) 注册自动配址（双栈地址、MTU、MSS clamp、防环路旁路命令）
  3) 自动打洞建立会话
  4) IPv4 / IPv6 裸 IP 包双向逐字节穿越（加密封包 + 会话路由 + 防欺骗校验）
  5) 组播过滤、无路由丢弃
  6) 伪造源 IP 的已加密 DATA 帧被拒、错误口令帧被拒
  7) 退出时设备关闭与命令层清理

这是 Windows 移植前的可测试性基线：上层逻辑全部在此验证，
真 Windows 上只需验证 TunDeviceWintun 这一薄层。

运行: python3 fake_demo.py
"""
import os
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

import tun
from crypto import Cipher, backend_name
from mesh import MeshNode
from tunnel import DATA, MAGIC, Tunnel
SERVER_PORT = int(os.environ.get("FAKE_DEMO_SERVER_PORT", "19100"))
PORT_A, PORT_B = 19101, 19102
KEY = "fake-secret"
V6_NET = "24fd:6402:8f0c:"


def must(ok, msg):
    print(f"[{'PASS' if ok else 'FAIL'}] {msg}", flush=True)
    if not ok:
        sys.exit(1)


def wait(cond, timeout=10.0, desc="条件"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(0.02)
    return False


def ipv4_packet(src, dst, payload=b"fake-tun-payload"):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 1, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def ipv6_packet(src, dst, payload=b"fake-tun-v6"):
    hdr = struct.pack("!IHBB16s16s", 6 << 28, len(payload), 58, 64,
                      socket.inet_pton(socket.AF_INET6, src),
                      socket.inet_pton(socket.AF_INET6, dst))
    return hdr + payload


# --------------------------------------------------------------------------
# 1. 接口 / 契约测试
# --------------------------------------------------------------------------
def test_device_contract():
    print("\n==== 设备抽象与命令层契约 ====", flush=True)
    api = ("open", "waitable", "read_packet", "write_packet", "close",
           "configure", "bypass_route", "pin_bypass_route", "clamp_mss",
           "cleanup", "reconfigure")
    for cls in (tun.TunDeviceLinux, tun.TunDeviceFake):
        must(all(hasattr(cls, m) for m in api), f"{cls.__name__} 实现完整 TunDevice 接口")
    must(isinstance(tun.create_device(kind="fake"), tun.TunDeviceFake),
         "create_device(kind='fake') 返回内存后端")
    must(isinstance(tun.create_device(kind="linux"), tun.TunDeviceLinux),
         "create_device(kind='linux') 返回 Linux 后端")
    must(hasattr(tun, "TunDeviceWintun")
         and all(hasattr(tun.TunDeviceWintun, m)
                 for m in ("open", "waitable", "read_packet", "write_packet", "close")),
         "Windows 后端 TunDeviceWintun 实现完整 TunDevice 接口")
    if sys.platform.startswith("win"):
        must(isinstance(tun.create_device(kind="wintun"), tun.TunDeviceWintun),
             "Windows 平台默认后端为 TunDeviceWintun")
    else:
        try:
            tun.create_device(kind="wintun").open()
            ok = False
        except RuntimeError:
            ok = True
        must(ok, "非 Windows 平台调用 wintun 后端明确报错")

    net = tun.FakeNet()
    dev = tun.TunDeviceFake("fake-x", net)
    dev.open()
    must(dev.waitable().fileno() >= 0, "FakeTun.waitable() 是可注册进 selectors 的 socket")
    p = ipv4_packet("25.60.0.2", "25.60.0.3", b"x" * 32)
    dev.inject(p)
    must(dev.read_packet() == p, "FakeTun 注入/读回裸 IP 包逐字节一致")
    must(dev.read_packet() is None, "FakeTun 无包时返回 None（非阻塞语义一致）")
    must(dev.write_packet(p) and dev.pop_outgoing() == [p],
         "FakeTun 写出的包进入 outgoing 供断言")

    dev.configure("25.60.0.2/24", "24fd:6402:8f0c::2/64", 1280)
    dev.clamp_mss()
    dev.pin_bypass_route("10.0.0.1")
    dev.cleanup()
    cmds = net.commands
    for c in ("ip link set dev fake-x mtu 1280",
              "ip addr replace 25.60.0.2/24 dev fake-x",
              "ip -6 addr replace 24fd:6402:8f0c::2/64 dev fake-x nodad",
              "ip link set dev fake-x up",
              "ip route replace 10.0.0.1/32 dev fake0",
              "ip link set dev fake-x down"):
        must(c in cmds, f"命令层生成且记录了: {c}")
    must(any(isinstance(c, str) and "TCPMSS --clamp-mss-to-pmtu" in c for c in cmds),
         "MSS clamping 命令语义不变")
    dev.close()
    dev.close()
    must(dev._notify is None, "FakeTun.close() 幂等且释放 socket")

    # 纯解析 / 过滤逻辑
    must(tun.dst_of(p)[0] == 4 and socket.inet_ntoa(tun.dst_of(p)[1]) == "25.60.0.3",
         "dst_of 解析 IPv4 目的地址")
    must(tun.src_of(p)[0] == 4 and socket.inet_ntoa(tun.src_of(p)[1]) == "25.60.0.2",
         "src_of 解析 IPv4 源地址")
    v6 = ipv6_packet("24fd:6402:8f0c::2", "24fd:6402:8f0c::3")
    must(tun.dst_of(v6)[0] == 6 and tun.src_of(v6)[0] == 6, "双栈包解析均可识别")
    must(Tunnel._is_unicast_ip(ipv4_packet("25.60.0.2", "25.60.0.3")),
         "单播 IPv4 允许通过")
    must(not Tunnel._is_unicast_ip(ipv4_packet("25.60.0.2", "224.0.0.1")),
         "组播 IPv4 被过滤")
    must(not Tunnel._is_unicast_ip(ipv4_packet("25.60.0.2", "255.255.255.255")),
         "广播 IPv4 被过滤")
    must(Tunnel._is_unicast_ip(v6), "单播 IPv6 允许通过")


# --------------------------------------------------------------------------
# 2. 端到端：真实信令服务器 + 两个注入 FakeTun 的 MeshNode
# --------------------------------------------------------------------------
class Harness:
    def __init__(self):
        self.server = None
        self.dev_a = tun.TunDeviceFake("fake-a")
        self.dev_b = tun.TunDeviceFake("fake-b")
        self.net_a, self.net_b = self.dev_a.net, self.dev_b.net
        self.a = MeshNode(("127.0.0.1", SERVER_PORT), "fake-a", PORT_A, KEY,
                          device=self.dev_a, verbose=False, stats=0)
        self.b = MeshNode(("127.0.0.1", SERVER_PORT), "fake-b", PORT_B, KEY,
                          device=self.dev_b, verbose=False, stats=0)
        self.threads = []

    def start(self):
        self.server = subprocess.Popen(
            [sys.executable, f"{HERE}/server.py", "--host", "127.0.0.1",
             "--port", str(SERVER_PORT), "--lease", "30", "--key", KEY],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.4)
        for node in (self.a, self.b):
            t = threading.Thread(target=node.run, daemon=True)
            t.start()
            self.threads.append(t)
        must(wait(lambda: self.a.vip and self.b.vip and
                  self.a.tun is not None and self.b.tun is not None,
                  desc="注册"), "两个节点注册成功并自动创建 TUN 设备")
        must(self.a.vip6 and self.b.vip6, "双栈虚拟 IPv6 地址已分配")
        must(wait(lambda: self.b.vip in self.a.sessions and
                  self.a.vip in self.b.sessions,
                  desc="打洞"), "自动打洞建立双向会话")

    def stop(self):
        for node in (self.a, self.b):
            node.stop()
        for t in self.threads:
            t.join(timeout=3)
        if self.server:
            self.server.terminate()
            try:
                self.server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.server.kill()


def expect_packet(h, src, dst, pkt, desc):
    before = dst.st["rx"]
    src.tun.inject(pkt)
    ok = wait(lambda: dst.st["rx"] > before, timeout=6)
    out = dst.tun.pop_outgoing()
    must(ok and pkt in out, desc)


def test_end_to_end():
    print("\n==== FakeTun 端到端 mesh 回归 ====", flush=True)
    h = Harness()
    try:
        h.start()

        # 命令层契约：注册后自动配址、旁路路由、MSS clamp
        cmds = h.net_a.commands
        must(any(isinstance(c, str) and f"ip addr replace {h.a.vip}/24" in c for c in cmds),
             f"自动配址: 生成 ip addr replace {h.a.vip}/24")
        must(any(isinstance(c, str) and f"{h.a.vip6}/64 dev fake-a nodad" in c for c in cmds),
             "双栈: 生成 IPv6 配址命令（含 nodad）")
        must(any(isinstance(c, str) and "mtu 1280" in c for c in cmds),
             "MTU 1280 已配置")
        must(("bypass_route", "127.0.0.1") in cmds,
             "启用隧道前记录真实出口（防路由环路）")
        must(any(isinstance(c, str) and "ip route replace 127.0.0.1/32 dev fake0" in c
                 for c in cmds), "防环路 /32 明细路由语义不变")
        must(any(isinstance(c, str) and "TCPMSS --clamp-mss-to-pmtu" in c for c in cmds),
             "MSS clamping 已启用")

        # 数据面：双栈裸 IP 包双向逐字节穿越
        p4 = ipv4_packet(h.a.vip, h.b.vip, b"A->B " * 20)
        expect_packet(h, h.a, h.b, p4, "IPv4 裸 IP 包 A->B 逐字节穿越（加密+路由+解封）")
        p4b = ipv4_packet(h.b.vip, h.a.vip, b"B->A " * 20)
        expect_packet(h, h.b, h.a, p4b, "IPv4 裸 IP 包 B->A 逐字节穿越")
        p6 = ipv6_packet(h.a.vip6, h.b.vip6, b"v6 " * 20)
        expect_packet(h, h.a, h.b, p6, "IPv6 裸 IP 包 A->B 逐字节穿越")

        # 过滤与无路由
        before = h.a.st["skipped"]
        h.a.tun.inject(ipv4_packet(h.a.vip, "224.0.0.1", b"mcast"))
        must(wait(lambda: h.a.st["skipped"] > before), "组播/广播包被过滤，未进入隧道")
        must(h.b.tun.pop_outgoing() == [], "被过滤的包没有送达对端")
        before = h.a.st["no_route"]
        h.a.tun.inject(ipv4_packet(h.a.vip, "25.60.0.99", b"no-route"))
        must(wait(lambda: h.a.st["no_route"] > before), "未知目的地址走无路由丢弃（不误发）")

        # 安全：已正确加密但包内源 IP 与端点归属不匹配 -> 拒绝写 TUN
        before = h.b.st["spoof"]
        forged = ipv4_packet(h.a.vip, h.b.vip, b"spoofed-src")
        cipher = Cipher(KEY, replay_window=65536, domain=1)
        frame = cipher.seal_raw(forged, MAGIC + bytes([DATA]))
        third = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        third.sendto(frame, ("127.0.0.1", PORT_B))
        third.close()
        must(wait(lambda: h.b.st["spoof"] > before),
             "加密合法但端点与包内源 IP 不匹配的 DATA 被判欺骗并丢弃")
        must(h.b.tun.pop_outgoing() == [], "伪造源 IP 的包未写入 TUN")

        # 安全：错误口令帧被拒
        before = h.b.st["bad_crypto"]
        bad = Cipher("wrong-key", replay_window=65536, domain=1)
        h.a.sock.sendto(bad.seal_raw(p4, MAGIC + bytes([DATA])),
                        ("127.0.0.1", PORT_B))
        must(wait(lambda: h.b.st["bad_crypto"] > before),
             "错误口令的 DATA 帧完整性校验失败被拒")

        print(f"-- 统计 A: tx={h.a.st['tx']} rx={h.a.st['rx']} "
              f"skipped={h.a.st['skipped']} no_route={h.a.st['no_route']}")
        print(f"-- 统计 B: tx={h.b.st['tx']} rx={h.b.st['rx']} "
              f"spoof={h.b.st['spoof']} bad_crypto={h.b.st['bad_crypto']}")
    finally:
        h.stop()

    must(h.dev_a._notify is None and h.dev_b._notify is None,
         "退出时 TunDevice.close() 释放设备")
    for net in (h.net_a, h.net_b):
        must(any(isinstance(c, str) and "ip link set dev" in c and " down" in c
                 for c in net.commands), "退出时命令层执行了清理（link down / addr del）")


def main():
    test_device_contract()
    test_end_to_end()
    print(f"\n== 全部通过：TunDevice 抽象 / FakeTun 端到端 mesh / 加密与防欺骗 "
          f"（加密后端 {backend_name()}）==", flush=True)


if __name__ == "__main__":
    main()
