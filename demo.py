# -*- coding: utf-8 -*-
"""
端到端演示：在同一进程内启动信令服务器 + 设备节点，强制加密
（ChaCha20+HMAC，无明文模式），验证：
  1) 注册后从虚拟地址池获得唯一虚拟 IP；
  2) 设备互相发现（peers）；
  3) 服务端协调 UDP 打洞，建立点对点直连；
  4) 打洞后双向直发数据（不经服务器）；
  5) 第三台设备随时加入并与已有设备打洞；
  6) 错误口令的设备无法注册（报文被静默丢弃）。
分别在默认口令与自定义口令下跑一遍。

运行: python3 demo.py
"""
import sys
import time

import os
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

from server import Server
from client import Node
from crypto import Cipher


def wait_until(cond, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def must(cond, msg):
    if not cond:
        print(f"[FAIL] {msg}")
        sys.exit(1)
    print(f"[PASS] {msg}")


def run_suite(key=None):
    mode = "默认口令" if key is None else f"自定义口令(key={key!r})"
    print(f"\n======== 加密模式 · {mode} ========")
    cipher = Cipher(key)
    srv = Server(("127.0.0.1", 0), pool="25.60.0.0/24",
                 pool6="24fd:6402:8f0c::/64", lease=30, cipher=cipher).start()
    server_addr = ("127.0.0.1", srv.addr[1])
    print(f"== 信令服务器已启动 {server_addr}，"
          f"虚拟网段 25.60.0.0/24 + 24fd:6402:8f0c::/64 ==\n")

    a = Node(server_addr, "phone", cipher=cipher)
    b = Node(server_addr, "laptop", cipher=cipher)
    c = Node(server_addr, "camera", cipher=cipher)
    nodes = [a, b, c]
    try:
        # 1. 注册与双栈地址分配
        for n in nodes:
            n.register()
        vips = [n.vip for n in nodes]
        vips6 = [n.vip6 for n in nodes]
        must(len(set(vips)) == 3 and all(v.startswith("25.60.0.") for v in vips),
             f"三台设备获得唯一虚拟IPv4: {vips}")
        must(len(set(vips6)) == 3 and all(v.startswith("24fd:6402:8f0c::") for v in vips6),
             f"三台设备获得唯一虚拟IPv6: {vips6}")

        # 2. 设备发现
        pa = a.peers()
        must({p["vip"] for p in pa} == {b.vip, c.vip},
             f"phone 发现同伴: {[p['vip'] + '/' + p['name'] for p in pa]}")

        # 3. UDP 打洞：故意用对端的虚拟 IPv6 发起，验证 v6->v4 别名解析
        must(a.punch(b.vip6), f"phone 用 IPv6 地址 {b.vip6} 打洞 laptop 成功")
        must(wait_until(lambda: a.vip in b.sessions and b.vip in a.sessions),
             "双方均已记录直连通道")

        # 4. 点对点直发数据（走已打通的映射，不经服务器；发送目标也用 IPv6）
        must(a.send_text(b.vip6, "hello from phone"), "phone -> laptop 直发消息并收到ACK")
        must(b.send_text(a.vip, "hi from laptop"), "laptop -> phone 直发消息并收到ACK")
        must(wait_until(lambda: b.inbox and b.inbox[-1] == (a.vip, "hello from phone")
                        and a.inbox and a.inbox[-1] == (b.vip, "hi from laptop")),
             "双向消息内容校验一致")

        # 5. 新设备加入后与已有设备打洞
        must(c.punch(a.vip), f"camera({c.vip}) <-> phone({a.vip}) 打洞成功")
        must(c.send_text(a.vip, "snapshot ready"), "camera -> phone 直发消息并收到ACK")
        must(wait_until(lambda: a.inbox[-1] == (c.vip, "snapshot ready")),
             "phone 收到 camera 消息")

        # 6. 错误口令设备必须被拒绝
        eve = Node(server_addr, "eve", verbose=False, cipher=Cipher("wrong-key"))
        try:
            rejected = False
            try:
                eve.register()
            except RuntimeError:
                rejected = True
            must(rejected, "错误口令设备注册被拒绝（密文无法通过HMAC校验）")
        finally:
            eve.close()

        print(f"== {mode} 全部通过 ==")
    finally:
        for n in nodes:
            n.close()
        srv.stop()


def main():
    run_suite(key=None)
    run_suite(key="demo-secret")
    print("\n== 全部场景通过：地址分配 / 设备发现 / UDP打洞 / P2P直连 / 强制加密与密钥隔离 ==")


if __name__ == "__main__":
    main()