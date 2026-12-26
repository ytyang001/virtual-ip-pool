# -*- coding: utf-8 -*-
"""
P0：Linux TUN 隧道守护进程（静态对端配置，两台 Linux 直接对打）。

数据平面：从 tun 读裸 IP 包 -> 二进制封包(+可选加密) -> UDP 直发对端；
          收 UDP -> 校验解密 -> 写回 tun，内核交付给任意应用。
控制平面（地址池/发现/打洞）在 P1 接入，P0 用 --peer 静态指定对端真实端点。

帧格式（二进制，不用 JSON，避免 Base64 膨胀与解析开销）:
    加密: b"VT1" + type(1B) + nonce(12B) + 密文 + tag(16B)   开销 32B
    明文: b"VT0" + type(1B) + 裸IP包                        开销 4B
    type: 1=DATA(IP包)  2=KEEPALIVE(保活 NAT 映射)

用法（两台机器，各自 root）:
  A: python3 tunnel.py --vip 25.60.0.2/24 --vip6 24fd:6402:8f0c::2/64 \
         --listen 51820 --peer <B真实IP>:51820 --key secret
  B: python3 tunnel.py --vip 25.60.0.3/24 --vip6 24fd:6402:8f0c::3/64 \
         --listen 51820 --peer <A真实IP>:51820 --key secret
  之后 ping 25.60.0.3 / ssh 25.60.0.3 等任意 IP 流量即可走隧道。
"""
import argparse
import os
import selectors
import signal
import socket
import time

import tun
from crypto import Cipher, backend_name
from protocol import parse_addr, addr_str

DATA, KEEPALIVE = 1, 2
MAGIC_ENC, MAGIC_RAW = b"VT1", b"VT0"
MAX_READ = 65535
DRAIN_BUDGET = 64          # 单次唤醒最多处理的包数，保证两个方向公平


class Tunnel:
    def __init__(self, peer, listen_port, vip4=None, vip6=None, mtu=1280,
                 key=None, name="vp%d", keepalive=15, stats=5, verbose=True):
        self.peer = peer
        self.vip4, self.vip6, self.mtu = vip4, vip6, mtu
        self.keepalive, self.stats_interval = keepalive, stats
        self.verbose = verbose
        self.cipher = Cipher(key, replay_window=65536, domain=1) if key else None
        self.magic = MAGIC_ENC if key else MAGIC_RAW
        self.running = False
        self.st = dict(tx=0, tx_b=0, rx=0, rx_b=0, bad_crypto=0,
                       foreign=0, skipped=0, tun_err=0)

        # 先记录对端真实 IP 的现有出口，稍后固定明细路由，避免封装包钻进隧道形成环路
        self._bypass = tun.bypass_route(peer[0])
        self.tun_fd, self.dev = tun.open_tun(name)
        tun.configure(self.dev, vip4, vip6, mtu)
        tun.pin_bypass_route(peer[0], self._bypass)
        tun.clamp_mss(self.dev)

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", listen_port))
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self._last_keepalive = 0.0
        self._last_stats = time.time()
        self._last_rx = time.time()

    def log(self, *a):
        if self.verbose:
            print(f"[{self.dev}]", *a, flush=True)

    # ---------- 封包 / 拆包 ----------
    def _frame(self, kind, payload=b""):
        header = self.magic + bytes([kind])
        if self.cipher:
            return self.cipher.seal_raw(payload, header)
        return header + payload

    def _unframe(self, blob):
        """返回 (kind, payload) 或 None。"""
        if len(blob) < 4 or blob[:3] != self.magic:
            return None
        kind = blob[3]
        if self.cipher:
            payload = self.cipher.open_raw(blob, blob[:4])
            if payload is None:
                return None
        else:
            payload = blob[4:]
        return kind, payload

    @staticmethod
    def _is_unicast_ip(packet):
        """过滤组播/广播（NDP、mDNS 等），P0 隧道只承载单播。"""
        info = tun.dst_of(packet)
        if not info:
            return False
        ver, dst = info
        if ver == 4:
            return not (dst[0] >= 224 or dst == b"\xff\xff\xff\xff")
        return dst[0] != 0xFF

    # ---------- 两个方向 ----------
    def _tun_to_udp(self):
        for _ in range(DRAIN_BUDGET):
            try:
                pkt = os.read(self.tun_fd, MAX_READ)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if not pkt:
                return
            if not self._is_unicast_ip(pkt):
                self.st["skipped"] += 1
                continue
            try:
                self.sock.sendto(self._frame(DATA, pkt), self.peer)
            except OSError:
                self.st["tun_err"] += 1
                continue
            self.st["tx"] += 1
            self.st["tx_b"] += len(pkt)

    def _udp_to_tun(self):
        for _ in range(DRAIN_BUDGET):
            try:
                blob, addr = self.sock.recvfrom(MAX_READ)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if addr != self.peer:            # P0 静态对端，其余来源一律丢弃
                self.st["foreign"] += 1
                continue
            out = self._unframe(blob)
            if out is None:
                self.st["bad_crypto"] += 1
                continue
            kind, payload = out
            self._last_rx = time.time()
            if kind != DATA or not payload:
                continue
            try:
                os.write(self.tun_fd, payload)
            except OSError:
                self.st["tun_err"] += 1
                continue
            self.st["rx"] += 1
            self.st["rx_b"] += len(payload)

    # ---------- 主循环 ----------
    def run(self):
        self.running = True
        sel = selectors.DefaultSelector()
        sel.register(self.tun_fd, selectors.EVENT_READ, "tun")
        sel.register(self.sock, selectors.EVENT_READ, "udp")
        self.log(f"启动: 虚拟地址 {self.vip4 or '-'} / {self.vip6 or '-'}  MTU {self.mtu}  "
                 f"本地 UDP {self.port}  对端 {addr_str(self.peer)}  "
                 f"加密 {f'ChaCha20+HMAC ({backend_name()})' if self.cipher else '关闭'}")
        try:
            while self.running:
                for key, _ in sel.select(timeout=0.5):
                    if key.data == "tun":
                        self._tun_to_udp()
                    else:
                        self._udp_to_tun()
                now = time.time()
                if self.keepalive and now - self._last_keepalive >= self.keepalive:
                    self._last_keepalive = now
                    try:
                        self.sock.sendto(self._frame(KEEPALIVE), self.peer)
                    except OSError:
                        pass
                if self.stats_interval and now - self._last_stats >= self.stats_interval:
                    self._print_stats(now)
        finally:
            sel.close()
            self.close()

    def _print_stats(self, now):
        dt = now - self._last_stats
        self._last_stats = now
        s = self.st
        self.log(f"统计 tx {s['tx']}包/{s['tx_b']/1e6:.2f}MB  rx {s['rx']}包/{s['rx_b']/1e6:.2f}MB  "
                 f"速率 tx {s['tx_b']*8/dt/1e6:.2f} / rx {s['rx_b']*8/dt/1e6:.2f} Mbps  "
                 f"丢弃[校验{s['bad_crypto']} 外来{s['foreign']} 组播{s['skipped']} 错误{s['tun_err']}]")
        for k in ("tx_b", "rx_b"):
            s[k] = 0

    def stop(self, *_):
        self.running = False

    def close(self):
        try:
            self.sock.close()
        finally:
            tun.cleanup(self.dev, self.vip4, self.vip6)
            os.close(self.tun_fd)     # 非持久化 TUN，关闭即销毁
            self.log("已停止并清理虚拟网卡")


def main():
    ap = argparse.ArgumentParser(description="P0 Linux TUN 隧道（静态对端）")
    ap.add_argument("--vip", help="虚拟 IPv4，带前缀，如 25.60.0.2/24")
    ap.add_argument("--vip6", help="虚拟 IPv6，带前缀，如 24fd:6402:8f0c::2/64")
    ap.add_argument("--peer", required=True, help="对端真实端点 ip:port")
    ap.add_argument("--listen", type=int, default=51820, help="本地 UDP 端口")
    ap.add_argument("--mtu", type=int, default=1280)
    ap.add_argument("--key", default=None, help="预共享口令；省略则明文（仅用于对比测试）")
    ap.add_argument("--name", default="vp%d", help="TUN 设备名，%%d 由内核编号")
    ap.add_argument("--keepalive", type=int, default=15, help="保活间隔秒，0 关闭")
    ap.add_argument("--stats", type=int, default=5, help="统计打印间隔秒，0 关闭")
    args = ap.parse_args()
    if not args.vip and not args.vip6:
        ap.error("至少指定 --vip 或 --vip6 之一")
    if os.geteuid() != 0:
        ap.error("创建 TUN 需要 root / CAP_NET_ADMIN")

    t = Tunnel(parse_addr(args.peer), args.listen, args.vip, args.vip6,
               args.mtu, args.key, args.name, args.keepalive, args.stats)
    signal.signal(signal.SIGINT, t.stop)
    signal.signal(signal.SIGTERM, t.stop)
    t.run()


if __name__ == "__main__":
    main()