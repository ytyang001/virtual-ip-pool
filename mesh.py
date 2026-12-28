# -*- coding: utf-8 -*-
"""
P1：控制面 + TUN 数据面一体化守护进程（虚拟网段 mesh 节点）。

相比 P0（tunnel.py 静态对端），P1 接入现有信令服务器：
  1. 注册自动配址：register 拿到双栈虚拟 IP 后自动创建 TUN、配地址/路由/MTU；
  2. 设备发现 + 自动打洞：周期性 list / 服务端 peer_update 推送，自动与所有
     在线同伴打洞，形成全网状（full mesh）；
  3. 多对端会话路由：TUN 读出的裸 IP 包按目的虚拟地址查会话表，直发对端；
  4. 按需打洞：目的地址已知但尚未打通时，自动发起 punch（首包丢弃，TCP 会重传）；
  5. 心跳与漫游：心跳续租并保活 NAT 映射；对端公网映射变化时（peer_update /
     收到来自新端点的已认证报文）自动更新会话或重打洞，连接不中断；
  6. 断线重连：--id 固定设备身份，重启复用原虚拟 IP；租约失效自动重新注册。

关键设计不变：信令(JSON/VP1) 与数据面(VT1) 共用同一 UDP socket，
保证服务端观测的公网映射与打洞出口一致。单线程 selector 事件循环驱动一切。

用法（每台 Linux，root）:
  python3 mesh.py --server <服务器IP>:9000 --name laptop --key 口令 \
      [--listen 51820] [--id 固定身份hex] [--no-auto-punch]
  之后 ping / ssh / 浏览器等任意 IP 流量直接使用虚拟 IP。
"""
import argparse
import ipaddress
import os
import selectors
import signal
import socket
import sys
import time
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

import tun
from crypto import Cipher, DEFAULT_KEY, backend_name
from protocol import (DEFAULT_PORT, HEARTBEAT_INTERVAL, addr_str, parse_addr,
                      sock_addr)
from tunnel import DATA, KEEPALIVE, MAGIC, Tunnel

MAX_READ = 65535
DRAIN_BUDGET = 64
DISCOVERY_INTERVAL = 15       # 周期性 list 兜底（正常靠 peer_update 推送）
PUNCH_BURST = 0.25            # 打洞探测包间隔
PUNCH_TIMEOUT = 6.0           # 单次打洞尝试时限
ONDEMAND_COOLDOWN = 5.0       # 同一目标按需打洞的最小间隔
REGISTER_TIMEOUT = 6.0


def ip_str(ver, raw):
    return socket.inet_ntop(socket.AF_INET if ver == 4 else socket.AF_INET6, raw)


class MeshNode:
    def __init__(self, server_addr, name, listen_port=51820, key=None,
                 dev="vp%d", mtu=1280, keepalive=15, stats=10,
                 auto_punch=True, client_id=None, verbose=True, device=None):
        self.server_addr = server_addr
        self.name = name
        self.verbose = verbose
        self.auto_punch = auto_punch
        self.mtu = mtu
        self.keepalive = keepalive
        self.stats_interval = stats
        self.client_id = client_id or uuid.uuid4().hex
        self.cipher = Cipher(key, domain=0)                          # 控制面（信令 JSON）
        self.data_cipher = Cipher(key, replay_window=65536, domain=1)  # 数据面
        self.magic = MAGIC

        self.vip = self.vip6 = None
        self.network = self.network6 = None
        self.lease = 60
        self.peers = {}          # vip -> peer_info
        self._aliases = {}       # vip6 -> vip
        self._routes = {}        # 目的虚拟地址(v4/v6字符串) -> vip
        self.sessions = {}       # vip -> 已打通的 (ip, port)
        self._addr_owner = {}    # (ip, port) -> 该端点所属的 vip（数据面反查防 IP 欺骗）
        self._punching = {}      # vip -> {eps, next, deadline}
        self._ondemand = {}      # vip -> 上次按需打洞时间
        self._pending = {}       # req -> (callback, deadline)
        self._reg_error = None
        self._registering = False
        self._last_public = None

        ipv6 = ":" in self.server_addr[0]
        self.sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,
                                  socket.SOCK_DGRAM)
        if ipv6:
            try:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
            self.sock.bind(("::", listen_port))
        else:
            self.sock.bind(("0.0.0.0", listen_port))
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self.tun = None              # TunDevice 实例，注册成功后创建
        self._device = device        # 测试注入的 FakeTun（延迟 open）
        self.dev = None
        self._dev_pattern = dev
        self.sel = None
        self.running = False
        self.st = dict(tx=0, tx_b=0, rx=0, rx_b=0, bad_crypto=0,
                       foreign=0, skipped=0, no_route=0, tun_err=0,
                       ondemand=0, spoof=0)
        self._next_hb = self._next_disc = self._next_ka = self._next_stats = 0.0

    # ---------- 基础设施 ----------
    def log(self, *a):
        if self.verbose:
            print(f"[{self.name}]", *a, flush=True)

    def _sendto(self, msg, addr):
        try:
            data = self.cipher.seal(msg)
            self.sock.sendto(data, sock_addr(self.sock, addr))
        except OSError:
            pass

    def _send_server(self, msg):
        self._sendto(msg, self.server_addr)

    def _request(self, msg, cb=None, timeout=3.0):
        req = uuid.uuid4().hex[:12]
        self._pending[req] = (cb, time.time() + timeout)
        self._send_server(dict(msg, req=req, client_id=self.client_id))

    # ----------  peer 表 / 路由表 ----------
    def _remember(self, peers):
        for p in peers:
            vip = p["vip"]
            self.peers[vip] = p
            self._routes[vip] = vip
            if p.get("vip6"):
                self._aliases[p["vip6"]] = vip
                self._routes[p["vip6"]] = vip

    def _forget(self, vip):
        p = self.peers.pop(vip, None)
        self._routes.pop(vip, None)
        if p and p.get("vip6"):
            self._routes.pop(p["vip6"], None)
            self._aliases.pop(p["vip6"], None)
        old_addr = self.sessions.pop(vip, None)
        if old_addr and self._addr_owner.get(old_addr) == vip:
            del self._addr_owner[old_addr]
        self._punching.pop(vip, None)

    def _peer_eps(self, peer):
        eps = []
        if peer.get("public"):
            try:
                eps.append(parse_addr(peer["public"]))
            except ValueError:
                pass
        for s in peer.get("locals", []):
            try:
                a = parse_addr(s)
                if a not in eps:
                    eps.append(a)
            except ValueError:
                pass
        return eps

    # ---------- 注册 / 自动配址 ----------
    def _register(self):
        self._registering = True
        self._request({"type": "register", "name": self.name},
                      cb=self._on_register_ok, timeout=REGISTER_TIMEOUT)

    def _on_register_ok(self, m):
        self._registering = False
        if m.get("type") != "register_ok":
            self._reg_error = f"注册失败: {m.get('error', m)}"
            return
        old4, old6 = self.vip, self.vip6
        self.vip, self.vip6 = m["vip"], m.get("vip6")
        self.network, self.network6 = m["network"], m.get("network6")
        self.lease = m.get("lease", 60)
        self._remember(m.get("peers", []))
        p4 = ipaddress.ip_network(self.network).prefixlen
        p6 = ipaddress.ip_network(self.network6).prefixlen if self.network6 else None
        addr4 = f"{self.vip}/{p4}"
        addr6 = f"{self.vip6}/{p6}" if self.vip6 else None

        if self.tun is None:
            # 设备读写与主机网络配置统一走 TunDevice 抽象，Linux/Windows/测试后端可替换
            self.tun = self._device or tun.create_device(self._dev_pattern)
            # 先记录真实出口（服务器 + 已知同伴），配好 TUN 后固定明细路由防环路
            bypass_ips = {self.server_addr[0]}
            for p in self.peers.values():
                if p.get("public"):
                    bypass_ips.add(parse_addr(p["public"])[0])
            bypass = {ip: self.tun.bypass_route(ip) for ip in bypass_ips}
            self.dev = self.tun.open()
            self.tun.configure(addr4, addr6, self.mtu)
            for ip, info in bypass.items():
                self.tun.pin_bypass_route(ip, info)
            self.tun.clamp_mss()
            self.sel.register(self.tun.waitable(), selectors.EVENT_READ, "tun")
            self.log(f"注册成功 {self.vip} / {self.vip6}，TUN {self.dev} 已自动配置 "
                     f"(MTU {self.mtu}, 本地 UDP {self.port})")
        elif (old4, old6) != (self.vip, self.vip6):
            self.tun.reconfigure(f"{old4}/{p4}" if old4 else None,
                                 f"{old6}/{p6}" if old6 else None,
                                 addr4, addr6, self.mtu)
            self.log(f"重新注册，虚拟地址更新为 {self.vip} / {self.vip6}")
        else:
            self.log(f"重新注册成功，复用虚拟地址 {self.vip} / {self.vip6}")

        now = time.time()
        interval = min(HEARTBEAT_INTERVAL, max(2, self.lease // 3))
        self._hb_interval = interval
        self._next_hb = now + interval
        self._next_disc = now + DISCOVERY_INTERVAL
        self._next_ka = now + self.keepalive if self.keepalive else 0
        self._next_stats = now + self.stats_interval if self.stats_interval else 0
        if self.auto_punch:
            for p in self.peers.values():
                if p.get("online"):
                    self._punch_request(p["vip"])

    # ---------- 打洞 ----------
    def _punch_request(self, vip):
        self._request({"type": "punch", "target": vip})

    def _start_punch(self, peer):
        """收到 punch_cmd / peer_update：向对端所有候选地址周期发探测。"""
        self._remember([peer])
        vip = peer["vip"]
        eps = self._peer_eps(peer)
        st = self._punching.get(vip)
        if st:
            for a in eps:
                if a not in st["eps"]:
                    st["eps"].append(a)
            st["deadline"] = time.time() + PUNCH_TIMEOUT
        else:
            self._punching[vip] = {"eps": eps, "next": 0.0,
                                   "deadline": time.time() + PUNCH_TIMEOUT}

    def _tick_punch(self, now):
        for vip in list(self._punching):
            st = self._punching[vip]
            if vip in self.sessions:
                del self._punching[vip]
                continue
            if now > st["deadline"]:
                del self._punching[vip]
                self.log(f"与 {vip} 打洞超时（可能为对称型 NAT，需中继兜底）")
                continue
            if now >= st["next"]:
                st["next"] = now + PUNCH_BURST
                for a in st["eps"]:
                    self._sendto({"type": "p2p_hello", "from": self.vip}, a)

    def _establish(self, vip, addr):
        if vip not in self.peers:
            self.st["foreign"] += 1
            return
        old = self.sessions.get(vip)
        self.sessions[vip] = addr
        if old and old != addr and self._addr_owner.get(old) == vip:
            del self._addr_owner[old]
        if self._addr_owner.get(addr, vip) != vip:
            self.log(f"警告: 端点 {addr_str(addr)} 已被 {self._addr_owner[addr]} 占用，拒绝绑定 {vip}")
            self.sessions[vip] = old
            if old is None:
                del self.sessions[vip]
            return
        self._addr_owner[addr] = vip
        if old != addr:
            self.tun.pin_bypass_route(addr[0])
            if old:
                self.log(f"漫游: {vip} 端点 {addr_str(old)} -> {addr_str(addr)}")
            else:
                self.log(f"与 {vip} 打通直连通道 -> {addr_str(addr)}")

    # ---------- 信令处理 ----------
    def _on_signal(self, m, addr):
        req = m.get("req")
        if req and req in self._pending:
            cb, _ = self._pending.pop(req)
            if cb:
                cb(m)
            return
        t = m.get("type")
        if t == "punch_cmd":
            self._start_punch(m["peer"])
        elif t == "peer_update":
            peer = m["peer"]
            self._remember([peer])
            vip = peer["vip"]
            known = self.sessions.get(vip)
            new_pub = parse_addr(peer["public"]) if peer.get("public") else None
            if self.auto_punch and (vip not in self.sessions or
                                    (known and new_pub and known != new_pub)):
                self._punch_request(vip)     # 新成员或端点变化 -> 重打洞
        elif t == "peer_left":
            vip = m.get("vip")
            if vip in self.peers:
                self.log(f"{vip} 离线，移除会话")
                self._forget(vip)
        elif t == "p2p_hello":
            self._establish(m.get("from"), addr)
            self._sendto({"type": "p2p_hello_ack", "from": self.vip}, addr)
        elif t == "p2p_hello_ack":
            self._establish(m.get("from"), addr)

    def _on_heartbeat_ok(self, m):
        if m.get("type") == "heartbeat_err":
            self.log("租约失效，自动重新注册")
            self._register()
            return
        pub = m.get("public")
        if pub and pub != self._last_public:
            if self._last_public:
                self.log(f"本机公网映射变化 {self._last_public} -> {pub}"
                         f"（服务端已通知同伴重打洞）")
            self._last_public = pub

    def _on_list_ok(self, m):
        if m.get("type") != "list_ok":
            return
        listed = {p["vip"] for p in m.get("peers", [])}
        for vip in list(self.peers):
            if vip not in listed:
                self._forget(vip)
        self._remember(m.get("peers", []))
        if self.auto_punch:
            for p in m.get("peers", []):
                if p.get("online") and p["vip"] not in self.sessions \
                        and p["vip"] not in self._punching:
                    self._punch_request(p["vip"])

    # ---------- 数据面 ----------
    def _frame(self, kind, payload=b""):
        header = self.magic + bytes([kind])
        return self.data_cipher.seal_raw(payload, header)

    def _unframe(self, blob):
        if len(blob) < 4 or blob[:3] != self.magic:
            return None
        kind = blob[3]
        payload = self.data_cipher.open_raw(blob, blob[:4])
        if payload is None:
            return None
        return kind, payload

    def _tun_to_udp(self):
        for _ in range(DRAIN_BUDGET):
            pkt = self.tun.read_packet()
            if not pkt:
                return
            if not Tunnel._is_unicast_ip(pkt):
                self.st["skipped"] += 1
                continue
            ver, dst = tun.dst_of(pkt)
            vip = self._routes.get(ip_str(ver, dst))
            addr = self.sessions.get(vip) if vip else None
            if addr:
                try:
                    self.sock.sendto(self._frame(DATA, pkt), addr)
                except OSError:
                    self.st["tun_err"] += 1
                    continue
                self.st["tx"] += 1
                self.st["tx_b"] += len(pkt)
            else:
                self.st["no_route"] += 1
                now = time.time()
                if vip and vip not in self._punching and \
                        now - self._ondemand.get(vip, 0) > ONDEMAND_COOLDOWN:
                    self._ondemand[vip] = now
                    self.st["ondemand"] += 1
                    self.log(f"按需打洞: 有流量发往 {vip}，自动发起 punch")
                    self._punch_request(vip)
                # 首包丢弃：TCP/应用会重传，打洞通常在数百毫秒内完成

    def _udp_to_tun(self):
        for _ in range(DRAIN_BUDGET):
            try:
                blob, addr = self.sock.recvfrom(MAX_READ)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if blob.startswith(self.magic):
                out = self._unframe(blob)
                if out is None:
                    self.st["bad_crypto"] += 1
                    continue
                kind, payload = out
                if kind != DATA or not payload:
                    continue            # KEEPALIVE：仅保活，无需回包
                info = tun.src_of(payload)
                if not info:
                    continue
                src_vip = self._routes.get(ip_str(*info))   # 包内源 IP 归属的虚拟地址
                sess_vip = self._addr_owner.get(addr)       # 该 UDP 端点归属的已分配虚拟地址
                if not src_vip or sess_vip != src_vip:
                    # 源 IP 与会话端点不匹配：丢弃，且绝不据此更新会话（防 IP 欺骗/会话劫持）
                    self.st["spoof"] += 1
                    continue
                if not self.tun.write_packet(payload):
                    self.st["tun_err"] += 1
                    continue
                self.st["rx"] += 1
                self.st["rx_b"] += len(payload)
            elif blob.startswith(b"VP1"):
                m = self.cipher.open(blob)
                if m:
                    self._on_signal(m, addr)
            else:
                self.st["foreign"] += 1

    # ---------- 定时器 ----------
    def _tick(self, now):
        for req in [r for r, (_, dl) in self._pending.items() if now > dl]:
            self._pending.pop(req, None)
        if not self.vip:
            return
        if now >= self._next_hb:
            self._next_hb = now + self._hb_interval
            self._request({"type": "heartbeat"}, cb=self._on_heartbeat_ok)
        if now >= self._next_disc:
            self._next_disc = now + DISCOVERY_INTERVAL
            self._request({"type": "list"}, cb=self._on_list_ok)
        self._tick_punch(now)
        if self.keepalive and now >= self._next_ka:
            self._next_ka = now + self.keepalive
            for addr in list(self.sessions.values()):
                try:
                    self.sock.sendto(self._frame(KEEPALIVE), addr)
                except OSError:
                    pass
        if self.stats_interval and now >= self._next_stats:
            self._next_stats = now + self.stats_interval
            s = self.st
            self.log(f"统计 tx {s['tx']}包/{s['tx_b']/1e6:.2f}MB  "
                     f"rx {s['rx']}包/{s['rx_b']/1e6:.2f}MB  "
                     f"会话 {len(self.sessions)}  按需打洞 {s['ondemand']}  "
                     f"丢弃[校验{s['bad_crypto']} 外来{s['foreign']} "
                     f"组播{s['skipped']} 无路由{s['no_route']} 欺骗{s['spoof']}]")
            s["tx_b"] = s["rx_b"] = 0

    # ---------- 主循环 ----------
    def run(self):
        self.running = True
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.sock, selectors.EVENT_READ, "udp")
        self._register()
        reg_deadline = time.time() + REGISTER_TIMEOUT + 1
        self.log(f"启动: 服务器 {addr_str(self.server_addr)}  本地 UDP {self.port}  "
                 f"加密 ChaCha20+HMAC ({backend_name()})  "
                 f"自动打洞 {'开' if self.auto_punch else '关'}")
        try:
            while self.running:
                for key, _ in self.sel.select(timeout=0.2):
                    if key.data == "tun":
                        self._tun_to_udp()
                    else:
                        self._udp_to_tun()
                now = time.time()
                if not self.vip:
                    if self._reg_error:
                        raise RuntimeError(self._reg_error)
                    if now > reg_deadline:
                        raise RuntimeError("注册超时（检查服务器地址、UDP 端口与 --key 口令）")
                    if not self._registering:
                        self._register()
                        reg_deadline = now + REGISTER_TIMEOUT + 1
                self._tick(now)
        finally:
            self.close()

    def stop(self, *_):
        self.running = False

    def close(self):
        if self.vip:
            self._send_server({"type": "leave", "client_id": self.client_id})
        if self.sel:
            self.sel.close()
        try:
            self.sock.close()
        finally:
            if self.tun is not None:
                p4 = ipaddress.ip_network(self.network).prefixlen if self.network else 24
                p6 = ipaddress.ip_network(self.network6).prefixlen if self.network6 else 64
                self.tun.cleanup(f"{self.vip}/{p4}" if self.vip else None,
                                 f"{self.vip6}/{p6}" if self.vip6 else None)
                self.tun.close()
                self.log("已注销并清理虚拟网卡")


def main():
    ap = argparse.ArgumentParser(description="P1 虚拟网段 mesh 节点（控制面 + TUN 数据面）")
    ap.add_argument("--server", default=f"127.0.0.1:{DEFAULT_PORT}", help="信令服务器 ip:port")
    ap.add_argument("--name", default=f"mesh-{uuid.uuid4().hex[:4]}")
    ap.add_argument("--listen", type=int, default=51820, help="本地 UDP 端口（信令与数据共用）")
    ap.add_argument("--key", default=DEFAULT_KEY, help="预共享口令（默认内置口令，须与服务器一致）")
    ap.add_argument("--dev", default="vp%d", help="TUN 设备名，%%d 由内核编号")
    ap.add_argument("--mtu", type=int, default=1280)
    ap.add_argument("--keepalive", type=int, default=15, help="会话保活间隔秒，0 关闭")
    ap.add_argument("--stats", type=int, default=10, help="统计打印间隔秒，0 关闭")
    ap.add_argument("--no-auto-punch", action="store_true",
                    help="关闭自动打洞，仅按需（有流量才打洞）与被动响应")
    ap.add_argument("--id", default=None, help="固定设备身份 hex，重启复用原虚拟 IP")
    args = ap.parse_args()
    if sys.platform.startswith("linux") and os.geteuid() != 0:
        ap.error("创建 TUN 需要 root / CAP_NET_ADMIN")

    node = MeshNode(parse_addr(args.server), args.name, args.listen, args.key,
                    args.dev, args.mtu, args.keepalive, args.stats,
                    auto_punch=not args.no_auto_punch, client_id=args.id)
    if args.key == DEFAULT_KEY:
        print("[警告] 正在使用内置默认口令，公网部署请用 --key 指定私有口令", flush=True)
    signal.signal(signal.SIGINT, node.stop)
    signal.signal(signal.SIGTERM, node.stop)
    node.run()


if __name__ == "__main__":
    main()