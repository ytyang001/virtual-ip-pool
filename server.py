# -*- coding: utf-8 -*-
"""
虚拟地址池信令服务器（IPv4 + IPv6 双栈）。

职责：
  1. 维护两个虚拟网段（v4 默认 25.60.0.0/24，v6 默认 24fd:6402:8f0c::/64），
     为每台注册设备同时分配唯一虚拟 IPv4 与 IPv6（带租约）；
  2. 设备发现：返回网段内所有在线设备及其「公网映射地址 + 内网地址」；
  3. 打洞协调：收到 punch 请求后，向双方同时下发对端地址信息（punch_cmd），
     让双方几乎同时向对端发包，从而在各自 NAT 上打开映射（UDP hole punching）。
     punch 目标可用虚拟 IPv4 或 IPv6，服务端自动解析到同一设备。

服务器只转发信令，不转发业务数据；打洞成功后设备之间直接点对点通信。

用法:
  python3 server.py --host 0.0.0.0 --port 9000 \
      --pool 25.60.0.0/24 --pool6 24fd:6402:8f0c::/64 [--key 口令]
  指定 --key 后所有信令均加密（ChaCha20+HMAC），客户端须使用相同口令。
"""
import argparse
import ipaddress
import os
import socket
import sys
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

from protocol import (DEFAULT_POOL, DEFAULT_POOL6, DEFAULT_PORT, LEASE_SECONDS,
                      addr_str, sock_addr)
from crypto import Cipher, DEFAULT_KEY, backend_name


def norm_addr(addr):
    """把 IPv4-mapped IPv6 地址（::ffff:x.x.x.x）规整成 IPv4，保证 v4/v6 客户端互通。"""
    host, port = addr[0], addr[1]
    if host.startswith("::ffff:"):
        host = host[7:]
    return (host, port)


class AddressPool:
    """虚拟地址池（v4/v6 通用）：网段首个地址 +1 作为网关，其余按序惰性分配。

    惰性分配：不预先展开网段（IPv6 /64 有 2^64 个地址，无法枚举），
    用整数游标递增；回收的地址进入 free 列表优先复用。
    """

    def __init__(self, cidr: str):
        self.net = ipaddress.ip_network(cidr, strict=False)
        if self.net.num_addresses < 4:
            raise ValueError("网段太小，至少需要 4 个地址")
        base = int(self.net.network_address)
        self.gateway = str(ipaddress.ip_address(base + 1))
        self._next = base + 2
        # IPv4 排除广播地址；IPv6 无广播概念，可用到最后一个地址
        self._limit = int(self.net.broadcast_address) - 1 if self.net.version == 4 \
            else int(self.net[-1])
        self._free = []          # 回收待复用的地址
        self._used = {}          # vip -> client_id

    def acquire(self, client_id: str):
        for vip, cid in self._used.items():
            if cid == client_id:          # 老设备重连，复用原虚拟 IP
                return vip
        if self._free:
            vip = self._free.pop(0)
        elif self._next <= self._limit:
            vip = str(ipaddress.ip_address(self._next))
            self._next += 1
        else:
            return None
        self._used[vip] = client_id
        return vip

    def release(self, client_id: str):
        for vip in [v for v, c in self._used.items() if c == client_id]:
            del self._used[vip]
            self._free.append(vip)
            self._free.sort(key=lambda s: int(ipaddress.ip_address(s)))


class Server:
    def __init__(self, bind=("0.0.0.0", DEFAULT_PORT), pool=DEFAULT_POOL,
                 pool6=DEFAULT_POOL6, lease=LEASE_SECONDS, verbose=True, cipher=None):
        self.pool = AddressPool(pool)       # 虚拟 IPv4 池
        self.pool6 = AddressPool(pool6)     # 虚拟 IPv6 池
        self.lease = lease
        self.verbose = verbose
        self.cipher = cipher or Cipher(DEFAULT_KEY, domain=0)
        host, port = bind
        if host in ("0.0.0.0", "::", "") or ":" in host:
            # IPv6 双栈监听：同时接受 IPv6 与 IPv4-mapped 的 IPv4 客户端
            self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("::", port))
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((host, port))
        self.sock.settimeout(0.5)
        self.addr = norm_addr(self.sock.getsockname())
        self.clients = {}        # client_id -> dict(vip,vip6,name,public,locals,last_seen)
        self.lock = threading.Lock()
        self.running = False
        self._threads = []

    # ---------- 工具 ----------
    def log(self, *a):
        if self.verbose:
            print("[server]", *a, flush=True)

    def send(self, addr, msg):
        try:
            data = self.cipher.seal(msg)
            self.sock.sendto(data, sock_addr(self.sock, addr))
        except OSError:
            pass

    def peer_info(self, c):
        return {"vip": c["vip"], "vip6": c["vip6"], "name": c["name"],
                "public": addr_str(c["public"]), "locals": c["locals"],
                "online": time.time() - c["last_seen"] < self.lease}

    def alive_clients(self):
        now = time.time()
        return {cid: c for cid, c in self.clients.items()
                if now - c["last_seen"] < self.lease}

    def _release(self, cid):
        self.pool.release(cid)
        self.pool6.release(cid)

    def _notify_others(self, except_cid, msg):
        """P1：向其他所有在线设备推送事件（新成员/端点变化/离线）。"""
        for cid, c in self.alive_clients().items():
            if cid != except_cid:
                self.send(c["public"], msg)

    # ---------- 信令处理 ----------
    def handle(self, m, addr):
        addr = norm_addr(addr)
        t = m.get("type")
        req = m.get("req")
        cid = m.get("client_id")

        def reply(payload):
            payload["req"] = req
            self.send(addr, payload)

        if t == "register":
            with self.lock:
                vip = self.pool.acquire(cid)
                vip6 = self.pool6.acquire(cid) if vip else None
                if vip is None or vip6 is None:
                    self._release(cid)
                    return reply({"type": "register_err", "error": "地址池已耗尽"})
                self.clients[cid] = {
                    "vip": vip, "vip6": vip6, "name": m.get("name", "device"),
                    "public": addr, "locals": m.get("local_endpoints", []),
                    "last_seen": time.time(),
                }
                peers = [self.peer_info(c) for k, c in self.alive_clients().items() if k != cid]
                self._notify_others(cid, {"type": "peer_update",
                                          "peer": self.peer_info(self.clients[cid])})
            self.log(f"注册 {m.get('name')} -> {vip} / {vip6} (公网映射 {addr_str(addr)})")
            reply({"type": "register_ok", "vip": vip, "vip6": vip6,
                   "gateway": self.pool.gateway, "gateway6": self.pool6.gateway,
                   "network": str(self.pool.net), "network6": str(self.pool6.net),
                   "lease": self.lease, "peers": peers})

        elif t == "heartbeat":
            with self.lock:
                c = self.clients.get(cid)
                if not c:
                    return reply({"type": "heartbeat_err", "error": "未注册，请重新 register"})
                c["last_seen"] = time.time()
                changed = addr != c["public"]
                c["public"] = addr              # NAT 映射可能变化，以最新观测为准
                if m.get("local_endpoints"):
                    c["locals"] = m["local_endpoints"]
                if changed:                     # P1：端点漫游，通知其他设备更新/重打洞
                    self._notify_others(cid, {"type": "peer_update",
                                              "peer": self.peer_info(c)})
            if changed:
                self.log(f"{c['vip']} 公网映射变化 -> {addr_str(addr)}，已通知其他设备")
            reply({"type": "heartbeat_ok", "vip": c["vip"], "vip6": c["vip6"],
                   "public": addr_str(addr)})

        elif t == "list":
            with self.lock:
                me = self.clients.get(cid)
                peers = [self.peer_info(c) for k, c in self.alive_clients().items() if k != cid]
            reply({"type": "list_ok", "vip": me["vip"] if me else None,
                   "vip6": me["vip6"] if me else None, "peers": peers})

        elif t == "punch":
            target_vip = m.get("target")
            with self.lock:
                me = self.clients.get(cid)
                # 目标可用虚拟 IPv4 或 IPv6，解析到同一设备
                target = next((c for c in self.alive_clients().values()
                               if target_vip in (c["vip"], c["vip6"])), None)
                if not me or not target:
                    return reply({"type": "punch_err", "error": f"目标 {target_vip} 不在线"})
                a, b = dict(me), dict(target)
            # 关键：几乎同时通知双方，各自立刻向对端发包，实现双向打洞
            self.send(a["public"], {"type": "punch_cmd", "peer": self.peer_info(b)})
            self.send(b["public"], {"type": "punch_cmd", "peer": self.peer_info(a)})
            self.log(f"协调打洞 {a['vip']} <-> {b['vip']}")
            reply({"type": "punch_ok", "target": target_vip})

        elif t == "leave":
            with self.lock:
                c = self.clients.get(cid)
                if c:
                    self._notify_others(cid, {"type": "peer_left",
                                              "vip": c["vip"], "vip6": c["vip6"]})
                    self._release(cid)
                    del self.clients[cid]
            reply({"type": "leave_ok"})

        else:
            reply({"type": "error", "error": f"未知消息类型 {t}"})

    # ---------- 主循环与租约清理 ----------
    def _recv_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            m = self.cipher.open(data)
            if m:
                try:
                    self.handle(m, addr)
                except Exception as e:      # 单条坏消息不影响服务
                    self.log("处理异常:", e)

    def _gc_loop(self):
        while self.running:
            time.sleep(5)
            with self.lock:
                now = time.time()
                expired = [cid for cid, c in self.clients.items()
                           if now - c["last_seen"] >= self.lease]
                for cid in expired:
                    self.log(f"租约到期，回收 {self.clients[cid]['vip']} / "
                             f"{self.clients[cid]['vip6']} ({self.clients[cid]['name']})")
                    self._notify_others(cid, {"type": "peer_left",
                                              "vip": self.clients[cid]["vip"],
                                              "vip6": self.clients[cid]["vip6"]})
                    self._release(cid)
                    del self.clients[cid]

    def start(self):
        self.running = True
        for fn in (self._recv_loop, self._gc_loop):
            th = threading.Thread(target=fn, daemon=True)
            th.start()
            self._threads.append(th)
        return self

    def stop(self):
        self.running = False
        for th in self._threads:
            th.join(timeout=2)
        self.sock.close()


def main():
    ap = argparse.ArgumentParser(description="虚拟地址池信令服务器（双栈）")
    ap.add_argument("--host", default="0.0.0.0",
                    help="监听地址；填 :: 可同时接受 IPv4 与 IPv6 客户端")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--pool", default=DEFAULT_POOL, help="虚拟 IPv4 网段")
    ap.add_argument("--pool6", default=DEFAULT_POOL6, help="虚拟 IPv6 网段")
    ap.add_argument("--lease", type=int, default=LEASE_SECONDS, help="租约秒数")
    ap.add_argument("--key", default=DEFAULT_KEY, help="预共享口令（默认内置口令，公网部署务必更换）")
    args = ap.parse_args()

    cipher = Cipher(args.key, domain=0)
    srv = Server((args.host, args.port), args.pool, args.pool6, args.lease,
                 cipher=cipher).start()
    print(f"[server] 监听 {args.host}:{args.port}  "
          f"v4 网段 {args.pool} (网关 {srv.pool.gateway})  "
          f"v6 网段 {args.pool6} (网关 {srv.pool6.gateway})  租约 {args.lease}s  "
          f"加密 ChaCha20+HMAC ({backend_name()})", flush=True)
    if args.key == DEFAULT_KEY:
        print("[server] 警告: 正在使用内置默认口令，生产环境请用 --key 指定私有口令", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[server] 退出")
        srv.stop()


if __name__ == "__main__":
    main()