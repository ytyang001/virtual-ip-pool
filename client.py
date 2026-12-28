# -*- coding: utf-8 -*-
"""
虚拟网段设备节点（客户端，IPv4 + IPv6 双栈虚拟寻址）。

核心设计：信令与 P2P 共用同一个 UDP socket（同一本地端口）。
这样服务端观测到的「公网映射地址」与打洞时使用的出口完全一致，
NAT 上的映射才能被对端的探测包命中 —— 这是 UDP 打洞成功的前提。

流程：
  register 注册获得虚拟 IP -> list 发现同伴 -> punch 由服务端协调双方
  同时互发 p2p_hello -> 收到对端 hello/ack 即建链 -> send 直接点对点通信。

命令行用法:
  python3 client.py --server 1.2.3.4:9000 --name phone [--key 口令]
  交互命令: peers | punch <虚拟IP> | send <虚拟IP> <文本> | inbox | quit
  --key 须与服务器一致，开启后信令与 P2P 数据全程加密。
"""
import argparse
import os
import socket
import sys
import threading
import time
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)   # 兼容 Windows 嵌入版 Python（不自动加脚本目录）

from protocol import (DEFAULT_PORT, HEARTBEAT_INTERVAL, addr_str, parse_addr,
                      sock_addr)
from crypto import Cipher, DEFAULT_KEY, backend_name


def local_endpoints(port):
    """尽力收集本机内网地址（v4/v6，供同一局域网内直连兜底）。"""
    eps = []
    for fam, probe in ((socket.AF_INET, ("8.8.8.8", 80)),
                       (socket.AF_INET6, ("2001:4860:4860::8888", 80))):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.connect(probe)                # 不实际发包，仅让内核选路由
            eps.append(addr_str((s.getsockname()[0], port)))
            s.close()
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if ip.startswith("127.") or ip == "::1" or "%" in ip:
                continue
            ep = addr_str((ip, port))
            if ep not in eps:
                eps.append(ep)
    except OSError:
        pass
    return eps


class Node:
    def __init__(self, server_addr, name, bind_port=0, verbose=True, cipher=None):
        self.server_addr = server_addr
        self.name = name
        self.verbose = verbose
        self.cipher = cipher or Cipher(DEFAULT_KEY, domain=0)
        self.client_id = uuid.uuid4().hex
        self.vip = None                     # 虚拟 IPv4
        self.vip6 = None                    # 虚拟 IPv6
        self.network = None
        self.network6 = None
        self._aliases = {}                  # 虚拟IPv6 -> 虚拟IPv4（会话统一以 v4 为键）
        ipv6 = ":" in self.server_addr[0]
        self.sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,
                                  socket.SOCK_DGRAM)
        if ipv6:
            try:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
            self.sock.bind(("::", bind_port))
        else:
            self.sock.bind(("0.0.0.0", bind_port))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.sessions = {}                  # 对端虚拟IP -> 已打通的 (ip, port)
        self._punch_events = {}             # 对端虚拟IP -> Event
        self._pending = {}                  # req -> (Event, box)
        self._data_acks = {}                # seq -> Event
        self.inbox = []                     # [(from_vip, text)]
        self.on_message = None              # 回调 (from_vip, text)
        self.lock = threading.Lock()
        self.running = True
        self._threads = []
        self._start_thread(self._recv_loop)

    # ---------- 基础设施 ----------
    def log(self, *a):
        if self.verbose:
            print(f"[{self.name}]", *a, flush=True)

    def _start_thread(self, fn, *args):
        th = threading.Thread(target=fn, args=args, daemon=True)
        th.start()
        self._threads.append(th)

    def _sendto(self, msg, addr):
        """统一出口：加密封包后发送（信令与 P2P 共用）。"""
        try:
            data = self.cipher.seal(msg)
            self.sock.sendto(data, sock_addr(self.sock, addr))
        except OSError:
            pass

    def _unpack(self, data):
        return self.cipher.open(data)

    def _send_server(self, msg):
        self._sendto(msg, self.server_addr)

    def _remember(self, peers):
        """记录 v6->v4 别名，punch/send 用任一虚拟地址都能定位设备。"""
        for p in peers:
            if p.get("vip6") and p.get("vip"):
                self._aliases[p["vip6"]] = p["vip"]

    def _canon(self, target):
        return self._aliases.get(target, target)

    def _request(self, msg, timeout=3.0):
        """发信令并等待应答（按 req 关联）。"""
        req = uuid.uuid4().hex[:12]
        msg = dict(msg, req=req, client_id=self.client_id)
        ev, box = threading.Event(), {}
        with self.lock:
            self._pending[req] = (ev, box)
        self._send_server(msg)
        ok = ev.wait(timeout)
        with self.lock:
            self._pending.pop(req, None)
        return box.get("resp") if ok else None

    def _recv_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            m = self._unpack(data)
            if not m:
                continue
            t = m.get("type", "")

            # 1) 服务端应答
            req = m.get("req")
            if req:
                with self.lock:
                    p = self._pending.get(req)
                if p:
                    p[1]["resp"] = m
                    p[0].set()
                    continue

            # 2) 服务端打洞指令：立刻向对端所有候选地址发包
            if t == "punch_cmd":
                self._start_thread(self._punch_worker, m["peer"])

            # 3) P2P 报文
            elif t == "p2p_hello":
                self._establish(m.get("from"), addr)
                self._sendto({"type": "p2p_hello_ack", "from": self.vip}, addr)
            elif t == "p2p_hello_ack":
                self._establish(m.get("from"), addr)
            elif t == "p2p_data":
                self._establish(m.get("from"), addr)   # 顺便刷新映射地址
                self._sendto({"type": "p2p_data_ack",
                              "from": self.vip, "seq": m.get("seq")}, addr)
                item = (m.get("from"), m.get("text", ""))
                self.inbox.append(item)
                self.log(f"收到 P2P 消息 {item[0]}: {item[1]}")
                if self.on_message:
                    self.on_message(*item)
            elif t == "p2p_data_ack":
                with self.lock:
                    ev = self._data_acks.get(m.get("seq"))
                if ev:
                    ev.set()

    def _establish(self, vip, addr):
        if not vip:
            return
        first = vip not in self.sessions
        self.sessions[vip] = addr
        with self.lock:
            ev = self._punch_events.setdefault(vip, threading.Event())
        ev.set()
        if first:
            self.log(f"与 {vip} 打通直连通道 -> {addr_str(addr)}")

    # ---------- 注册 / 心跳 / 发现 ----------
    def register(self):
        resp = self._request({"type": "register", "name": self.name,
                              "local_endpoints": local_endpoints(self.port)})
        if not resp or resp.get("type") != "register_ok":
            raise RuntimeError(f"注册失败: {resp}")
        self.vip = resp["vip"]
        self.vip6 = resp.get("vip6")
        self.network = resp["network"]
        self.network6 = resp.get("network6")
        self._remember(resp.get("peers", []))
        self.log(f"注册成功，虚拟IP {self.vip} / {self.vip6} "
                 f"(网段 {self.network} + {self.network6}, 本地端口 {self.port})")
        self._start_thread(self._heartbeat_loop, resp.get("lease", 60))
        return resp

    def _heartbeat_loop(self, lease):
        interval = min(HEARTBEAT_INTERVAL, max(2, lease // 3))
        while self.running:
            time.sleep(interval)
            if not self.running:
                break
            resp = self._request({"type": "heartbeat",
                                  "local_endpoints": local_endpoints(self.port)})
            if resp and resp.get("type") == "heartbeat_err":
                self.log("租约失效，自动重新注册")
                try:
                    self.register()
                except RuntimeError as e:
                    self.log(e)

    def peers(self):
        resp = self._request({"type": "list"})
        if not resp or resp.get("type") != "list_ok":
            return []
        self._remember(resp["peers"])
        return resp["peers"]

    # ---------- 打洞 ----------
    def _punch_worker(self, peer):
        """向对端公网映射 + 内网候选地址并发探测，直到打通或超时。"""
        self._remember([peer])
        vip = peer["vip"]
        eps = []
        if peer.get("public"):
            eps.append(parse_addr(peer["public"]))
        for s in peer.get("locals", []):
            try:
                a = parse_addr(s)
                if a not in eps:
                    eps.append(a)
            except ValueError:
                pass
        with self.lock:
            ev = self._punch_events.setdefault(vip, threading.Event())
        pkt = {"type": "p2p_hello", "from": self.vip}
        for i in range(24):                     # 最多 ~6 秒
            if ev.is_set():
                return
            for a in eps:
                # 每次重新封包（加密模式下重发相同密文会被防重放丢弃）
                self._sendto(pkt, a)
            ev.wait(0.25)
        if not ev.is_set():
            self.log(f"与 {vip} 打洞超时（可能为对称型 NAT，需中继兜底）")

    def punch(self, target_vip, timeout=8.0):
        target_vip = self._canon(target_vip)    # 支持传虚拟 IPv6
        with self.lock:
            ev = self._punch_events.setdefault(target_vip, threading.Event())
        ev.clear()
        resp = self._request({"type": "punch", "target": target_vip})
        if not resp or resp.get("type") != "punch_ok":
            self.log(f"打洞请求失败: {resp}")
            return False
        return ev.wait(timeout)

    # ---------- 点对点数据 ----------
    def send_text(self, target_vip, text, retries=3):
        target_vip = self._canon(target_vip)    # 支持传虚拟 IPv6
        addr = self.sessions.get(target_vip)
        if not addr:
            self.log(f"尚未与 {target_vip} 打通，请先 punch")
            return False
        seq = uuid.uuid4().hex[:12]
        ev = threading.Event()
        with self.lock:
            self._data_acks[seq] = ev
        pkt = {"type": "p2p_data", "from": self.vip, "seq": seq, "text": text}
        try:
            for _ in range(retries):
                self._sendto(pkt, addr)         # 不经过服务器，直达对端；重发时重新封包
                if ev.wait(0.6):
                    return True
            self.log(f"发送到 {target_vip} 未确认")
            return False
        finally:
            with self.lock:
                self._data_acks.pop(seq, None)

    def close(self):
        if self.vip:
            try:
                self._request({"type": "leave"}, timeout=1)
            except OSError:
                pass
        self.running = False
        for th in self._threads:
            th.join(timeout=1.5)
        self.sock.close()


def main():
    ap = argparse.ArgumentParser(description="虚拟网段设备节点")
    ap.add_argument("--server", default=f"127.0.0.1:{DEFAULT_PORT}", help="信令服务器 ip:port")
    ap.add_argument("--name", default=f"dev-{uuid.uuid4().hex[:4]}")
    ap.add_argument("--port", type=int, default=0, help="本地 UDP 端口，0 为自动")
    ap.add_argument("--key", default=DEFAULT_KEY, help="预共享口令（默认内置口令，须与服务器一致）")
    args = ap.parse_args()

    cipher = Cipher(args.key, domain=0)
    node = Node(parse_addr(args.server), args.name, args.port, cipher=cipher)
    node.register()
    print(f"加密已开启 (ChaCha20 + HMAC-SHA256, {backend_name()})")
    if args.key == DEFAULT_KEY:
        print("警告: 正在使用内置默认口令，公网部署请用 --key 指定私有口令")
    print("命令: peers | punch <虚拟IP(v4/v6均可)> | send <虚拟IP> <文本> | inbox | quit")
    try:
        while True:
            line = input(f"{args.name}({node.vip})> ").strip()
            if not line:
                continue
            parts = line.split(maxsplit=2)
            cmd = parts[0]
            if cmd == "quit":
                break
            elif cmd == "peers":
                for p in node.peers():
                    state = "在线" if p["online"] else "离线"
                    linked = "已直连" if p["vip"] in node.sessions else "-"
                    print(f"  {p['vip']:<12} {p.get('vip6', '-'):<24} {p['name']:<10} "
                          f"{state}  公网 {p['public']}  {linked}")
            elif cmd == "punch" and len(parts) >= 2:
                ok = node.punch(parts[1])
                print("  打洞成功，可直连通信" if ok else "  打洞失败/超时")
            elif cmd == "send" and len(parts) >= 3:
                ok = node.send_text(parts[1], parts[2])
                print("  已送达(收到ACK)" if ok else "  发送失败")
            elif cmd == "inbox":
                for f, t in node.inbox:
                    print(f"  {f}: {t}")
            else:
                print("  用法: peers | punch <vip> | send <vip> <text> | inbox | quit")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        node.close()
        print("已注销并退出")


if __name__ == "__main__":
    main()