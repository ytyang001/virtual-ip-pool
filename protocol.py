# -*- coding: utf-8 -*-
"""
协议定义：所有信令与 P2P 报文均为 UTF-8 JSON，走 UDP。

信令（客户端 <-> 服务端）:
  register     注册，申请虚拟 IP        {client_id, name, local_endpoints}
  heartbeat    心跳续租 / 保活 NAT 映射  {client_id}
  list         查询网段内其他设备        {}
  punch        请求与目标设备打洞        {target: 虚拟IP}
  leave        注销并归还虚拟 IP        {client_id}

服务端下发:
  *_ok / *_err 请求应答（携带原 req 字段）
  punch_cmd    打洞指令，双方同时收到    {peer: {vip, vip6, name, public, locals}}
  peer_update  P1 推送：新设备注册/公网映射变化 {peer}
  peer_left    P1 推送：设备注销/租约到期       {vip, vip6}
  heartbeat_ok 额外携带 public（服务端观测到的公网映射，供客户端感知漫游）

P2P（客户端 <-> 客户端，打洞后直连）:
  p2p_hello     打洞探测包 {from}
  p2p_hello_ack 探测应答   {from}
  p2p_data      业务数据   {from, seq, text}
  p2p_data_ack  数据确认   {from, seq}
"""
import json
import socket

DEFAULT_POOL = "25.60.0.0/24"        # 虚拟 IPv4 网段，网关（服务端）25.60.0.1
DEFAULT_POOL6 = "24fd:6402:8f0c::/64"  # 虚拟 IPv6 网段，网关 24fd:6402:8f0c::1
DEFAULT_PORT = 9000
LEASE_SECONDS = 60              # 租约：超过该时间未心跳视为离线
HEARTBEAT_INTERVAL = 15         # 客户端心跳间隔（同时保活 NAT 映射）
ENCODING = "utf-8"


def encode(msg: dict) -> bytes:
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode(ENCODING)


def decode(data: bytes):
    try:
        m = json.loads(data.decode(ENCODING))
        return m if isinstance(m, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


def addr_str(addr) -> str:
    host = addr[0]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{addr[1]}"


def parse_addr(s: str):
    if s.startswith("["):
        host, port = s[1:].rsplit("]:", 1)
    else:
        host, port = s.rsplit(":", 1)
    return (host, int(port))


def sock_addr(sock, addr):
    """双栈 IPv6 socket 向 IPv4 端点发包时，转换为 ::ffff:x.x.x.x 映射地址。"""
    host, port = addr[0], addr[1]
    if sock.family == socket.AF_INET6 and ":" not in host and not host.startswith("::ffff:"):
        return (f"::ffff:{host}", port)
    return (host, port)