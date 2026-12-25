# -*- coding: utf-8 -*-
"""
Linux TUN 虚拟网卡层（纯标准库：os / fcntl / struct + iproute2 命令）。

TUN 工作在三层：从设备 fd 读到的就是完整裸 IP 包（无以太网头、无 MAC/ARP），
写进去的裸 IP 包会被内核当作正常收包交付给协议栈。需要 root / CAP_NET_ADMIN。

用法:
    fd, name = open_tun("tun0")
    configure(name, vip4="25.60.0.2/24", vip6="24fd:6402:8f0c::2/64", mtu=1280)
    ...
    os.close(fd)          # 非持久化设备，进程退出即自动消失
"""
import fcntl
import os
import struct
import subprocess

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001          # 三层 IP 包（IFF_TAP=0x0002 是二层以太网帧）
IFF_NO_PI = 0x1000        # 不要 4 字节 packet info 前缀，read/write 直接是裸 IP 包


def run(cmd, check=True, quiet=False):
    """执行 iproute2 命令。"""
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"命令失败 {cmd}: {p.stderr.strip()}")
    if not quiet and p.stdout.strip():
        print("[sys]", p.stdout.strip(), flush=True)
    return p


def open_tun(name="tun%d"):
    """创建 TUN 设备，返回 (fd, 实际设备名)。fd 设为非阻塞以便 select 驱动。"""
    fd = os.open("/dev/net/tun", os.O_RDWR)
    # ifreq: 16 字节名字 + 2 字节 flags，补齐到 40 字节
    ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI) + b"\x00" * 22
    try:
        res = fcntl.ioctl(fd, TUNSETIFF, ifr)
    except OSError:
        os.close(fd)
        raise
    actual = res[:16].rstrip(b"\x00").decode()
    os.set_blocking(fd, False)
    return fd, actual


def bypass_route(peer_ip):
    """防路由环路：在启用隧道前记录对端真实 IP 的现有出口，之后固定为 /32 明细路由。

    否则隧道起来后，发往对端真实 IP 的 UDP 封装包可能又被路由进 tun，形成死循环。
    返回 (dev, gateway) 供 configure 之后调用 pin_bypass_route。
    """
    p = run(f"ip route get {peer_ip}", check=False, quiet=True)
    if p.returncode != 0:
        return None
    parts = p.stdout.split()
    dev = gw = None
    for i, tok in enumerate(parts):
        if tok == "dev" and i + 1 < len(parts):
            dev = parts[i + 1]
        if tok == "via" and i + 1 < len(parts):
            gw = parts[i + 1]
    return (dev, gw) if dev else None


def pin_bypass_route(peer_ip, info):
    if not info:
        return
    dev, gw = info
    cmd = f"ip route replace {peer_ip}/32"
    cmd += f" via {gw}" if gw else ""
    cmd += f" dev {dev}"
    run(cmd, check=False, quiet=True)


def configure(name, vip4=None, vip6=None, mtu=1280):
    """配置虚拟地址、MTU 并启用设备。带前缀的地址会自动生成网段路由。"""
    run(f"ip link set dev {name} mtu {mtu}")
    if vip4:
        run(f"ip addr replace {vip4} dev {name}")
    if vip6:
        # nodad: 跳过重复地址检测，避免 IPv6 地址短暂处于 tentative 不可用
        run(f"ip -6 addr replace {vip6} dev {name} nodad")
    run(f"ip link set dev {name} up")


def clamp_mss(name):
    """TCP MSS clamping：避免 TCP 协商出超过隧道 MTU 的报文导致黑洞。"""
    run(f"iptables -t mangle -A POSTROUTING -o {name} -p tcp "
        f"--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        check=False, quiet=True)


def cleanup(name, vip4=None, vip6=None):
    if vip4:
        run(f"ip addr del {vip4} dev {name}", check=False, quiet=True)
    if vip6:
        run(f"ip -6 addr del {vip6} dev {name}", check=False, quiet=True)
    run(f"ip link set dev {name} down", check=False, quiet=True)


def dst_of(packet: bytes):
    """从裸 IP 包解析目的地址（用于日志/校验）。返回 (version, dst_bytes) 或 None。"""
    if not packet:
        return None
    ver = packet[0] >> 4
    if ver == 4 and len(packet) >= 20:
        return 4, packet[16:20]
    if ver == 6 and len(packet) >= 40:
        return 6, packet[24:40]
    return None


def src_of(packet: bytes):
    """从裸 IP 包解析源地址（P1 数据面用于识别对端/漫游判定）。"""
    if not packet:
        return None
    ver = packet[0] >> 4
    if ver == 4 and len(packet) >= 20:
        return 4, packet[12:16]
    if ver == 6 and len(packet) >= 40:
        return 6, packet[8:24]
    return None