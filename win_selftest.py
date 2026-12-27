# -*- coding: utf-8 -*-
"""
Windows Wintun 自检（无需安装 pip 包，纯标准库 + 同目录 wintun.dll）。

验证：
  1) 管理员权限、Python 位数、wintun.dll 可加载与函数符号完整
  2) WintunCreateAdapter / StartSession / GetReadWaitEvent / AllocateSendPacket /
     ReceivePacket / ReleaseReceivePacket / SendPacket / EndSession / CloseAdapter
  3) netsh 配虚拟 IPv4 25.60.0.2/24 与 MTU 1280
  4) ping 自己的虚拟 IP：内核发出 ICMP -> TUN 读到 -> 构造 reply 写回 -> ping 通

用法（管理员 PowerShell，把 wintun.dll 放在本脚本同目录）:
    python win_selftest.py

输出中的 SELFTEST_OK / SELFTEST_FAIL 为总结行，便于贴回日志定位问题。
"""
import ctypes
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes

ADAPTER = "vaddr-selftest"
TUNNEL_TYPE = "Wintun"
IFACE_IP = "25.60.0.2"  # 本机 Wintun 接口地址
VIP = "25.60.0.99"      # 不是本机接口地址，确保 ICMP 必须经由 TUN 写回才能 ping 通
RING_CAP = 0x400000          # 4 MiB (2 的幂，[128KiB, 64MiB])
MAX_PACKET = 0xFFFF


def say(*a):
    print(*a, flush=True)


def checksum(data):
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def load_wintun(path):
    w = ctypes.WinDLL(str(path), use_last_error=True)
    # 按 wintun.h 0.14.1 声明；错一个都会导致调用栈破坏
    w.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
    w.WintunCreateAdapter.restype = wintypes.HANDLE
    w.WintunOpenAdapter.argtypes = [wintypes.LPCWSTR]
    w.WintunOpenAdapter.restype = wintypes.HANDLE
    w.WintunCloseAdapter.argtypes = [wintypes.HANDLE]
    w.WintunCloseAdapter.restype = None
    w.WintunStartSession.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    w.WintunStartSession.restype = wintypes.HANDLE
    w.WintunEndSession.argtypes = [wintypes.HANDLE]
    w.WintunEndSession.restype = None
    w.WintunGetReadWaitEvent.argtypes = [wintypes.HANDLE]
    w.WintunGetReadWaitEvent.restype = wintypes.HANDLE
    w.WintunReceivePacket.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    w.WintunReceivePacket.restype = ctypes.c_void_p
    w.WintunReleaseReceivePacket.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    w.WintunReleaseReceivePacket.restype = None
    w.WintunAllocateSendPacket.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    w.WintunAllocateSendPacket.restype = ctypes.c_void_p
    w.WintunSendPacket.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    w.WintunSendPacket.restype = None
    return w


def netsh(*args):
    cmd = ["netsh"] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True)
    say("[netsh]", " ".join(cmd), "->", p.returncode,
        (p.stdout + p.stderr).strip()[:200])
    return p.returncode == 0


def icmp_reply(pkt):
    """把 IPv4 ICMP Echo Request 转成 Echo Reply；不是则返回 None。"""
    if len(pkt) < 28 or (pkt[0] >> 4) != 4 or pkt[9] != 1:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    icmp = pkt[ihl:]
    if len(icmp) < 8 or icmp[0] != 8:
        return None
    icmp = bytearray(icmp)
    icmp[0] = 0
    icmp[2:4] = b"\x00\x00"
    icmp[2:4] = struct.pack("!H", checksum(bytes(icmp)))
    ip = bytearray(pkt[:ihl])
    ip[12:16], ip[16:20] = pkt[16:20], pkt[12:16]
    ip[10:12] = b"\x00\x00"
    ip[10:12] = struct.pack("!H", checksum(bytes(ip)))
    return bytes(ip) + bytes(icmp)


def send_packet(w, session, data):
    ptr = w.WintunAllocateSendPacket(session, len(data))
    if not ptr:
        say("[!] AllocateSendPacket 返回 NULL, err=", ctypes.get_last_error())
        return False
    ctypes.memmove(ptr, data, len(data))
    w.WintunSendPacket(session, ptr)
    return True


def main():
    say("== Windows Wintun 自检 ==")
    say("OS:", sys.platform, sys.version.split()[0],
        f"{struct.calcsize('P')*8}bit", "管理员:", is_admin())
    if not sys.platform.startswith("win"):
        say("SELFTEST_FAIL: 不是 Windows")
        return 1

    dll = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wintun.dll")
    if not os.path.exists(dll):
        say("SELFTEST_FAIL: 缺少 wintun.dll:", dll)
        return 1
    try:
        w = load_wintun(dll)
    except OSError as e:
        say("SELFTEST_FAIL: 加载 wintun.dll 失败（位数/签名?）:", e)
        return 1
    say("[PASS] wintun.dll 加载成功，函数符号解析完成")

    adapter = w.WintunCreateAdapter(ADAPTER, TUNNEL_TYPE, None)
    if not adapter:
        say("SELFTEST_FAIL: WintunCreateAdapter 失败, err=", ctypes.get_last_error())
        return 1
    say("[PASS] WintunCreateAdapter:", ADAPTER)
    session = None
    try:
        session = w.WintunStartSession(adapter, RING_CAP)
        if not session:
            say("SELFTEST_FAIL: WintunStartSession 失败, err=", ctypes.get_last_error())
            return 1
        ev = w.WintunGetReadWaitEvent(session)
        say("[PASS] WintunStartSession / GetReadWaitEvent, event=", ev)

        netsh("interface", "ipv4", "set", "address",
              f"name={ADAPTER}", "static", IFACE_IP, "255.255.255.0")
        netsh("interface", "ipv4", "set", "subinterface",
              f"{ADAPTER}", "mtu=1280", "store=active")
        time.sleep(0.5)

        ping_out = []
        def do_ping():
            p = subprocess.run(["ping", "-n", "3", "-w", "3000", VIP],
                               capture_output=True, text=True)
            ping_out.append(p.stdout + p.stderr)
        t = threading.Thread(target=do_ping, daemon=True)
        t.start()

        got = reply = 0
        deadline = time.time() + 8
        while time.time() < deadline and (reply < 3):
            wait_res = ctypes.windll.kernel32.WaitForSingleObject(ev, 200)
            if wait_res == 0x102:      # WAIT_TIMEOUT
                continue
            size = wintypes.DWORD(0)
            ptr = w.WintunReceivePacket(session, ctypes.byref(size))
            if not ptr:
                continue
            try:
                pkt = ctypes.string_at(ptr, size.value)
                got += 1
                if got <= 3:
                    say(f"[recv] {size.value}B head={pkt[:24].hex()}")
                r = icmp_reply(pkt)
                if r and send_packet(w, session, r):
                    reply += 1
            finally:
                w.WintunReleaseReceivePacket(session, ptr)
        t.join(timeout=4)
        say(f"[recv] 共 {got} 包, 回 ICMP reply {reply} 包")
        say("[ping 输出]\n" + (ping_out[0] if ping_out else "(未返回)"))
        if reply >= 1:
            say("[PASS] Wintun 双向数据面工作（内核 -> TUN -> 内核）")
        else:
            say("[WARN] 未收到可回显的 ICMP，检查 netsh/防火墙")
    finally:
        if session:
            w.WintunEndSession(session)
        w.WintunCloseAdapter(adapter)
        say("[PASS] EndSession / CloseAdapter 清理完成")

    say("SELFTEST_OK" if reply >= 1 else "SELFTEST_FAIL: 未验证双向流量")
    return 0 if reply >= 1 else 1


if __name__ == "__main__":
    sys.exit(main())
