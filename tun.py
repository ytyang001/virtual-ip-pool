# -*- coding: utf-8 -*-
"""
平台无关的三层 TUN 设备抽象（纯标准库）。

TUN 工作在三层：读到的就是完整裸 IP 包（无以太网头、无 MAC/ARP），
写进去的裸 IP 包会被内核当作正常收包交付给协议栈。

本模块把「设备读写」与「主机网络配置」分开抽象，便于跨平台：
  TunDevice        设备读写接口：open / waitable / read_packet / write_packet / close
  NetOps           主机网络操作：配地址、MTU、路由、MSS clamp、防环路旁路
  TunDeviceLinux   Linux 实现：/dev/net/tun + ioctl(TUNSETIFF) + iproute2
  TunDeviceFake    内存后端：不碰内核，用于 Linux 沙箱内的端到端/契约回归
  TunDeviceWintun  Windows 实现：ctypes 调 wintun.dll + netsh

waitable() 返回可被 selectors 注册的对象：Linux 是 fd，Fake 与 Windows
实现用 loopback UDP socket 把「有包可读」转成 socket 可读事件，
使上层单线程 selector 事件循环无需分平台改写。

兼容：模块级 open_tun / configure / bypass_route / ... 保留旧函数式 API。
"""
import collections
import ctypes
import os
import socket
import struct
import subprocess
import sys
import threading
import time

MAX_PACKET = 65535
DEFAULT_MTU = 1280

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001          # 三层 IP 包（IFF_TAP=0x0002 是二层以太网帧）
IFF_NO_PI = 0x1000        # 不要 4 字节 packet info 前缀，read/write 直接是裸 IP 包


# --------------------------------------------------------------------------
# 主机网络操作层
# --------------------------------------------------------------------------
class NetOps:
    """配地址/路由等主机级操作的抽象。命令生成放基类，执行交给子类。"""

    def run(self, cmd, check=True, quiet=False):
        raise NotImplementedError

    def bypass_route(self, peer_ip):
        """记录对端真实 IP 的现有出口，返回 (dev, gateway) 或 None。"""
        ip = "ip -6" if ":" in peer_ip else "ip"
        p = self.run(f"{ip} route get {peer_ip}", check=False, quiet=True)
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

    def pin_bypass_route(self, peer_ip, info):
        if not info:
            return
        dev, gw = info
        ip = "ip -6" if ":" in peer_ip else "ip"
        prefix = "/128" if ":" in peer_ip else "/32"
        cmd = f"{ip} route replace {peer_ip}{prefix}"
        cmd += f" via {gw}" if gw else ""
        cmd += f" dev {dev}"
        self.run(cmd, check=False, quiet=True)

    def configure(self, name, vip4=None, vip6=None, mtu=DEFAULT_MTU):
        """配置虚拟地址、MTU 并启用设备。带前缀的地址会自动生成网段路由。"""
        self.run(f"ip link set dev {name} mtu {mtu}")
        if vip4:
            self.run(f"ip addr replace {vip4} dev {name}")
        if vip6:
            # nodad: 跳过重复地址检测，避免 IPv6 地址短暂处于 tentative 不可用
            self.run(f"ip -6 addr replace {vip6} dev {name} nodad")
        self.run(f"ip link set dev {name} up")

    def clamp_mss(self, name):
        """TCP MSS clamping：避免 TCP 协商出超过隧道 MTU 的报文导致黑洞。"""
        self.run(f"iptables -t mangle -A POSTROUTING -o {name} -p tcp "
                 f"--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
                 check=False, quiet=True)

    def cleanup(self, name, vip4=None, vip6=None):
        if vip4:
            self.run(f"ip addr del {vip4} dev {name}", check=False, quiet=True)
        if vip6:
            self.run(f"ip -6 addr del {vip6} dev {name}", check=False, quiet=True)
        self.run(f"ip link set dev {name} down", check=False, quiet=True)


class LinuxNet(NetOps):
    """Linux：实际执行 iproute2 / iptables 命令。需要 root / CAP_NET_ADMIN。"""

    def run(self, cmd, check=True, quiet=False):
        p = subprocess.run(cmd, shell=isinstance(cmd, str),
                           capture_output=True, text=True)
        if check and p.returncode != 0:
            raise RuntimeError(f"命令失败 {cmd}: {p.stderr.strip()}")
        if not quiet and p.stdout.strip():
            print("[sys]", p.stdout.strip(), flush=True)
        return p


class FakeNet(NetOps):
    """测试用：只记录应执行的命令，不碰内核，可对命令序列做契约断言。"""

    def __init__(self):
        self.commands = []

    def run(self, cmd, check=True, quiet=False):
        self.commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def bypass_route(self, peer_ip):
        self.commands.append(("bypass_route", peer_ip))
        return ("fake0", None)


# --------------------------------------------------------------------------
# 设备读写接口
# --------------------------------------------------------------------------
class TunDevice:
    """平台无关的 TUN 设备接口。

    read_packet()   -> 裸 IP 包 bytes；None 表示当前无数据（非阻塞）
    write_packet()  -> bool，False 表示写入失败
    waitable()      -> 可注册进 selectors 的对象（fd 或 socket）
    """

    def __init__(self, name_pattern="vp%d", net=None):
        self.name_pattern = name_pattern
        self.net = net or LinuxNet()
        self.name = None
        self.mtu = DEFAULT_MTU
        self.vip4 = self.vip6 = None

    def open(self):
        """创建设备，返回实际设备名。"""
        raise NotImplementedError

    def waitable(self):
        raise NotImplementedError

    def read_packet(self):
        raise NotImplementedError

    def write_packet(self, packet):
        raise NotImplementedError

    def close(self):
        raise NotImplementedError

    # ---- 组合操作：上层只调这些，不直接接触平台命令 ----
    def configure(self, vip4=None, vip6=None, mtu=DEFAULT_MTU):
        self.vip4, self.vip6, self.mtu = vip4, vip6, mtu
        self.net.configure(self.name, vip4, vip6, mtu)

    def bypass_route(self, peer_ip):
        return self.net.bypass_route(peer_ip)

    def pin_bypass_route(self, peer_ip, info=None):
        if info is None:
            info = self.bypass_route(peer_ip)
        self.net.pin_bypass_route(peer_ip, info)
        return info

    def clamp_mss(self):
        self.net.clamp_mss(self.name)

    def cleanup(self, vip4=None, vip6=None):
        self.net.cleanup(self.name,
                         self.vip4 if vip4 is None else vip4,
                         self.vip6 if vip6 is None else vip6)

    def reconfigure(self, old4=None, old6=None, vip4=None, vip6=None, mtu=None):
        """地址变化（重新注册）时：清旧地址再配新地址。"""
        self.cleanup(old4, old6)
        self.configure(vip4, vip6, mtu or self.mtu)


class TunDeviceLinux(TunDevice):
    """Linux /dev/net/tun：ioctl(TUNSETIFF) 拿到非阻塞 fd。"""

    def __init__(self, name_pattern="vp%d", net=None):
        super().__init__(name_pattern, net or LinuxNet())
        self.fd = None

    def open(self):
        import fcntl    # 延迟导入：保证 tun.py 在 Windows 上也可 import
        fd = os.open("/dev/net/tun", os.O_RDWR)
        # ifreq: 16 字节名字 + 2 字节 flags，补齐到 40 字节
        ifr = struct.pack("16sH", self.name_pattern.encode()[:15],
                          IFF_TUN | IFF_NO_PI) + b"\x00" * 22
        try:
            res = fcntl.ioctl(fd, TUNSETIFF, ifr)
        except OSError:
            os.close(fd)
            raise
        self.name = res[:16].rstrip(b"\x00").decode()
        os.set_blocking(fd, False)
        self.fd = fd
        return self.name

    def waitable(self):
        return self.fd

    def read_packet(self):
        try:
            pkt = os.read(self.fd, MAX_PACKET)
        except (BlockingIOError, InterruptedError, OSError):
            return None
        return pkt or None

    def write_packet(self, packet):
        try:
            os.write(self.fd, packet)
            return True
        except OSError:
            return False

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class TunDeviceFake(TunDevice):
    """内存 TUN：注入的裸 IP 包进队列，写出的包留在 outgoing 供断言。

    waitable() 返回一个 loopback UDP socket，inject() 时向它发一个字节，
    从而让「有包可读」表现为 socket 可读事件，与真实 selector 事件循环一致。
    """

    def __init__(self, name_pattern="fakevp0", net=None):
        super().__init__(name_pattern, net or FakeNet())
        self._notify = None
        self._addr = None
        self._incoming = collections.deque()
        self.outgoing = collections.deque()

    def open(self):
        self._notify = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._notify.bind(("127.0.0.1", 0))
        self._notify.setblocking(False)
        self._addr = self._notify.getsockname()
        self.name = self.name_pattern.replace("%d", "0")
        return self.name

    def waitable(self):
        return self._notify

    def read_packet(self):
        try:
            self._notify.recv(4096)
        except (BlockingIOError, InterruptedError, OSError):
            pass
        if not self._incoming:
            return None
        return self._incoming.popleft()

    def write_packet(self, packet):
        self.outgoing.append(packet)
        return True

    def inject(self, packet):
        """向 TUN 注入一个裸 IP 包（模拟本机应用发出流量）。"""
        if self._notify is None:
            raise RuntimeError("FakeTun 尚未 open")
        self._incoming.append(packet)
        try:
            self._notify.sendto(b"\x00", self._addr)
        except OSError:
            pass

    def pop_outgoing(self):
        """取出并清空已写回 TUN 的包（模拟内核收包）。"""
        out = list(self.outgoing)
        self.outgoing.clear()
        return out

    def close(self):
        if self._notify is not None:
            self._notify.close()
            self._notify = None


# --------------------------------------------------------------------------
# Windows 主机网络操作层（netsh）
# --------------------------------------------------------------------------
def _split_addr(addr):
    """'25.60.0.2/24' -> ('25.60.0.2', 24)；无前缀时前缀为 None。"""
    if not addr:
        return None, None
    ip, _, plen = str(addr).partition("/")
    return ip, (int(plen) if plen else None)


def _v4_mask(prefix):
    prefix = 24 if prefix is None else prefix
    return socket.inet_ntoa(struct.pack("!I", (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))


class WindowsNet(NetOps):
    """Windows：通过 netsh 配置虚拟地址、MTU 与防环路明细路由。需要管理员权限。"""

    def run(self, cmd, check=True, quiet=False):
        t0 = time.monotonic()
        p = subprocess.run(cmd, shell=isinstance(cmd, str),
                           capture_output=True, text=True)
        dt = time.monotonic() - t0
        if check and p.returncode != 0:
            raise RuntimeError(f"命令失败 {cmd}: {(p.stderr or p.stdout).strip()}")
        if not quiet:
            label = " ".join(cmd) if isinstance(cmd, (list, tuple)) else cmd
            out = (p.stdout or p.stderr).strip()
            print(f"[sys {dt:.2f}s] {label} -> {p.returncode}"
                  + (f" {out}" if out else ""), flush=True)
        return p

    def configure(self, name, vip4=None, vip6=None, mtu=DEFAULT_MTU):
        ip4, p4 = _split_addr(vip4)
        ip6, p6 = _split_addr(vip6)
        if ip4:
            # 用参数列表而非 shell 字符串：避免 cmd.exe 对 name="..." 的引号处理
            self.run(["netsh", "interface", "ipv4", "set", "address",
                      f"name={name}", "static", ip4, _v4_mask(p4)])
        if ip6:
            # add 而非 set：保留 Wintun 自动生成的 link-local 地址
            self.run(["netsh", "interface", "ipv6", "add", "address",
                      f"name={name}", f"addr={ip6}/{64 if p6 is None else p6}"],
                     check=False, quiet=True)
        if ip4:
            self.run(["netsh", "interface", "ipv4", "set", "subinterface",
                      name, f"mtu={mtu}", "store=active"], check=False, quiet=True)
        if ip6:
            self.run(["netsh", "interface", "ipv6", "set", "subinterface",
                      name, f"mtu={mtu}", "store=active"], check=False, quiet=True)
        self.run(["netsh", "interface", "set", "interface", name, "admin=enabled"],
                 check=False, quiet=True)

    def bypass_route(self, peer_ip):
        """找到访问对端真实 IP 的现有出口接口名与网关。"""
        ps = ("$r=Find-NetRoute -RemoteIPAddress %s -ErrorAction SilentlyContinue; "
              "$i=($r|Select-Object -First 1).InterfaceIndex; "
              "$g=($r|Select-Object -Last 1).NextHop; "
              "$n=(Get-NetAdapter -InterfaceIndex $i -ErrorAction SilentlyContinue).Name; "
              '"$n|$g"' % peer_ip)
        p = self.run(["powershell", "-NoProfile", "-Command", ps],
                     check=False, quiet=True)
        out = (p.stdout or "").strip().splitlines()
        if not out or "|" not in out[0]:
            return None
        name, gw = out[0].split("|", 1)
        name, gw = name.strip(), gw.strip()
        if not name or name.lower() == "unknown":
            return None
        if gw in ("0.0.0.0", "::", ""):
            gw = None
        return (name, gw)

    def pin_bypass_route(self, peer_ip, info):
        if not info:
            return
        name, gw = info
        cmd = ["netsh", "interface", "ipv4", "add", "route",
               f"{peer_ip}/32", f"name={name}"]
        if gw:
            cmd.append(gw)
        self.run(cmd + ["store=active"], check=False, quiet=True)

    def clamp_mss(self, name):
        """Windows 无 iptables TCPMSS；依赖接口 MTU 1280 + PMTU 发现。"""
        return None

    def cleanup(self, name, vip4=None, vip6=None):
        ip4, _ = _split_addr(vip4)
        ip6, _ = _split_addr(vip6)
        if ip4:
            self.run(["netsh", "interface", "ipv4", "delete", "address",
                      f"name={name}", f"addr={ip4}"], check=False, quiet=True)
        if ip6:
            self.run(["netsh", "interface", "ipv6", "delete", "address",
                      f"name={name}", f"addr={ip6}"], check=False, quiet=True)
        self.run(["netsh", "interface", "set", "interface", name, "admin=disabled"],
                 check=False, quiet=True)


# --------------------------------------------------------------------------
# Windows Wintun 后端
# --------------------------------------------------------------------------
class TunDeviceWintun(TunDevice):
    """用 ctypes 封装 Wintun 0.14 的 L3 TUN 适配器。

    读线程等待 WintunGetReadWaitEvent，把收到的数据包放进队列，
    并通过 loopback UDP socket 唤醒上层 selectors 事件循环；
    read_packet / write_packet 与 TunDeviceLinux 语义完全一致。
    """

    RING_CAP = 0x400000          # 4 MiB（2 的幂，合法范围 128KiB ~ 64MiB）
    MAX_PACKET = 0xFFFF

    def __init__(self, name_pattern="vp%d", net=None, dll_path=None):
        super().__init__(name_pattern, net or WindowsNet())
        self._dll_path = dll_path or os.environ.get("WINTUN_DLL")
        self._w = None
        self._adapter = None
        self._session = None
        self._event = None
        self._notify = None
        self._notify_addr = None
        self._incoming = collections.deque()
        self._stop = threading.Event()
        self._thread = None

    @staticmethod
    def _load_wintun(dll_path=None):
        import ctypes.util
        candidates = []
        if dll_path:
            candidates.append(dll_path)
        for base in (os.path.dirname(os.path.abspath(sys.argv[0])),
                     os.path.dirname(os.path.abspath(__file__)),
                     os.getcwd()):
            candidates.append(os.path.join(base, "wintun.dll"))
        found = ctypes.util.find_library("wintun")
        if found:
            candidates.append(found)
        candidates.append("wintun.dll")
        last_err = None
        for path in candidates:
            if isinstance(path, str) and os.sep in path and not os.path.exists(path):
                continue
            try:
                w = ctypes.WinDLL(path, use_last_error=True)
                break
            except OSError as e:
                last_err = e
        else:
            raise RuntimeError("无法加载 wintun.dll（需与脚本同目录且位数匹配 64bit）: "
                               f"{last_err}")

        from ctypes import wintypes
        # 严格按 wintun.h 0.14.1 声明，参数错位会破坏调用栈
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

    def open(self):
        if not sys.platform.startswith("win"):
            raise RuntimeError("TunDeviceWintun 只能在 Windows 上运行")
        if self._w is None:
            self._w = self._load_wintun(self._dll_path)
        name = self.name_pattern.replace("%d", "0") if "%d" in self.name_pattern \
            else self.name_pattern
        # 上次异常退出可能残留同名适配器；能打开就先销毁，避免 CreateAdapter 冲突
        stale = self._w.WintunOpenAdapter(name)
        if stale:
            self._w.WintunCloseAdapter(stale)
        self._adapter = self._w.WintunCreateAdapter(name, "Wintun", None)
        if not self._adapter:
            raise RuntimeError(f"WintunCreateAdapter 失败 err={ctypes.get_last_error()}"
                               "（需管理员权限 / 首次会安装签名驱动）")
        try:
            self._session = self._w.WintunStartSession(self._adapter, self.RING_CAP)
            if not self._session:
                raise RuntimeError(f"WintunStartSession 失败 err={ctypes.get_last_error()}")
            self._event = self._w.WintunGetReadWaitEvent(self._session)
        except Exception:
            self._w.WintunCloseAdapter(self._adapter)
            self._adapter = None
            raise

        self.name = name
        self._notify = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._notify.bind(("127.0.0.1", 0))
        self._notify.setblocking(False)
        self._notify_addr = self._notify.getsockname()
        self._stop.clear()
        self._thread = threading.Thread(target=self._reader, daemon=True,
                                        name="wintun-reader")
        self._thread.start()
        return self.name

    def _signal(self, count=1):
        for _ in range(min(count, 256)):
            try:
                self._notify.sendto(b"\x00", self._notify_addr)
            except OSError:
                break

    def _reader(self):
        from ctypes import wintypes
        import traceback
        w, session, ev = self._w, self._session, self._event
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        try:
            while not self._stop.is_set():
                if k32.WaitForSingleObject(ev, 100) != 0:  # WAIT_OBJECT_0
                    continue
                while not self._stop.is_set():
                    size = wintypes.DWORD(0)
                    ptr = w.WintunReceivePacket(session, ctypes.byref(size))
                    if not ptr:
                        break
                    try:
                        if 0 < size.value <= self.MAX_PACKET:
                            self._incoming.append(ctypes.string_at(ptr, size.value))
                    finally:
                        w.WintunReleaseReceivePacket(session, ptr)
                if self._incoming:
                    self._signal(len(self._incoming))
        except Exception:
            traceback.print_exc()
            sys.stderr.flush()

    def waitable(self):
        return self._notify

    def read_packet(self):
        try:
            self._notify.recv(4096)
        except (BlockingIOError, InterruptedError, OSError):
            pass
        if not self._incoming:
            return None
        pkt = self._incoming.popleft()
        if self._incoming:
            self._signal(1)
        return pkt

    def write_packet(self, packet):
        if not packet or len(packet) > self.MAX_PACKET or self._session is None:
            return False
        try:
            ptr = self._w.WintunAllocateSendPacket(self._session, len(packet))
            if not ptr:
                return False
            ctypes.memmove(ptr, packet, len(packet))
            self._w.WintunSendPacket(self._session, ptr)
            return True
        except Exception:
            return False

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None
        if self._session is not None:
            self._w.WintunEndSession(self._session)
            self._session = None
        if self._adapter is not None:
            self._w.WintunCloseAdapter(self._adapter)
            self._adapter = None
        if self._notify is not None:
            self._notify.close()
            self._notify = None
        self._w = None


def create_device(name="vp%d", net=None, kind=None):
    """按平台创建设备。kind 可显式指定 'linux' / 'fake' / 'wintun' 便于测试与移植。"""
    kind = kind or ("linux" if sys.platform.startswith("linux")
                    else "wintun" if sys.platform.startswith("win") else None)
    if kind == "linux":
        return TunDeviceLinux(name, net)
    if kind == "fake":
        return TunDeviceFake(name, net)
    if kind in ("wintun", "windows"):
        return TunDeviceWintun(name, net)
    raise RuntimeError(f"当前平台 {sys.platform!r} 暂无 TUN 后端，"
                       f"可用 create_device(kind='fake') 做逻辑回归")


# --------------------------------------------------------------------------
# 兼容层：保留旧的函数式 API，行为不变
# --------------------------------------------------------------------------
_COMPAT_NET = LinuxNet()


def run(cmd, check=True, quiet=False):
    return _COMPAT_NET.run(cmd, check, quiet)


def open_tun(name="tun%d"):
    """创建 TUN 设备，返回 (fd, 实际设备名)。fd 由调用方负责 os.close。"""
    dev = TunDeviceLinux(name)
    actual = dev.open()
    return dev.fd, actual


def bypass_route(peer_ip):
    return _COMPAT_NET.bypass_route(peer_ip)


def pin_bypass_route(peer_ip, info):
    _COMPAT_NET.pin_bypass_route(peer_ip, info)


def configure(name, vip4=None, vip6=None, mtu=DEFAULT_MTU):
    _COMPAT_NET.configure(name, vip4, vip6, mtu)


def clamp_mss(name):
    _COMPAT_NET.clamp_mss(name)


def cleanup(name, vip4=None, vip6=None):
    _COMPAT_NET.cleanup(name, vip4, vip6)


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
