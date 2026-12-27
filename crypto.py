# -*- coding: utf-8 -*-
"""
简单加密层（零第三方 pip 依赖，强制启用，无明文模式）。

方案：预共享口令(PSK) -> PBKDF2-HMAC-SHA256 派生主密钥 -> 分离出加密/认证子钥
  机密性: ChaCha20 流加密（RFC 8439），每包随机 96bit nonce
  完整性: HMAC-SHA256（Encrypt-then-MAC，截断 16 字节）
  防重放: 接收方维护最近 nonce 滑动窗口，重复 nonce 直接丢弃

P2 性能后端：ChaCha20 优先用 ctypes 直调系统 OpenSSL 的 EVP_chacha20（C 速度），
加载时以 RFC 8439 官方向量自检，不可用/自检失败则自动回退纯 Python 实现。
两种后端字节级等价，报文格式不变 —— 新旧版本节点可互通。HMAC 走 hashlib，
本来就是 C 速度。全程无需 pip 安装任何包。

已知边界（协议内不可达）：32bit 块计数器溢出时 OpenSSL 进位到 nonce 首字，
纯 Python 按 RFC 回绕到 0。本协议 counter 恒从 1 起、单包 <=64KB（约 1024 块），
距 2^32 块溢出极远，两种后端在协议工作范围内逐字节一致（已实测验证）。

报文格式: MAGIC(3B "VP1") + nonce(12B) + 密文 + tag(16B)
同一虚拟网段内所有设备与服务器共享同一口令；口令不一致的报文无法通过
HMAC 校验，会被静默丢弃。

注意：这是轻量应用层加密（无 forward secrecy、无身份鉴别），
公网严肃场景建议升级为 Noise/DTLS。
"""
import ctypes
import ctypes.util
import hashlib
import hmac
import os
import struct
import sys
from collections import deque

from protocol import encode, decode

MAGIC = b"VP1"
DEFAULT_KEY = "vaddr-pool-default-key"   # 内置默认口令：开箱即用，公网部署务必用 --key 覆盖
NONCE_LEN = 12
TAG_LEN = 16
_KDF_SALT = b"vaddr-pool-v1"
_KDF_ROUNDS = 100_000
_REPLAY_WINDOW = 4096


# ---------- ChaCha20 (RFC 8439) ----------
def _rotl32(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8I", key))
    state += [counter & 0xFFFFFFFF] + list(struct.unpack("<3I", nonce))
    s = state[:]
    for _ in range(10):                      # 20 轮 = 10 组双轮
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(s[i] + state[i]) & 0xFFFFFFFF for i in range(16)])


def _py_chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """纯 Python ChaCha20（回退后端，也是 C 后端的正确性基准）。"""
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = _chacha_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        out[off:off + len(chunk)] = bytes(x ^ y for x, y in zip(chunk, ks))
    return bytes(out)


# ---------- C 后端：ctypes 直调系统 OpenSSL EVP_chacha20 ----------
def _load_openssl_backend():
    """加载 libcrypto 并绑定 EVP 接口；任何一步失败返回 None（回退纯 Python）。

    OpenSSL 的 EVP_chacha20 IV 布局为 4B 小端计数器 + 12B nonce，
    与 RFC 8439 的 32bit counter + 96bit nonce 等价。
    """
    try:
        candidates = []
        if sys.platform.startswith("win"):
            # Windows 上 find_library("crypto") 常返回 None，需显式尝试 OpenSSL DLL 名
            candidates = ["libcrypto-3-x64.dll", "libcrypto-1_1-x64.dll",
                          "libcrypto-3.dll", "libcrypto-1_1.dll", "libcrypto.dll"]
        name = ctypes.util.find_library("crypto")
        if name:
            candidates.insert(0, name)
        lib = None
        for cand in candidates:
            try:
                lib = ctypes.CDLL(cand)
                break
            except OSError:
                continue
        if lib is None:
            return None
        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_chacha20.restype = ctypes.c_void_p
        lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_void_p, ctypes.c_char_p,
                                           ctypes.c_char_p]
        lib.EVP_EncryptInit_ex.restype = ctypes.c_int
        lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.c_int),
                                          ctypes.c_char_p, ctypes.c_int]
        lib.EVP_EncryptUpdate.restype = ctypes.c_int
        lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_int)]
        lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
        cipher = lib.EVP_chacha20()
        if not cipher:
            return None

        def xor(key, nonce, data, counter=1):
            # 每包新建 ctx：无共享状态，多线程安全；开销仍在微秒级
            ctx = lib.EVP_CIPHER_CTX_new()
            if not ctx:
                raise OSError("EVP_CIPHER_CTX_new 失败")
            try:
                iv = struct.pack("<I", counter & 0xFFFFFFFF) + nonce
                if lib.EVP_EncryptInit_ex(ctx, cipher, None, key, iv) != 1:
                    raise OSError("EVP_EncryptInit_ex 失败")
                out = ctypes.create_string_buffer(len(data) + 16)
                outl = ctypes.c_int(0)
                if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl),
                                         data, len(data)) != 1:
                    raise OSError("EVP_EncryptUpdate 失败")
                finl = ctypes.c_int(0)
                if lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(out, outl.value),
                                           ctypes.byref(finl)) != 1:
                    raise OSError("EVP_EncryptFinal_ex 失败")
                return out.raw[:outl.value + finl.value]
            finally:
                lib.EVP_CIPHER_CTX_free(ctx)

        # RFC 8439 §2.4.2 官方向量自检：不等价就绝不启用
        key = bytes(range(32))
        nonce = bytes.fromhex("000000000000004a00000000")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could offer "
              b"you only one tip for the future, sunscreen would be it.")
        if xor(key, nonce, pt)[:16].hex() != "6e2e359a2568f98041ba0728dd0d6981":
            return None
        return xor
    except (OSError, AttributeError):
        return None


_c_backend = _load_openssl_backend()
CRYPTO_BACKEND = "OpenSSL EVP_chacha20 (C)" if _c_backend else "纯 Python（回退）"


def backend_name() -> str:
    return CRYPTO_BACKEND


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """ChaCha20 加/解密（异或流密码，同一函数双向）。

    优先 C 后端（系统 OpenSSL），不可用时回退纯 Python；两者字节级等价。
    """
    if _c_backend is not None:
        return _c_backend(key, nonce, data, counter)
    return _py_chacha20_xor(key, nonce, data, counter)


# ---------- 加密信封 ----------
class Cipher:
    """口令派生密钥 + 封包/解封 + 防重放。seal/open 与 protocol.encode/decode 对应。"""

    def __init__(self, passphrase: str, replay_window: int = _REPLAY_WINDOW,
                 domain: int = None):
        """domain: nonce 首字节平面域标签（0=控制面，1=数据面）。

        两平面共用同一口令派生的密钥，用 domain 固定 nonce 首字节使两侧
        nonce 空间严格不相交，杜绝同密钥下密钥流复用；其余 11 字节仍随机
        （88bit 随机量，生日界约 2^44 包）。不对报文格式与密钥派生做任何
        改动，因此与不设 domain 的老版本节点完全互通。
        """
        if not passphrase:
            passphrase = DEFAULT_KEY
        master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"),
                                     _KDF_SALT, _KDF_ROUNDS)
        self._enc_key = hashlib.sha256(master + b"enc").digest()
        self._mac_key = hashlib.sha256(master + b"mac").digest()
        self._window = replay_window
        self._domain = None if domain is None else (domain & 0xFF)
        self._seen = set()
        self._seen_q = deque()

    def _new_nonce(self) -> bytes:
        if self._domain is None:
            return os.urandom(NONCE_LEN)
        return bytes([self._domain]) + os.urandom(NONCE_LEN - 1)

    def _replay_ok(self, nonce: bytes) -> bool:
        """滑动窗口防重放：见过的 nonce 直接拒绝。"""
        if nonce in self._seen:
            return False
        self._seen.add(nonce)
        self._seen_q.append(nonce)
        if len(self._seen_q) > self._window:
            self._seen.discard(self._seen_q.popleft())
        return True

    def _tag(self, nonce: bytes, ct: bytes) -> bytes:
        return hmac.new(self._mac_key, MAGIC + nonce + ct, hashlib.sha256).digest()[:TAG_LEN]

    def seal(self, msg: dict) -> bytes:
        nonce = self._new_nonce()
        ct = chacha20_xor(self._enc_key, nonce, encode(msg))
        return MAGIC + nonce + ct + self._tag(nonce, ct)

    def open(self, data: bytes):
        """校验失败/重放/格式错误一律返回 None（静默丢弃）。"""
        if len(data) < len(MAGIC) + NONCE_LEN + TAG_LEN or not data.startswith(MAGIC):
            return None
        nonce = data[len(MAGIC):len(MAGIC) + NONCE_LEN]
        ct, tag = data[len(MAGIC) + NONCE_LEN:-TAG_LEN], data[-TAG_LEN:]
        if not hmac.compare_digest(tag, self._tag(nonce, ct)):
            return None
        if not self._replay_ok(nonce):       # 防重放
            return None
        return decode(chacha20_xor(self._enc_key, nonce, ct))

    # ---------- 裸字节信封（TUN 数据面用，不做 JSON 编码） ----------
    def _raw_tag(self, header: bytes, nonce: bytes, ct: bytes) -> bytes:
        return hmac.new(self._mac_key, header + nonce + ct, hashlib.sha256).digest()[:TAG_LEN]

    def seal_raw(self, payload: bytes, header: bytes = b"") -> bytes:
        """header（魔数+类型）作为附加认证数据一并参与 MAC，防篡改。"""
        nonce = self._new_nonce()
        ct = chacha20_xor(self._enc_key, nonce, payload)
        return header + nonce + ct + self._raw_tag(header, nonce, ct)

    def open_raw(self, blob: bytes, header: bytes = b""):
        hlen = len(header)
        if len(blob) < hlen + NONCE_LEN + TAG_LEN or blob[:hlen] != header:
            return None
        nonce = blob[hlen:hlen + NONCE_LEN]
        ct, tag = blob[hlen + NONCE_LEN:-TAG_LEN], blob[-TAG_LEN:]
        if not hmac.compare_digest(tag, self._raw_tag(header, nonce, ct)):
            return None
        if not self._replay_ok(nonce):
            return None
        return chacha20_xor(self._enc_key, nonce, ct)