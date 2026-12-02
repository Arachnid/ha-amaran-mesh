"""Minimal Bluetooth Mesh GATT-proxy client for amaran / Sidus lights.

Just enough of the Mesh stack to drive amaran fixtures through one light's Mesh Proxy
service: key derivation (k2/k3/k4), network and application encryption for unsegmented
access messages, proxy SAR, the proxy filter, and decoding of network PDUs we receive.
The amaran vendor payloads (Telink opcode 0x26) are ported from clwill/amble-home's
telink.cpp (MIT), itself a port of wesbos/amaran-BLE-control.
"""
from __future__ import annotations

import asyncio
import struct
from collections.abc import Callable
from dataclasses import dataclass

from bleak import BleakClient
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC

PROXY_DATA_IN = "00002add-0000-1000-8000-00805f9b34fb"
PROXY_DATA_OUT = "00002ade-0000-1000-8000-00805f9b34fb"

PDU_NETWORK, PDU_BEACON, PDU_PROXY_CONFIG = 0x00, 0x01, 0x02

TELINK_OPCODE = 0x26
TELINK_COMPANY_ID = 0x0211


# ---- Mesh key derivation (Mesh Profile 3.8.2) ----------------------------------------------

def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def aes_ecb(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def s1(m: bytes) -> bytes:
    return aes_cmac(bytes(16), m)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    """Returns (NID, EncryptionKey, PrivacyKey) for the managed flooding credentials."""
    t = aes_cmac(s1(b"smk2"), n)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(n: bytes) -> bytes:
    return aes_cmac(aes_cmac(s1(b"smk3"), n), b"id64\x01")[-8:]


def k4(n: bytes) -> int:
    return aes_cmac(aes_cmac(s1(b"smk4"), n), b"id6\x01")[15] & 0x3F


# ---- amaran / Telink vendor payloads ---------------------------------------------------------

def _checksum(p: bytearray) -> int:
    return sum(p[1:10]) & 0xFF


def _finish(p: bytearray) -> bytes:
    p[0] = _checksum(p)
    return bytes(p)


def telink_status_request() -> bytes:
    p = bytearray(10)
    p[9] = 0x0E
    return _finish(p)


def telink_onoff(on: bool) -> bytes:
    p = bytearray(10)
    p[8] = 0x01 if on else 0x00
    p[9] = 0x8C
    return _finish(p)


def telink_brightness(intensity_0_1000: int) -> bytes:
    v = max(0, min(1000, intensity_0_1000))
    p = bytearray(10)
    p[7] = (v & 3) << 6
    p[8] = (v >> 2) & 0xFF
    p[9] = 0x8F
    return _finish(p)


def telink_cct(kelvin: int, intensity_0_1000: int, gm_offset: int = 0) -> bytes:
    v = max(0, min(1000, intensity_0_1000))
    tcct = max(80, min(2000, (kelvin + 5) // 10))
    g = max(0, min(20, gm_offset + 10))
    low64 = (v & 3) << 62
    high16 = 0x8200 | ((v >> 2) & 0xFF)
    if tcct < 1001:
        low64 |= tcct << 52
        high16 |= (tcct >> 12) & 0xFF
    else:
        low64 |= ((tcct + 0x18) & 0x3FF) << 52
        low64 |= 0x0000040000000000
    low64 |= (g & 0x7F) << 45
    p = bytearray(low64.to_bytes(8, "little") + bytes([high16 & 0xFF, (high16 >> 8) & 0xFF]))
    return _finish(p)


@dataclass
class TelinkStatus:
    on: bool
    intensity: int
    kelvin: int | None = None
    gm: int | None = None
    hue: int | None = None
    sat: int | None = None


def telink_decode_status(p: bytes) -> TelinkStatus | None:
    if len(p) != 10 or p[0] != _checksum(bytearray(p)):
        return None
    cmd = p[9] & 0x7F
    low64 = int.from_bytes(p[:8], "little")
    high16 = p[8] | (p[9] << 8)
    on = bool((low64 >> 8) & 1)
    if cmd == 0x02:
        raw = (low64 >> 52) & 0x3FF
        flag = (low64 >> 42) & 1
        intensity = ((high16 << 2) | ((low64 >> 62) & 3)) & 0x3FF
        gm = max(-10, min(10, ((low64 >> 45) & 0x7F) - 10))
        return TelinkStatus(on, intensity, kelvin=(raw + 1000 if flag else raw) * 10, gm=gm)
    if cmd == 0x01:
        sat = ((p[6] & 0x1F) << 2) | ((p[5] >> 6) & 3)
        hue = ((p[7] & 0x3F) << 3) | ((p[6] >> 5) & 7)
        v = (p[8] << 2) | ((p[7] >> 6) & 3)
        return TelinkStatus(on, min(v, 1000), hue=min(hue, 360), sat=min(sat, 100))
    return None


def telink_payload(access: bytes) -> bytes | None:
    if len(access) == 11 and access[0] == TELINK_OPCODE:
        return access[1:]
    if len(access) == 13 and access[0] == (0xC0 | TELINK_OPCODE) and access[1:3] == struct.pack("<H", TELINK_COMPANY_ID):
        return access[3:]
    return None


# ---- the mesh node -----------------------------------------------------------------------------

@dataclass
class Received:
    src: int
    dst: int
    seq: int
    ttl: int
    ctl: bool
    access: bytes | None  # decrypted access PDU (unsegmented, AppKey) or None


class MeshNetwork:
    """Network/application crypto for one mesh, plus our own address and sequence number."""

    def __init__(self, net_key: bytes, app_key: bytes, src: int, iv_index: int = 0, next_seq: int = 1,
                 reserved_until: int | None = None, on_reserve: Callable[[int], None] | None = None):
        self.net_key, self.app_key = net_key, app_key
        self.nid, self.enc_key, self.priv_key = k2(net_key)
        self.network_id = k3(net_key)
        self.aid = k4(app_key)
        self.src = src
        self.iv_index = iv_index
        self.seq = next_seq
        # Sequence numbers must never repeat for a given src and IV index, or the lights' replay
        # protection drops the message. The owner persists a reservation ahead of use; on_reserve
        # is told the new high-water mark whenever we get within SEQ_MARGIN of it.
        self._reserved = reserved_until if reserved_until is not None else next_seq
        self._on_reserve = on_reserve

    SEQ_BLOCK = 1000
    SEQ_MARGIN = 500

    def _next_seq(self) -> int:
        seq = self.seq
        if seq >= self._reserved:
            raise RuntimeError("sequence number reservation exhausted")
        if self._reserved - seq <= self.SEQ_MARGIN:
            self._reserved += self.SEQ_BLOCK
            if self._on_reserve:
                self._on_reserve(self._reserved)
        self.seq += 1
        return seq

    def _net_nonce(self, ctl_ttl: int, seq: int, src: int, kind: int = 0x00) -> bytes:
        return bytes([kind, ctl_ttl if kind == 0x00 else 0]) + seq.to_bytes(3, "big") + src.to_bytes(2, "big") + b"\x00\x00" + self.iv_index.to_bytes(4, "big")

    def _app_nonce(self, seq: int, src: int, dst: int) -> bytes:
        return b"\x01\x00" + seq.to_bytes(3, "big") + src.to_bytes(2, "big") + dst.to_bytes(2, "big") + self.iv_index.to_bytes(4, "big")

    def _seal(self, ctl: bool, ttl: int, seq: int, src: int, dst: int, transport: bytes, kind: int) -> bytes:
        ctl_ttl = (0x80 if ctl else 0) | (ttl & 0x7F)
        mic_len = 8 if ctl else 4
        nonce = self._net_nonce(ctl_ttl, seq, src, kind)
        enc = AESCCM(self.enc_key, tag_length=mic_len).encrypt(nonce, dst.to_bytes(2, "big") + transport, None)
        pecb = aes_ecb(self.priv_key, bytes(5) + self.iv_index.to_bytes(4, "big") + enc[:7])
        header = bytes([ctl_ttl]) + seq.to_bytes(3, "big") + src.to_bytes(2, "big")
        obfuscated = bytes(a ^ b for a, b in zip(header, pecb[:6]))
        return bytes([((self.iv_index & 1) << 7) | self.nid]) + obfuscated + enc

    def access_message(self, dst: int, access: bytes, ttl: int = 7) -> bytes:
        """Network PDU carrying one unsegmented AppKey-encrypted access message (<= 11 bytes)."""
        if len(access) > 11:
            raise ValueError("segmentation not implemented; access PDU must be <= 11 bytes")
        seq = self._next_seq()
        upper = AESCCM(self.app_key, tag_length=4).encrypt(self._app_nonce(seq, self.src, dst), access, None)
        transport = bytes([0x40 | self.aid]) + upper  # SEG=0, AKF=1, AID
        return self._seal(False, ttl, seq, self.src, dst, transport, kind=0x00)

    def proxy_config(self, opcode: int, params: bytes) -> bytes:
        """Proxy configuration message (CTL=1, TTL=0, DST=0, proxy nonce)."""
        return self._seal(True, 0, self._next_seq(), self.src, 0x0000, bytes([opcode]) + params, kind=0x03)

    def open(self, pdu: bytes, kind: int = 0x00) -> Received | None:
        """Decrypt a received network PDU (or proxy config PDU with kind=0x03)."""
        if len(pdu) < 14 or (pdu[0] & 0x7F) != self.nid:
            return None
        iv = self.iv_index if (pdu[0] >> 7) == (self.iv_index & 1) else self.iv_index - 1
        pecb = aes_ecb(self.priv_key, bytes(5) + iv.to_bytes(4, "big") + pdu[7:14])
        header = bytes(a ^ b for a, b in zip(pdu[1:7], pecb[:6]))
        ctl_ttl, seq, src = header[0], int.from_bytes(header[1:4], "big"), int.from_bytes(header[4:6], "big")
        ctl = bool(ctl_ttl & 0x80)
        mic_len = 8 if ctl else 4
        nonce = bytes([kind, ctl_ttl if kind == 0x00 else 0]) + header[1:6] + b"\x00\x00" + iv.to_bytes(4, "big")
        try:
            plain = AESCCM(self.enc_key, tag_length=mic_len).decrypt(nonce, pdu[7:], None)
        except Exception:
            return None
        dst, transport = int.from_bytes(plain[:2], "big"), plain[2:]
        access = None
        if not ctl and transport and not (transport[0] & 0x80) and (transport[0] & 0x40) and (transport[0] & 0x3F) == self.aid:
            app_nonce = b"\x01\x00" + seq.to_bytes(3, "big") + src.to_bytes(2, "big") + dst.to_bytes(2, "big") + iv.to_bytes(4, "big")
            try:
                access = AESCCM(self.app_key, tag_length=4).decrypt(app_nonce, transport[1:], None)
            except Exception:
                access = None
        return Received(src, dst, seq, ctl_ttl & 0x7F, ctl, access)


class ProxyLink:
    """Mesh traffic over one connected GATT client to a light's Mesh Proxy service.

    The caller makes the connection (Home Assistant: bleak_retry_connector) and hands it in.
    """

    def __init__(self, client: BleakClient, net: MeshNetwork):
        self.client, self.net = client, net
        self.received: asyncio.Queue[Received] = asyncio.Queue()
        self.beacons: list[bytes] = []
        self._rx = bytearray()
        self._lock = asyncio.Lock()  # one request/response exchange at a time

    async def start(self) -> None:
        await self.client.start_notify(PROXY_DATA_OUT, self._on_notify)
        await asyncio.sleep(0.5)  # the proxy sends its network beacon on connect
        for b in self.beacons:
            if len(b) >= 22 and b[0] == 0x01 and b[2:10] == self.net.network_id:
                self.net.iv_index = int.from_bytes(b[10:14], "big")
        await self.accept_all()

    def _on_notify(self, _char, data: bytearray) -> None:
        if not data:
            return
        sar, kind = data[0] >> 6, data[0] & 0x3F
        if sar in (0, 1):
            self._rx = bytearray()
        self._rx += data[1:]
        if sar not in (0, 3):
            return
        pdu, self._rx = bytes(self._rx), bytearray()
        if kind == PDU_BEACON:
            self.beacons.append(pdu)
        elif kind == PDU_NETWORK:
            msg = self.net.open(pdu)
            if msg:
                self.received.put_nowait(msg)

    async def _send(self, kind: int, pdu: bytes) -> None:
        room = max(20, (self.client.mtu_size or 23) - 3) - 1
        chunks = [pdu[i:i + room] for i in range(0, len(pdu), room)] or [b""]
        for i, chunk in enumerate(chunks):
            sar = 0 if len(chunks) == 1 else (1 if i == 0 else (3 if i == len(chunks) - 1 else 2))
            await self.client.write_gatt_char(PROXY_DATA_IN, bytes([(sar << 6) | kind]) + chunk, response=False)

    async def accept_all(self) -> None:
        """Switch the proxy filter to an empty reject list so we see all traffic."""
        await self._send(PDU_PROXY_CONFIG, self.net.proxy_config(0x00, b"\x01"))

    async def send_telink(self, dst: int, payload: bytes, ttl: int = 7) -> None:
        async with self._lock:
            await self._send(PDU_NETWORK, self.net.access_message(dst, bytes([TELINK_OPCODE]) + payload, ttl))

    async def status(self, dst: int, timeout: float = 2.5, attempts: int = 2) -> TelinkStatus | None:
        """Ask one light for its state and wait for its report."""
        async with self._lock:
            for _ in range(attempts):
                while not self.received.empty():
                    self.received.get_nowait()
                await self._send(PDU_NETWORK, self.net.access_message(dst, bytes([TELINK_OPCODE]) + telink_status_request()))
                loop = asyncio.get_running_loop()
                end = loop.time() + timeout
                while (left := end - loop.time()) > 0:
                    try:
                        msg = await asyncio.wait_for(self.received.get(), left)
                    except asyncio.TimeoutError:
                        break
                    payload = telink_payload(msg.access) if msg.access else None
                    if msg.src == dst and payload and (st := telink_decode_status(payload)):
                        return st
        return None
