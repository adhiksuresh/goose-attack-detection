"""Minimal IEC 61850-8-1 GOOSE frame encoder/decoder and pcap writer.

Only the fields used in this study are supported. The frames are valid
enough to open in Wireshark (which decodes them as GOOSE).
"""
import struct
from dataclasses import dataclass

DST_MAC = bytes.fromhex("010ccd010001")   # IEC 61850 GOOSE multicast range
GOOSE_ETHERTYPE = 0x88B8


@dataclass
class GooseMsg:
    gocb_ref: str
    dat_set: str
    go_id: str
    ttl_ms: int          # timeAllowedtoLive
    t: float             # event timestamp written by the publisher (s)
    st_num: int          # state number: +1 on every data change
    sq_num: int          # sequence number: +1 on every retransmission
    conf_rev: int
    trip: bool           # dataset entry 1: protection trip
    breaker_closed: bool  # dataset entry 2: breaker position
    src_mac: bytes = bytes.fromhex("0050c2000001")
    appid: int = 0x0001


# ---------- BER helpers ----------
def _len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + n.to_bytes(2, "big")


def _tlv(tag, value):
    return bytes([tag]) + _len(len(value)) + value


def _uint(n):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return b"\x00" + b if b[0] & 0x80 else b


def _utc(t):
    sec = int(t)
    frac = int((t - sec) * (1 << 24)) & 0xFFFFFF
    return struct.pack(">I", sec) + frac.to_bytes(3, "big") + b"\x0a"  # quality: 10 bit accuracy


def encode(m: GooseMsg) -> bytes:
    all_data = _tlv(0x83, b"\x01" if m.trip else b"\x00") + \
               _tlv(0x83, b"\x01" if m.breaker_closed else b"\x00")
    pdu = b"".join([
        _tlv(0x80, m.gocb_ref.encode()),
        _tlv(0x81, _uint(m.ttl_ms)),
        _tlv(0x82, m.dat_set.encode()),
        _tlv(0x83, m.go_id.encode()),
        _tlv(0x84, _utc(m.t)),
        _tlv(0x85, _uint(m.st_num)),
        _tlv(0x86, _uint(m.sq_num)),
        _tlv(0x87, b"\x00"),                 # simulation = False
        _tlv(0x88, _uint(m.conf_rev)),
        _tlv(0x89, b"\x00"),                 # ndsCom = False
        _tlv(0x8A, _uint(2)),                # numDatSetEntries
        _tlv(0xAB, all_data),
    ])
    goose_pdu = _tlv(0x61, pdu)
    body = struct.pack(">HHHH", m.appid, 8 + len(goose_pdu), 0, 0) + goose_pdu
    return DST_MAC + m.src_mac + struct.pack(">H", GOOSE_ETHERTYPE) + body


# ---------- decoder ----------
def _read_tlv(buf, i):
    tag = buf[i]; i += 1
    n = buf[i]; i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big"); i += k
    return tag, buf[i:i + n], i + n


def decode(frame: bytes) -> GooseMsg:
    if struct.unpack(">H", frame[12:14])[0] != GOOSE_ETHERTYPE:
        raise ValueError("not a GOOSE frame")
    appid = struct.unpack(">H", frame[14:16])[0]
    tag, pdu, _ = _read_tlv(frame, 22)
    assert tag == 0x61
    f, i = {}, 0
    while i < len(pdu):
        tag, val, i = _read_tlv(pdu, i)
        f[tag] = val
    items, j = [], 0
    while j < len(f[0xAB]):
        _, v, j = _read_tlv(f[0xAB], j)
        items.append(v != b"\x00")
    u = lambda b: int.from_bytes(b, "big")
    t = struct.unpack(">I", f[0x84][:4])[0] + u(f[0x84][4:7]) / (1 << 24)
    return GooseMsg(f[0x80].decode(), f[0x82].decode(), f[0x83].decode(), u(f[0x81]), t,
                    u(f[0x85]), u(f[0x86]), u(f[0x88]), items[0], items[1],
                    src_mac=frame[6:12], appid=appid)


# ---------- pcap ----------
def write_pcap(path, frames):
    """frames: list of (arrival_time_s, bytes)."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, fr in frames:
            sec = int(ts); usec = int(round((ts - sec) * 1e6))
            if usec == 1_000_000:
                sec, usec = sec + 1, 0
            fh.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)
