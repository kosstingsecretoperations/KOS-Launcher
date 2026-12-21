"""Minimal KillerSource UDP game server (Source-fork NetChan + Signon handshake).

Reconstructed from D:\\KillerSource\\bin\\core.dll:
  - Protocol version : 0x0164c942 (23382338)
  - NETMSG_TYPE_BITS : 5
  - Connectionless   : 'r' (A2S_GETCHALLENGE) -> 'B' (S2C_CHALLENGE)
                       'j' (C2S_CONNECT)      -> 'A' (S2C_CONNECTION)
  - NetChan header   : seq (i32), ack (i32), flags (u8), crc16 (u16), rel_state (u8)
"""

import asyncio
import json
import os
import struct
import zlib
from typing import Optional, Tuple

import entity_engine

_MAP_CRCS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "map_crcs_2023.json")
try:
    with open(_MAP_CRCS_PATH, "r", encoding="utf-8") as _f:
        MAP_CRCS_2023: dict[str, int] = json.load(_f)
except Exception:
    MAP_CRCS_2023 = {}


def get_map_crc(map_name: str) -> int:
    """Return un-inverted CRC_MapFile value expected by 2023 core.dll LoadMap."""
    return MAP_CRCS_2023.get((map_name or "").strip().lower(), 0)

PROTOCOL_VERSION = 0x0164C942
NETMSG_TYPE_BITS = 5

# Message IDs verified from core.dll vtables
NET_TICK = 3
NET_STRINGCMD = 4
NET_SETCONVAR = 5
NET_SIGNONSTATE = 6

SVC_PRINT = 7
SVC_SERVERINFO = 8
SVC_SENDTABLE = 9
SVC_CLASSINFO = 10
SVC_SETPAUSE = 11
SVC_CREATESTRINGTABLE = 12
SVC_UPDATESTRINGTABLE = 13
SVC_VOICEINIT = 14
SVC_VOICEDATA = 15
SVC_SOUNDS = 17
SVC_SETVIEW = 18
SVC_FIXANGLE = 19
SVC_CROSSHAIRANGLE = 20
SVC_BSPDECAL = 21
SVC_USERMESSAGE = 23
SVC_ENTITYMESSAGE = 24
SVC_GAMEEVENT = 25
SVC_PACKETENTITIES = 26
SVC_TEMPENTITIES = 27
SVC_PREFETCH = 28
SVC_MENU = 29
SVC_GAMEEVENTLIST = 30
SVC_GETCVARVALUE = 31

CLC_CLIENTINFO = 8
CLC_MOVE = 9
CLC_VOICEDATA = 10
CLC_BASELINEACK = 11
CLC_LISTENVENTS = 12
CLC_RESPONDCVARVALUE = 13
CLC_FILECRCCHECK = 14

SIGNONSTATE_NONE = 0
SIGNONSTATE_CHALLENGE = 1
SIGNONSTATE_CONNECTED = 2
SIGNONSTATE_NEW = 3
SIGNONSTATE_PRESPAWN = 4
SIGNONSTATE_SPAWN = 5
SIGNONSTATE_FULL = 6
SIGNONSTATE_CHANGELEVEL = 7

PACKET_FLAG_RELIABLE = 1 << 0
PACKET_FLAG_COMPRESSED = 1 << 1
PACKET_FLAG_ENCRYPTED = 1 << 2
PACKET_FLAG_TABLES = 1 << 3
PACKET_FLAG_CHOKED = 1 << 4


class BitWriter:
    """Source engine bf_write (LSB-first bit stream)."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.cur_byte = 0
        self.bit_pos = 0  # 0..7 in cur_byte

    def write_bit(self, bit: int) -> None:
        if bit & 1:
            self.cur_byte |= 1 << self.bit_pos
        self.bit_pos += 1
        if self.bit_pos == 8:
            self.buf.append(self.cur_byte)
            self.cur_byte = 0
            self.bit_pos = 0

    def write_ubitlong(self, value: int, num_bits: int) -> None:
        v = value & ((1 << num_bits) - 1)
        for i in range(num_bits):
            self.write_bit((v >> i) & 1)

    def write_sbitlong(self, value: int, num_bits: int) -> None:
        self.write_ubitlong(value, num_bits)

    def write_byte(self, v: int) -> None:
        self.write_ubitlong(v, 8)

    def write_char(self, v: int) -> None:
        self.write_ubitlong(v & 0xFF, 8)

    def write_short(self, v: int) -> None:
        self.write_ubitlong(v & 0xFFFF, 16)

    def write_word(self, v: int) -> None:
        self.write_ubitlong(v & 0xFFFF, 16)

    def write_long(self, v: int) -> None:
        self.write_ubitlong(v & 0xFFFFFFFF, 32)

    def write_float(self, v: float) -> None:
        self.write_long(struct.unpack("<I", struct.pack("<f", v))[0])

    def write_string(self, s: str) -> None:
        for b in s.encode("latin1", errors="replace"):
            self.write_byte(b)
        self.write_byte(0)

    def write_bytes(self, data: bytes) -> None:
        for b in data:
            self.write_byte(b)

    def num_bits(self) -> int:
        return len(self.buf) * 8 + self.bit_pos

    def write_bits_from(self, other: "BitWriter") -> None:
        raw = other.to_bytes()
        total = other.num_bits()
        for i in range(total):
            self.write_bit((raw[i >> 3] >> (i & 7)) & 1)

    def to_bytes(self) -> bytes:
        out = bytearray(self.buf)
        if self.bit_pos > 0:
            out.append(self.cur_byte)
        return bytes(out)


class BitReader:
    """Source engine bf_read (LSB-first bit stream)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.total_bits = len(data) * 8
        self.bit_offset = 0

    def bits_left(self) -> int:
        return self.total_bits - self.bit_offset

    def read_ubitlong(self, num_bits: int) -> int:
        if self.bit_offset + num_bits > self.total_bits:
            raise EOFError("BitReader EOF")
        val = 0
        for i in range(num_bits):
            byte_idx = self.bit_offset >> 3
            bit_idx = self.bit_offset & 7
            bit = (self.data[byte_idx] >> bit_idx) & 1
            val |= bit << i
            self.bit_offset += 1
        return val

    def read_sbitlong(self, num_bits: int) -> int:
        v = self.read_ubitlong(num_bits)
        sign = 1 << (num_bits - 1)
        return (v ^ sign) - sign

    def read_one_bit(self) -> int:
        return self.read_ubitlong(1)

    def read_byte(self) -> int:
        return self.read_ubitlong(8)

    def read_short(self) -> int:
        return self.read_sbitlong(16)

    def read_word(self) -> int:
        return self.read_ubitlong(16)

    def read_long(self) -> int:
        return self.read_sbitlong(32)

    def read_ulong(self) -> int:
        return self.read_ubitlong(32)

    def read_float(self) -> float:
        raw = self.read_ulong()
        return struct.unpack("<f", struct.pack("<I", raw))[0]

    def read_string(self, max_len: int = 1024) -> str:
        out = bytearray()
        for _ in range(max_len):
            b = self.read_byte()
            if b == 0:
                break
            out.append(b)
        return out.decode("latin1", errors="replace")

    def read_bytes(self, n: int) -> bytes:
        return bytes(self.read_byte() for _ in range(n))


def source_crc16(payload_after_crc: bytes) -> int:
    crc = zlib.crc32(payload_after_crc) & 0xFFFFFFFF
    return (crc ^ (crc >> 16)) & 0xFFFF


def wrap_netchan_packet(
    seq: int, ack: int, bw_or_bytes, reliable_state: int = 0, flags: int = 0
) -> bytes:
    """Wrap NetChannel body (after seq, ack, flags, crc16) with pad_bits and checksum."""
    if isinstance(bw_or_bytes, BitWriter):
        bw = bw_or_bytes
        if bw.bit_pos != 0:
            rem = 8 - bw.bit_pos
            if rem >= NETMSG_TYPE_BITS:
                bw.write_ubitlong(0, NETMSG_TYPE_BITS)  # NET_NOP
            pad_bits = (8 - bw.bit_pos) & 7
        else:
            pad_bits = 0
        payload_bits = bw.to_bytes()
    else:
        pad_bits = 0
        payload_bits = bytes(bw_or_bytes)

    flags_with_pad = (flags & 0x1F) | ((pad_bits & 0x07) << 5)
    after_crc = bytes([reliable_state & 0xFF]) + payload_bits
    crc16 = source_crc16(after_crc)
    header = struct.pack("<iiBH", seq, ack, flags_with_pad, crc16)
    return header + after_crc


def lzss_uncompress(data: bytes) -> bytes:
    """Decompress Source CLZSS stream (after 4-byte -3 header: 'LZSS' + u32 actualSize + body)."""
    if len(data) < 8 or data[:4] != b"LZSS":
        raise ValueError("Not an LZSS payload")
    actual_size = struct.unpack_from("<I", data, 4)[0]
    src = data[8:]
    out = bytearray()
    i = 0
    cmd_byte = 0
    get_cmd_bit = 0
    while len(out) < actual_size and i < len(src):
        if get_cmd_bit == 0:
            cmd_byte = src[i]
            i += 1
        get_cmd_bit = (get_cmd_bit + 1) & 7
        if cmd_byte & 1:
            if i + 1 >= len(src):
                break
            a = src[i]
            b = src[i + 1]
            i += 2
            pos = ((a << 4) | (b >> 4)) + 1
            count = (b & 0x0F) + 1
            if count == 1:
                break
            for _ in range(count):
                out.append(out[-pos] if pos <= len(out) else 0)
        else:
            out.append(src[i])
            i += 1
        cmd_byte >>= 1
    return bytes(out[:actual_size])


def build_net_tick(tick: int = 0, host_frametime: float = 0.0, host_frametime_std: float = 0.0) -> BitWriter:
    bw = BitWriter()
    bw.write_ubitlong(NET_TICK, NETMSG_TYPE_BITS)
    bw.write_long(tick)
    # Source NET_Tick writes host_frametime and std dev? Let's keep WriteToBuffer minimal; check if 16-bit or not in test
    bw.write_word(int(host_frametime * 100000.0) & 0xFFFF)
    bw.write_word(int(host_frametime_std * 100000.0) & 0xFFFF)
    return bw


def append_net_signon_state(bw: BitWriter, state: int, spawn_count: int = 1) -> None:
    bw.write_ubitlong(NET_SIGNONSTATE, NETMSG_TYPE_BITS)
    bw.write_byte(state)
    bw.write_long(spawn_count)


def append_svc_server_info(
    bw: BitWriter,
    map_name: str = "tdm_practice",
    game_dir: str = "",
    sky_name: str = "sky_urb01",
    host_name: str = "KillerSource Local",
    player_slot: int = 0,
    max_clients: int = 16,
    server_count: int = 1,
    map_crc: int = 0,
    client_crc: int = 0xFFFFFFFF,
    max_classes: int = 256,
    tick_interval: float = 1.0 / 66.0,
) -> None:
    """Exact bit layout verified from SVC_ServerInfo::WriteToBuffer @ 0x1007af70 & ReadFromBuffer @ 0x10077d50 in core.dll."""
    bw.write_ubitlong(SVC_SERVERINFO, NETMSG_TYPE_BITS)
    bw.write_long(PROTOCOL_VERSION)
    bw.write_long(server_count)
    bw.write_bit(0)  # m_bIsDedicated
    bw.write_bit(0)  # m_bIsHLTV
    bw.write_long(client_crc)   # [edi+0x20] -> [0x103c9ca8] (-1 skips game.dll CRC check)
    bw.write_word(max_classes)  # [edi+0x28] -> must be 1..512 in CBaseClientState::ProcessServerInfo
    bw.write_long(map_crc)      # [edi+0x1c] -> [0x103c9ca4] checked against CRC_MapFile in LoadMap
    bw.write_byte(player_slot)  # [edi+0x2c] -> m_nPlayerSlot (WriteToBuffer @ 0x1007b051)
    bw.write_byte(max_clients)  # [edi+0x24] -> m_nMaxClients (1..255 @ 0x100b58a9)
    bw.write_float(tick_interval)
    bw.write_char(ord("w"))
    bw.write_string(game_dir)
    bw.write_string(map_name)
    bw.write_string(sky_name)
    bw.write_string(host_name)


def append_svc_class_info(bw: BitWriter, num_classes: int = 0, create_on_client: int = 1) -> None:
    """Exact bit layout verified from SVC_ClassInfo::WriteToBuffer @ 0x1007e000 in core.dll."""
    bw.write_ubitlong(SVC_CLASSINFO, NETMSG_TYPE_BITS)
    bw.write_short(num_classes)
    bw.write_bit(1 if create_on_client else 0)


def append_svc_print(bw: BitWriter, text: str) -> None:
    bw.write_ubitlong(SVC_PRINT, NETMSG_TYPE_BITS)
    bw.write_string(text)


def append_net_tick(
    bw: BitWriter, tick: int = 1, host_frametime: float = 0.0, host_frametime_std: float = 0.0
) -> None:
    """Verified from NET_Tick::WriteToBuffer @ 0x100792a0 in core.dll."""
    bw.write_ubitlong(NET_TICK, NETMSG_TYPE_BITS)
    bw.write_long(tick)
    bw.write_ubitlong(min(0xFFFF, max(0, int(host_frametime * 100000.0))), 16)
    bw.write_ubitlong(min(0xFFFF, max(0, int(host_frametime_std * 100000.0))), 16)


def append_svc_set_view(bw: BitWriter, entity_index: int = 1) -> None:
    """Verified from SVC_SetView::WriteToBuffer @ 0x10078cb0 in core.dll."""
    bw.write_ubitlong(SVC_SETVIEW, NETMSG_TYPE_BITS)
    bw.write_ubitlong(entity_index, 11)


def append_svc_packet_entities(
    bw: BitWriter,
    max_entries: int = 64,
    is_delta: int = 0,
    delta_from: int = 0,
    baseline: int = 0,
    updated_entries: int = 0,
    data_bw: Optional[BitWriter] = None,
    update_baseline: int = 0,
) -> None:
    """Verified from SVC_PacketEntities::WriteToBuffer @ 0x1007d140 in core.dll."""
    nbits = data_bw.num_bits() if data_bw is not None else 0
    bw.write_ubitlong(SVC_PACKETENTITIES, NETMSG_TYPE_BITS)
    bw.write_ubitlong(max_entries, 11)
    bw.write_bit(1 if is_delta else 0)
    if is_delta:
        bw.write_long(delta_from)
    bw.write_bit(1 if baseline else 0)
    bw.write_ubitlong(updated_entries, 11)
    bw.write_ubitlong(nbits, 20)
    bw.write_bit(1 if update_baseline else 0)
    if data_bw is not None and nbits > 0:
        bw.write_bits_from(data_bw)


def q_log2(val: int) -> int:
    """Exact match for core.dll Q_log2 @ 0x101e8970 (e.g. q_log2(1024) == 10)."""
    ans = 0
    v = val >> 1
    while v > 0:
        ans += 1
        v >>= 1
    return ans


def build_player_info(name: str = "LocalPlayer", user_id: int = 1) -> bytes:
    """Exact 0x84-byte (132B) player_info_t verified in core.dll @ 0x100baed0 & 0x100b9f56."""
    buf = bytearray(0x84)
    enc = name.encode("utf-8", errors="ignore")[:31]
    buf[0 : len(enc)] = enc
    struct.pack_into("<i", buf, 0x20, user_id)  # +0x20: userID
    guid = b"STEAM_0:0:1"
    buf[0x24 : 0x24 + len(guid)] = guid
    struct.pack_into("<I", buf, 0x48, 1)  # +0x48: friendsID
    buf[0x4C : 0x4C + len(enc)] = enc  # +0x4c: friendsName
    buf[0x6C] = 0  # +0x6c: fakeplayer
    buf[0x6D] = 0  # +0x6d: ishltv
    return bytes(buf)


def append_svc_create_string_table(
    bw: BitWriter,
    name: str,
    max_entries: int,
    entries: Optional[list] = None,
    user_data_fixed_size: int = 0,
    user_data_size: int = 0,
    user_data_size_bits: int = 0,
) -> None:
    """Exact bit layout verified from SVC_CreateStringTable::WriteToBuffer @ 0x1007bce0 & ParseUpdate @ 0x10080d90."""
    entries = entries or []
    entry_bw = BitWriter()
    for item in entries:
        if isinstance(item, tuple):
            entry_str, user_data = item
        else:
            entry_str, user_data = str(item), None
        entry_bw.write_bit(1)  # bIncrement -> lastEntry + 1 (0, 1, ...)
        entry_bw.write_bit(1)  # bHasString
        entry_bw.write_bit(0)  # bSubstring = 0 -> full null-terminated string
        entry_bw.write_string(entry_str)
        if user_data is not None:
            entry_bw.write_bit(1)
            if user_data_fixed_size:
                val = int.from_bytes(user_data, "little") if isinstance(user_data, (bytes, bytearray)) else int(user_data)
                entry_bw.write_ubitlong(val, user_data_size_bits)
            else:
                raw_ud = bytes(user_data)
                entry_bw.write_ubitlong(len(raw_ud), 14)
                entry_bw.write_bytes(raw_ud)
        else:
            entry_bw.write_bit(0)

    payload_bits = entry_bw.num_bits()
    bw.write_ubitlong(SVC_CREATESTRINGTABLE, NETMSG_TYPE_BITS)
    bw.write_string(name)
    bw.write_word(max_entries)
    bw.write_ubitlong(len(entries), q_log2(max_entries) + 1)
    bw.write_ubitlong(payload_bits, 20)
    bw.write_bit(1 if user_data_fixed_size else 0)
    if user_data_fixed_size:
        bw.write_ubitlong(user_data_size, 12)
        bw.write_ubitlong(user_data_size_bits, 4)
    if payload_bits > 0:
        bw.write_bits_from(entry_bw)


class ClientSession:
    def __init__(self, addr: Tuple[str, int]) -> None:
        self.addr = addr
        self.challenge = 0x12345678
        self.out_seq = 1
        self.in_seq = 0
        self.in_reliable_state = 0
        self.signon_stage = 0
        self.sent_server_info = False
        self.player_name = "LocalPlayer"
        self.server_tick = 1
        self.last_entity_tick = 0
        self.sent_frame_ticks: dict[int, int] = {}
        self.move_count = 0
        self.frag_bufs = [bytearray(), bytearray()]
        self.frag_expected = [0, 0]
        self.frag_comp = [False, False]
        self.world: Optional["entity_engine.PlayerWorldState"] = None


# Replicated movement cvars so the client's prediction matches entity_engine's server simulation.
MOVEMENT_CVARS = [
    ("sv_gravity", "800"),
    ("sv_friction", "4.8"),
    ("sv_stopspeed", "75"),
    ("sv_accelerate", "5.6"),
    ("sv_airaccelerate", "10"),
    ("sv_maxspeed", "320"),
    ("sv_stepsize", "18"),
    ("sv_cheats", "0"),
]

MAX_PACKET_PAYLOAD_BITS = 1100 * 8


class KillerSourceUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, map_getter=None) -> None:
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.clients: dict[Tuple[str, int], ClientSession] = {}
        self.map_getter = map_getter or (lambda: "tdm_practice")

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sockname = transport.get_extra_info("sockname")
        print(f"[UDP] KillerSource game server listening on udp://{sockname[0]}:{sockname[1]}")

    def send_raw(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self.transport is not None:
            self.transport.sendto(data, addr)

    def send_netchan(self, sess: ClientSession, bw: BitWriter, label: str = "") -> None:
        pkt = wrap_netchan_packet(
            sess.out_seq, sess.in_seq, bw, reliable_state=sess.in_reliable_state, flags=0
        )
        print(
            f"[UDP -->] {sess.addr} seq={sess.out_seq} ack={sess.in_seq} "
            f"rel=0x{sess.in_reliable_state:02x} len={len(pkt)} ({label})"
        )
        sess.out_seq += 1
        self.send_raw(pkt, sess.addr)

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if len(data) < 5:
            print(f"[UDP <--] short packet {len(data)}B from {addr}: {data.hex()}")
            return

        sess = self.clients.get(addr)
        if sess is None:
            sess = ClientSession(addr)
            self.clients[addr] = sess

        magic = struct.unpack_from("<i", data, 0)[0]
        if magic == -1:
            self._handle_connectionless(sess, data[4:])
            return
        if magic == -2:
            print(f"[UDP <--] split packet from {addr}, len={len(data)}")
            return
        if magic == -3:
            try:
                decompressed = lzss_uncompress(data[4:])
                print(f"[UDP <--] LZSS {len(data)}B -> {len(decompressed)}B")
                data = decompressed
            except Exception as exc:
                print(f"[UDP !] LZSS uncompress failed: {exc} hex={data[:32].hex()}")
                return

        self._handle_netchan(sess, data)

    def _handle_connectionless(self, sess: ClientSession, body: bytes) -> None:
        opcode = chr(body[0]) if body else "?"
        print(f"[UDP <--] connless '{opcode}' (0x{body[0]:02x}) len={len(body)+4} from {sess.addr}")

        if opcode == "r":  # KillerSource A2S_GETCHALLENGE
            # Reply 'B' (S2C_CHALLENGE): challenge(i32), authProtocol=3(i32), certLen=1(i16), b'\x00', steamID=0(u64)
            bw = BitWriter()
            bw.write_long(-1)
            bw.write_byte(ord("B"))
            bw.write_long(sess.challenge)
            bw.write_long(3)
            bw.write_short(1)
            bw.write_byte(0)
            bw.write_long(0)
            bw.write_long(0)
            pkt = bw.to_bytes()
            print(f"[UDP -->] S2C_CHALLENGE ('B') challenge=0x{sess.challenge:08x} ({len(pkt)}B)")
            self.send_raw(pkt, sess.addr)
            return

        if opcode == "j":  # KillerSource C2S_CONNECT
            try:
                br = BitReader(body[1:])
                proto = br.read_ulong()
                auth_proto = br.read_ulong()
                chal = br.read_ulong()
                pname = br.read_string()
                pw = br.read_string()
                sess.player_name = pname or "LocalPlayer"
                print(
                    f"[UDP <--] C2S_CONNECT proto=0x{proto:08x} auth={auth_proto} "
                    f"chal=0x{chal:08x} name={pname!r} pw={pw!r} rem_bits={br.bits_left()}"
                )
            except Exception as exc:
                print(f"[UDP !] C2S_CONNECT parse partial ({exc}), raw={body[:64].hex()}")

            # Reset netchan counters and send 'A' (S2C_CONNECTION)
            sess.out_seq = 1
            sess.in_seq = 0
            sess.in_reliable_state = 0
            sess.sent_server_info = False
            sess.signon_stage = SIGNONSTATE_CONNECTED
            sess.server_tick = 1
            sess.last_entity_tick = 0
            sess.move_count = 0
            sess.frag_bufs = [bytearray(), bytearray()]
            sess.frag_expected = [0, 0]
            sess.frag_comp = [False, False]
            pkt = b"\xff\xff\xff\xffA00000000000000\x00"
            print(f"[UDP -->] S2C_CONNECTION ('A') to {sess.addr}")
            self.send_raw(pkt, sess.addr)
            return

        print(f"[UDP <--] unhandled connless '{opcode}': {body[:64]!r}")

    def _parse_net_messages(self, br: BitReader, sess: Optional[ClientSession] = None) -> Optional[int]:
        """Parse 5-bit NET/CLC messages from a BitReader; return last SIGNONSTATE seen."""
        signon_seen: Optional[int] = None
        while br.bits_left() >= NETMSG_TYPE_BITS:
            msg_type = br.read_ubitlong(NETMSG_TYPE_BITS)
            if msg_type == 0:  # net_NOP
                continue
            if msg_type == 1:  # net_Disconnect
                reason = br.read_string()
                print(f"[UDP <--] net_Disconnect: {reason!r}")
                break
            if msg_type == NET_TICK:
                tick = br.read_long()
                _ = br.read_word()
                _ = br.read_word()
                if sess is None or sess.move_count <= 3 or sess.move_count % 100 == 0:
                    print(f"[UDP <--] NET_Tick tick={tick}")
            elif msg_type == NET_STRINGCMD:
                cmd = br.read_string()
                print(f"[UDP <--] NET_StringCmd: {cmd!r}")
            elif msg_type == NET_SETCONVAR:
                cnt = br.read_byte()
                cvars = {}
                for _ in range(cnt):
                    k = br.read_string()
                    v = br.read_string()
                    cvars[k] = v
                print(f"[UDP <--] NET_SetConVar ({cnt}): {cvars}")
            elif msg_type == NET_SIGNONSTATE:
                st = br.read_byte()
                sc = br.read_long()
                signon_seen = st
                print(f"[UDP <--] NET_SignonState state={st} spawnCount={sc}")
            elif msg_type == CLC_CLIENTINFO:
                srv_cnt = br.read_ulong()
                send_crc = br.read_ulong()
                is_hltv = br.read_one_bit()
                friends_id = br.read_ulong()
                friends_name = br.read_string()
                for _ in range(4):
                    if br.read_one_bit():
                        _ = br.read_ulong()
                print(
                    f"[UDP <--] CLC_ClientInfo srvCnt={srv_cnt} sendCRC=0x{send_crc:08x} "
                    f"hltv={is_hltv} friends={friends_name!r}"
                )
            elif msg_type == CLC_MOVE:
                n_new = br.read_ubitlong(4)
                n_bak = br.read_ubitlong(3)
                nbits = br.read_word()
                end_bit = br.bit_offset + nbits
                if sess is not None and sess.world is not None:
                    try:
                        sub = BitReader(br.data)
                        sub.total_bits = end_bit
                        sub.bit_offset = br.bit_offset - 23  # rewind to n_new for decode_clc_move
                        n_new2, _nb, cmds = entity_engine.decode_clc_move(sub)
                        sess.world.process_usercmds(n_new2, cmds)
                    except Exception as exc:
                        print(f"[UDP !] UserCmd decode error: {exc}")
                br.bit_offset = end_bit
                if sess is not None:
                    sess.move_count += 1
            elif msg_type == CLC_BASELINEACK:
                tick = br.read_long()
                num = br.read_ubitlong(1)
                if sess is not None:
                    sess.last_entity_tick = tick
                print(f"[UDP <--] CLC_BaselineAck tick={tick} num={num}")
            elif msg_type == CLC_LISTENVENTS:
                for _ in range(16):
                    _ = br.read_ulong()
                print("[UDP <--] CLC_ListenEvents (512b)")
            else:
                print(f"[UDP <--] net/clc msg_type={msg_type} rem_bits={br.bits_left()}")
                break
        return signon_seen

    def _decode_reliable_subchannels(self, sess: ClientSession, br: BitReader) -> Optional[int]:
        """Parse CNetChan reliable subchannel framing (verified @ 0x1006f8f6 / 0x1006d470)."""
        signon_seen: Optional[int] = None
        subchan_idx = br.read_ubitlong(3)
        sess.in_reliable_state ^= 1 << subchan_idx
        for stream in range(2):
            if br.bits_left() < 1:
                break
            if not br.read_one_bit():
                continue
            is_frag = br.read_one_bit()
            if not is_frag:
                is_comp = br.read_one_bit()
                if is_comp:
                    _ = br.read_ubitlong(26)
                nbytes = br.read_ubitlong(17)
                sub_bytes = bytes(br.read_byte() for _ in range(nbytes))
                if is_comp and sub_bytes[:4] == b"LZSS":
                    sub_bytes = lzss_uncompress(sub_bytes)
                st = self._parse_net_messages(BitReader(sub_bytes), sess)
                if st is not None:
                    signon_seen = st
            else:
                start_frag = br.read_ubitlong(18)
                num_frags = br.read_ubitlong(3)
                if start_frag == 0:
                    is_file = br.read_one_bit()
                    if is_file:
                        _ = br.read_ulong()
                        _ = br.read_string()
                    is_comp = bool(br.read_one_bit())
                    if is_comp:
                        _ = br.read_ubitlong(26)
                    total_bytes = br.read_ubitlong(26)
                    sess.frag_bufs[stream] = bytearray()
                    sess.frag_expected[stream] = total_bytes
                    sess.frag_comp[stream] = is_comp
                total_exp = sess.frag_expected[stream]
                total_frags = (total_exp + 255) >> 8
                if start_frag + num_frags == total_frags:
                    rem = total_exp & 0xFF
                    chunk_len = (num_frags << 8) - ((256 - rem) if rem else 0)
                else:
                    chunk_len = num_frags << 8
                chunk = bytes(br.read_byte() for _ in range(max(0, chunk_len)))
                sess.frag_bufs[stream].extend(chunk)
                if total_exp > 0 and len(sess.frag_bufs[stream]) >= total_exp:
                    sub_bytes = bytes(sess.frag_bufs[stream][:total_exp])
                    sess.frag_bufs[stream].clear()
                    sess.frag_expected[stream] = 0
                    if sess.frag_comp[stream] and sub_bytes[:4] == b"LZSS":
                        sub_bytes = lzss_uncompress(sub_bytes)
                    st = self._parse_net_messages(BitReader(sub_bytes), sess)
                    if st is not None:
                        signon_seen = st
        return signon_seen

    def _handle_netchan(self, sess: ClientSession, data: bytes) -> None:
        if len(data) < 12:
            print(f"[UDP <--] netchan too short ({len(data)}B): {data.hex()}")
            return
        seq, ack, flags, crc16 = struct.unpack_from("<iiBH", data, 0)
        rel_state = data[11]
        expected_crc = source_crc16(data[11:])
        sess.in_seq = seq
        if ack in sess.sent_frame_ticks:
            acked_tick = sess.sent_frame_ticks[ack]
            if acked_tick > sess.last_entity_tick:
                sess.last_entity_tick = acked_tick
            for k in [k for k in sess.sent_frame_ticks if k < ack - 64]:
                del sess.sent_frame_ticks[k]
        pos = 12
        choked = 0
        if flags & PACKET_FLAG_CHOKED and len(data) > pos:
            choked = data[pos]
            pos += 1
        pad_bits = (flags >> 5) & 7
        is_keepalive = (
            (flags & 0x1F) == 0 and data[pos:] == b"\x00\x00\x00\xc0"
        )
        if not is_keepalive and (sess.signon_stage < SIGNONSTATE_FULL or seq <= 10 or seq % 100 == 0):
            print(
                f"[UDP <--] netchan seq={seq} ack={ack} flags=0x{flags:02x} "
                f"crc=0x{crc16:04x}/exp=0x{expected_crc:04x} rel=0x{rel_state:02x} choked={choked} "
                f"pad={pad_bits} body={len(data)-pos}B hex={data[pos:pos+48].hex()}"
            )
        elif is_keepalive and (seq <= 5 or seq % 50 == 0):
            print(
                f"[UDP <--] keepalive seq={seq} ack={ack} rel=0x{rel_state:02x}"
            )

        prev_moves = sess.move_count
        signon_seen: Optional[int] = None
        if not (flags & PACKET_FLAG_COMPRESSED):
            try:
                br = BitReader(data[pos:])
                if pad_bits:
                    br.total_bits = max(0, br.total_bits - pad_bits)
                if flags & PACKET_FLAG_RELIABLE:
                    st_rel = self._decode_reliable_subchannels(sess, br)
                    if st_rel is not None:
                        signon_seen = st_rel
                st_unrel = self._parse_net_messages(br, sess)
                if st_unrel is not None:
                    signon_seen = st_unrel
            except EOFError:
                pass
            except Exception as exc:
                print(f"[UDP !] netmsg decode error: {exc}")

        if not sess.sent_server_info:
            sess.sent_server_info = True
            sess.signon_stage = SIGNONSTATE_NEW
            self._send_initial_server_info(sess)
            return

        if signon_seen is not None:
            if signon_seen == SIGNONSTATE_NEW and sess.signon_stage < SIGNONSTATE_PRESPAWN:
                sess.signon_stage = SIGNONSTATE_PRESPAWN
                sess.server_tick += 1
                bw = BitWriter()
                append_net_tick(bw, tick=sess.server_tick)
                append_net_signon_state(bw, SIGNONSTATE_PRESPAWN, spawn_count=1)
                self.send_netchan(sess, bw, "NET_Tick+NET_SignonState(PRESPAWN=4)")
                return
            if signon_seen == SIGNONSTATE_PRESPAWN and sess.signon_stage < SIGNONSTATE_SPAWN:
                sess.signon_stage = SIGNONSTATE_SPAWN
                sess.server_tick += 1
                bw = BitWriter()
                append_net_tick(bw, tick=sess.server_tick)
                append_svc_set_view(bw, entity_index=1)
                append_net_signon_state(bw, SIGNONSTATE_SPAWN, spawn_count=1)
                self.send_netchan(sess, bw, "NET_Tick+SetView(1)+NET_SignonState(SPAWN=5)")
                return
            if signon_seen == SIGNONSTATE_SPAWN and sess.signon_stage < SIGNONSTATE_FULL:
                # CBaseClientState::ProcessPacketEntities @ 0x100b4879 transitions SPAWN(5) -> FULL(6)
                # upon receiving a full (is_delta=0) SVC_PacketEntities snapshot!
                sess.signon_stage = SIGNONSTATE_FULL
                sess.server_tick += 1
                bw = BitWriter()
                append_net_tick(bw, tick=sess.server_tick)
                append_svc_set_view(bw, entity_index=1)
                n_ents, ent_bw = (0, None)
                if sess.world is not None:
                    n_ents, ent_bw = sess.world.build_full_snapshot(BitWriter)
                append_svc_packet_entities(
                    bw,
                    max_entries=64,
                    is_delta=0,
                    baseline=0,
                    updated_entries=n_ents,
                    data_bw=ent_bw,
                    update_baseline=0,
                )
                sess.sent_frame_ticks[sess.out_seq] = sess.server_tick
                self.send_netchan(
                    sess, bw, f"NET_Tick+SetView(1)+SVC_PacketEntities(FULL, {n_ents} ents -> FULL=6)"
                )
                return
            if signon_seen >= SIGNONSTATE_FULL:
                sess.signon_stage = SIGNONSTATE_FULL

        # Every CLC_Move: advance tick and send the simulated player/viewmodel state as a delta snapshot
        if sess.signon_stage >= SIGNONSTATE_FULL and sess.move_count > prev_moves:
            sess.server_tick += 1
            bw = BitWriter()
            append_net_tick(bw, tick=sess.server_tick)
            if sess.last_entity_tick > 0:
                n_ents, ent_bw = (0, None)
                if sess.world is not None:
                    n_ents, ent_bw = sess.world.build_delta_update(BitWriter)
                append_svc_packet_entities(
                    bw,
                    max_entries=64,
                    is_delta=1,
                    delta_from=sess.last_entity_tick,
                    baseline=0,
                    updated_entries=n_ents,
                    data_bw=ent_bw,
                    update_baseline=0,
                )
                sess.sent_frame_ticks[sess.out_seq] = sess.server_tick
            pkt = wrap_netchan_packet(
                sess.out_seq, sess.in_seq, bw, reliable_state=sess.in_reliable_state, flags=0
            )
            if sess.move_count <= 4 or sess.move_count % 200 == 0:
                pos = sess.world.pos if sess.world is not None else (0, 0, 0)
                print(
                    f"[UDP -->] {sess.addr} seq={sess.out_seq} ack={sess.in_seq} "
                    f"tick={sess.server_tick} pos=({pos[0]:.0f},{pos[1]:.0f},{pos[2]:.0f}) (delta snapshot)"
                )
            sess.out_seq += 1
            self.send_raw(pkt, sess.addr)

    def _send_initial_server_info(self, sess: ClientSession) -> None:
        map_name = self.map_getter() or "tdm_practice"
        map_crc = get_map_crc(map_name)
        try:
            sess.world = entity_engine.PlayerWorldState(map_name, sess.player_name)
        except Exception as exc:
            print(f"[UDP !] PlayerWorldState init failed: {exc}")
            sess.world = None
        world = sess.world
        if world is not None and not world.weapons:
            # Walang weapons_2023.json (o walang tugmang baril), kaya hindi makakagawa ng player entity.
            # Tatakbo sa basic mode (walang entity) sa halip na mag-crash pagdating sa SPAWN.
            print("[UDP !] BABALA: walang baril sa weapons_2023.json -> basic mode (walang player entity)")
            sess.world = None
            world = None
        num_classes = len(world.schema.server_classes) if world else 1
      
        sky_name = getattr(world, "sky_name", None) or "sky_day01_01"
        cvar_list = list(MOVEMENT_CVARS) + [("sv_skyname", sky_name)]

        msgs = []
        # 0. Replicated movement cvars (keeps client prediction in sync with server physics)
        cv = BitWriter()
        cv.write_ubitlong(NET_SETCONVAR, NETMSG_TYPE_BITS)
        cv.write_byte(len(cvar_list))
        for k, v in cvar_list:
            cv.write_string(k)
            cv.write_string(v)
        msgs.append(cv)

        # 1. ServerInfo: max_classes MUST equal the ClassInfo count, since
        #    m_nServerClassBits = Q_log2(max_classes)+1 (0x100b58a0) is used by ReadEnterPVS (0x100e2110).
        si = BitWriter()
        append_svc_server_info(
            si,
            map_name=map_name,
            game_dir="",
            sky_name=sky_name,
            host_name="KillerSource Local",
            player_slot=0,
            max_clients=16,
            server_count=1,
            map_crc=map_crc,
            client_crc=0xFFFFFFFF,
            max_classes=num_classes,
            tick_interval=entity_engine.PlayerWorldState.TICK_INTERVAL,
        )
        msgs.append(si)

        # 2. SendTables + ClassInfo(create_on_client=0). CBaseClientState::ProcessClassInfo (0x100b5ba0)
        #    rejects create_on_client=1 ("Can't create class tables.") since there is no server.dll.
        if world is not None:
            msgs.extend(world.schema.build_send_table_msgs(BitWriter, SVC_SENDTABLE))
            ci = BitWriter()
            world.schema.write_class_info(ci, SVC_CLASSINFO)
            msgs.append(ci)
        else:
            ci = BitWriter()
            append_svc_class_info(ci, num_classes=0, create_on_client=1)
            msgs.append(ci)

        def table(name: str, max_entries: int, **kw) -> None:
            tb = BitWriter()
            append_svc_create_string_table(tb, name, max_entries, **kw)
            msgs.append(tb)

        precache_kw = dict(user_data_fixed_size=1, user_data_size=1, user_data_size_bits=2)
        model_entries = [("", 0), (f"maps/{map_name}.bsp", 3)]
        if world is not None:
            model_entries += [(m, 2) for m in world.models[2:]]

        # 3. All 9 core.dll string tables (exact layout from CGameServer::CreateEngineStringTables @ 0x10159190)
        table(":downloadables", 8192)
        table("modelprecache", 1024, entries=model_entries, **precache_kw)
        table("genericprecache", 512, entries=[("", 0)], **precache_kw)
        table("soundprecache", 8192, entries=[("", 0)], **precache_kw)
        table("decalprecache", 512, entries=[("", 0)], **precache_kw)
        # GetClassBaseline (0x100b3b70) Host_Errors unless every class id has an instance baseline
        table("instancebaseline", 1024, entries=(world.schema.baseline_entries() if world else []))
        # R_AnimateLight @ 0x101089e0 loops style=0..63 unconditionally calling GetStringUserData(style, &len)
        table("lightstyles", 64, entries=[str(i) for i in range(64)])
        # CClientState @ 0x100b9f35 / 0x100baed0 indexes 0..max_clients-1 unconditionally in userinfo
        table(
            "userinfo",
            256,
            entries=[("0", build_player_info(sess.player_name, user_id=1))] + [str(i) for i in range(1, 16)],
        )
        table("server_query_info", 4, entries=[("QueryPort", struct.pack("<I", 27015))])
        # All 7 game.dll string tables (verified @ 0x10089217 & 0x100bfcc0)
        table("VguiScreen", 256)
        table("Materials", 1024)
        table("EffectDispatch", 1024)
        table("InfoPanel", 128)
        table("Scenes", 4096)
        table("ParticleEffectNames", 1024)
        table("GameRulesCreation", 4, entries=[("classname", b"CCSGameRules\x00")])

        sig = BitWriter()
        append_net_signon_state(sig, SIGNONSTATE_NEW, spawn_count=1)
        msgs.append(sig)

        # Pack whole messages into <=1100-byte datagrams (processed strictly in order by the client)
        packets = [BitWriter()]
        for m in msgs:
            if packets[-1].num_bits() and packets[-1].num_bits() + m.num_bits() > MAX_PACKET_PAYLOAD_BITS:
                packets.append(BitWriter())
            packets[-1].write_bits_from(m)
        for i, pbw in enumerate(packets):
            self.send_netchan(
                sess,
                pbw,
                f"signon {i + 1}/{len(packets)} (map={map_name}, crc=0x{map_crc:08x}, classes={num_classes})",
            )


async def start_udp_server(
    host: str = "127.0.0.2", port: int = 27015, map_getter=None
) -> asyncio.DatagramTransport:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: KillerSourceUDPProtocol(map_getter=map_getter),
        local_addr=(host, port),
    )
    return transport


if __name__ == "__main__":
    async def _standalone() -> None:
        t = await start_udp_server()
        try:
            await asyncio.Future()
        finally:
            t.close()

    asyncio.run(_standalone())
