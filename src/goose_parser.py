from dataclasses import dataclass, field
from typing import Any
import struct
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Packet
from pathlib import Path
from scapy.utils import rdpcap

ETHERTYPE_GOOSE = 0x88B8
ETHERTYPE_VLAN = 0x8100
TAG_GOOSE_PDU = 0x61
TAG_GOCB_REF = 0x80
TAG_TAL_MS = 0x81
TAG_DAT_SET = 0x82
TAG_GO_ID = 0x83
TAG_TIMESTAMP = 0x84
TAG_ST_NUM = 0x85
TAG_SQ_NUM = 0x86
TAG_SIMULATION = 0x87
TAG_CONF_REV = 0x88
TAG_NDS_COM = 0x89
TAG_NUM_DAT_SET_ENTRIES = 0x8A
TAG_ALL_DATA = 0xAB


ALL_DATA_TAGS = {
    0x83: "Boolean",
    0x84: "Bitstring",
    0x85: "Integer",
    0x86: "Unsigned",
    0x87: "FloatingPoint",
    0x8A: "VisibleString",
}

@dataclass
class GooseFrame:
    """Decoded IEC 61850 GOOSE Layer-2 frame and APDU fields."""
    src_mac: str
    dst_mac: str
    vlan_id: int | None
    appid: int
    length: int
    gocb_ref: str
    tal_ms: int
    dat_set: str
    go_id: str | None
    timestamp: bytes
    st_num: int
    sq_num: int
    simulation: bool
    conf_rev: int
    nds_com: bool
    num_dat_set_entries: int
    all_data: list[Any] = field(default_factory=list)

def read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset < 0 or offset >= len(data):
        raise ValueError("Offset is outside the data")
    if offset + 1 >= len(data):
        raise ValueError("Missing BER length byte")

    tag = data[offset]
    length_byte = data[offset + 1]

    if length_byte < 0x80:
        value_length = length_byte
        value_offset = offset + 2
    else:
        num_len_bytes = length_byte & 0x7F
        if num_len_bytes == 0:
            raise ValueError("Indefinite BER length is not supported")

        length_start = offset + 2
        length_end = length_start + num_len_bytes
        if length_end > len(data):
            raise ValueError("Truncated BER length")

        value_length = int.from_bytes(data[length_start:length_end], byteorder="big")
        value_offset = length_end

    next_offset = value_offset + value_length
    if next_offset > len(data):
        raise ValueError("Truncated BER value")

    value = data[value_offset:next_offset]
    return tag, value, next_offset


def _extract_goose_payload(packet: Packet) -> tuple[str, str, int | None, int, int, bytes]:
    
    if not packet.haslayer(Ether):
        raise ValueError("Ethernet layer not found")

    src_mac = packet[Ether].src
    dst_mac = packet[Ether].dst

    if packet.haslayer(Dot1Q):
        vlan_id = packet[Dot1Q].vlan
        next_protocol = packet[Dot1Q].type
        next_bytes = bytes(packet[Dot1Q].payload)
    else:
        vlan_id = None
        next_protocol = packet[Ether].type
        next_bytes = bytes(packet[Ether].payload)

    ether_type = next_protocol
    payload = next_bytes

    if  ether_type != ETHERTYPE_GOOSE:
        raise ValueError("Packet is not a GOOSE frame")

    if len(payload) < 8:
        raise ValueError("Incomplete GOOSE header")
    
    appid, length, _ , _ = struct.unpack("!HHHH", payload[:8])
    if length < 8 or len(payload) < length:
        raise ValueError("Invalid or incomplete GOOSE frame")
    apdu_bytes = payload[8:length]
    return (src_mac, dst_mac, vlan_id, appid, length, apdu_bytes)


def _parse_all_data(raw_all_data: bytes) -> list[Any]:
    result = []
    offset = 0
    while offset < len(raw_all_data):

        tag, val, offset = read_tlv(raw_all_data, offset)

        if tag == 0x83:
            parsed_value = val != b"\x00"
        elif tag == 0x84:
            if len(val) == 0:
                raise ValueError("Empty Bitstring")

            parsed_value = {
                "padding": val[0],
                "bits": val[1:]
            }
        elif tag == 0x85:
            parsed_value = int.from_bytes(
                val, "big", signed=True
            )
        elif tag == 0x86:
            parsed_value = int.from_bytes(
                val, "big", signed=False
            )
        elif tag == 0x87:
            if len(val) < 1:
                raise ValueError("Empty FloatingPoint")
            float_data = val[1:]
            if len(float_data) == 4:
                parsed_value = struct.unpack("!f", float_data)[0]
            elif len(float_data) == 8:
                parsed_value = struct.unpack("!d", float_data)[0]
            else:
                raise ValueError("Invalid FloatingPoint size")
        elif tag == 0x8A:
            parsed_value = val.decode("ascii", errors="replace")
        else:
            parsed_value = {
                "tag": hex(tag),
                "raw": val
            }
        result.append(parsed_value)
    return result

def parse_goose_packet(packet: Packet) -> GooseFrame:
    gocb_ref = None
    tal_ms = None
    dat_set = None
    go_id = None
    timestamp = None

    st_num = None
    sq_num = None
    conf_rev = None
    num_dat_set_entries = None

    simulation = False
    nds_com = False
    all_data = []

    src_mac, dst_mac, vlan_id, appid, length, apdu_bytes = _extract_goose_payload(packet)
    tag, value, next_offset = read_tlv(apdu_bytes, 0)
    if next_offset != len(apdu_bytes):
        raise ValueError("Unexpected trailing bytes after GOOSE PDU")
    pdu_bytes = value

    if TAG_GOOSE_PDU != tag:
        raise ValueError("Invalid GOOSE PDU tag")


    offset = 0
    while offset < len(pdu_bytes):

        tag, val, offset = read_tlv(pdu_bytes, offset)

        if tag == TAG_GOCB_REF:
            gocb_ref = val.decode("ascii")
        elif tag == TAG_DAT_SET:
            dat_set = val.decode("ascii")
        elif tag == TAG_GO_ID:
            go_id = val.decode("ascii")
        elif tag == TAG_TAL_MS:
            tal_ms = int.from_bytes(val, "big", signed=False)
        elif tag == TAG_ST_NUM:
            st_num = int.from_bytes(val, "big", signed=False)
        elif tag == TAG_SQ_NUM:
            sq_num = int.from_bytes(val, "big", signed=False)
        elif tag == TAG_CONF_REV:
            conf_rev = int.from_bytes(val, "big", signed=False)
        elif tag == TAG_NUM_DAT_SET_ENTRIES:
            num_dat_set_entries = int.from_bytes(
                val, "big", signed=False
            )
        elif tag == TAG_SIMULATION:
            simulation = val != b"\x00"
        elif tag == TAG_NDS_COM:
            nds_com = val != b"\x00"
        elif tag == TAG_TIMESTAMP:
            timestamp = val
        elif tag == TAG_ALL_DATA:
            all_data = _parse_all_data(val)

    required_fields = {
        "gocb_ref": gocb_ref,
        "st_num": st_num,
        "sq_num": sq_num,
        "dat_set": dat_set,
        "tal_ms": tal_ms,
        "timestamp": timestamp,
        "conf_rev": conf_rev,
        "num_dat_set_entries": num_dat_set_entries,
    }
    missing_fields = [
        name for name, value in required_fields.items()
        if value is None
    ]
    if missing_fields:
        raise ValueError(
            f"Missing required fields: {missing_fields}"
        )

    return GooseFrame(
        src_mac=src_mac,
        dst_mac=dst_mac,
        vlan_id=vlan_id,
        appid=appid,
        length=length,
        gocb_ref=gocb_ref,
        tal_ms=tal_ms,
        dat_set=dat_set,
        go_id=go_id,
        timestamp=timestamp,
        st_num=st_num,
        sq_num=sq_num,
        simulation=simulation,
        conf_rev=conf_rev,
        nds_com=nds_com,
        num_dat_set_entries=num_dat_set_entries,
        all_data=all_data
    )
    


def parse_pcap(path: str | Path) -> list[GooseFrame]:

    packets = rdpcap(str(path))
    frames = []

    for packet in packets:
        if not packet.haslayer(Ether):
            continue
        if packet.haslayer(Dot1Q):
            ether_type = packet[Dot1Q].type
        else:
            ether_type = packet[Ether].type
        if ether_type != ETHERTYPE_GOOSE:
            continue
        frame = parse_goose_packet(packet)
        frames.append(frame)

    return frames



