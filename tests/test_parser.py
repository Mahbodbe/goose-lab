import struct
import pytest
from src.goose_parser import read_tlv, parse_goose_packet, parse_pcap, ETHERTYPE_GOOSE
from scapy.all import Ether, Dot1Q, Raw, rdpcap
from pathlib import Path


GOOSE_PCAP = Path("frames/GOOSE.pcap")
NON_GOOSE_PCAP = Path("frames/first.pcap")

def test_read_tlv_short_form():
    data = b"\x85\x01\x03"
    tag, val, nxt = read_tlv(data)
    assert tag == 0x85              
    assert val == b"\x03"
    assert nxt == 3

def test_read_tlv_long_form():
    payload = bytes(range(130))
    data = bytes([0x82, 0x81, 0x82]) + payload
    tag, val, nxt = read_tlv(data)
    assert tag == 0x82
    assert val == payload
    assert nxt == 3 + 130

def test_read_tlv_truncated():
    with pytest.raises(ValueError):
        read_tlv(b"\x85")

def test_read_tlv_truncated_value():
    with pytest.raises(ValueError):
        read_tlv(b"\x85\x05\x01\x02")


def test_read_tlv_offset_out_of_range():
    data = b"\x85\x01\x03"
    with pytest.raises(ValueError):
        read_tlv(data, offset=len(data))


def test_read_tlv_indefinite_length():
    data = b"\x61\x80\x01\x02\x00\x00"
    with pytest.raises(ValueError):
        read_tlv(data)

def test_parse_pcap_real_goose_without_vlan():
    frames = parse_pcap(GOOSE_PCAP)

    assert len(frames) == 8
    for frame in frames:
        assert frame.vlan_id is None
        assert frame.appid == 0x0001
        assert frame.gocb_ref == "GEDeviceF650/LLN0$GO$gcb01"

    first = frames[0]
    fourth = frames[3]
    assert (first.st_num, first.sq_num, first.tal_ms) == (1, 10, 40000)
    assert (fourth.st_num, fourth.sq_num, fourth.tal_ms) == (1, 1, 1000)

def test_parse_goose_packet_with_vlan():
    pkt = rdpcap(str(GOOSE_PCAP))[0]
    raw_goose = bytes(pkt[Ether].payload)
    vlan_pkt = (
        Ether(src=pkt[Ether].src, dst=pkt[Ether].dst)
        / Dot1Q(vlan=100, type=ETHERTYPE_GOOSE)
        / Raw(load=raw_goose)
    )

    parsed_orig = parse_goose_packet(pkt)
    parsed_vlan = parse_goose_packet(vlan_pkt)

    assert parsed_vlan.vlan_id == 100
    assert parsed_vlan.appid == parsed_orig.appid
    assert parsed_vlan.gocb_ref == parsed_orig.gocb_ref
    assert parsed_vlan.st_num == parsed_orig.st_num
    assert parsed_vlan.sq_num == parsed_orig.sq_num
    assert parsed_vlan.tal_ms == parsed_orig.tal_ms


def test_parse_pcap_skips_non_goose_frames():
    assert parse_pcap(NON_GOOSE_PCAP) == []


def test_parse_goose_packet_rejects_non_goose_frame():
    pkt = rdpcap(str(NON_GOOSE_PCAP))[0]
    with pytest.raises(ValueError):
        parse_goose_packet(pkt)


def test_parse_goose_packet_rejects_short_header():
    pkt = Ether(type=ETHERTYPE_GOOSE) / Raw(load=b"\x00\x01\x00\x08")
    with pytest.raises(ValueError):
        parse_goose_packet(pkt)


def test_parse_goose_packet_rejects_missing_required_field():
    # Minimal goosePdu with only gocbRef (0x80) and missing stNum/sqNum/etc.
    pdu_body = b"\x80\x04TEST"
    apdu = bytes([0x61, len(pdu_body)]) + pdu_body
    goose_header = struct.pack("!HHHH", 0x0001, 8 + len(apdu), 0, 0)
    pkt = Ether(type=ETHERTYPE_GOOSE) / Raw(load=goose_header + apdu)

    with pytest.raises(ValueError, match="Missing required fields"):
        parse_goose_packet(pkt)

