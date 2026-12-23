from dataclasses import dataclass
from enum import Enum
from src.goose_parser import parse_goose_packet, GooseFrame, ETHERTYPE_GOOSE, ETHERTYPE_VLAN, TAG_GOOSE_PDU, TAG_GOCB_REF, TAG_TAL_MS, TAG_DAT_SET, TAG_GO_ID, TAG_TIMESTAMP, TAG_ST_NUM, TAG_SQ_NUM, TAG_SIMULATION, TAG_CONF_REV, TAG_NDS_COM, TAG_NUM_DAT_SET_ENTRIES, TAG_ALL_DATA
import struct
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Packet, Raw
import statistics
import threading, queue
import time
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path

@dataclass
class SubscriberState:
    last_st_num: int
    last_sq_num: int
    last_seen_ns: int
    last_tal_ms: int

class AnomalyKind(str, Enum):
    TAL_EXPIRED = "TAL_EXPIRED"
    ST_NUM_JUMP = "ST_NUM_JUMP"
    SQ_NUM_REGRESSION = "SQ_NUM_REGRESSION"
    PACKET_LOSS = "PACKET_LOSS"

@dataclass
class AnomalyEvent:
    kind: AnomalyKind
    gocb_ref: str
    timestamp_ns: int
    detail: str

@dataclass
class LatencySummary:
    count: int
    min_ms: float
    max_ms: float
    mean_ms: float
    jitter_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    over_3ms_count: int

def _encode_tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        num_bytes = (length.bit_length() + 7) // 8
        len_bytes = bytes([0x80 | num_bytes]) + length.to_bytes(num_bytes, "big")

    return bytes([tag]) + len_bytes + value

def _encode_uint(value: int) -> bytes:
    if value < 0:
        raise ValueError("Unsigned values cannot be negative")
    num_bytes = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(num_bytes, "big", signed=False)

def build_goose_packet(
    src_mac: str,
    gocb_ref: str,
    dat_set: str,
    dst_mac: str = "01:0c:cd:01:00:01",
    appid: int = 0x0001,
    tal_ms: int = 2000,
    st_num: int = 1,
    sq_num: int = 0,
    all_data: list[bool | int] | None = None,
    vlan_id: int | None = None,
    go_id: str | None = None,
    simulation: bool = False,
    conf_rev: int = 1,
    nds_com: bool = False,
    timestamp: bytes | None = None,
) -> Packet:
    if all_data is None:
        all_data = [False]
    encoded_items: list[bytes] = []
    for item in all_data:
        if isinstance(item, bool):
            bool_value = b"\x01" if item else b"\x00"
            encoded_items.append(_encode_tlv(0x83, bool_value))
        elif isinstance(item, int):
            width = max(1, (item.bit_length() + 8) // 8)
            int_value = item.to_bytes(width, "big", signed=True)
            encoded_items.append(_encode_tlv(0x85, int_value))
        else:
            raise TypeError(f"Unsupported all_data item: {type(item).__name__}")

    raw_all_data = b"".join(encoded_items)

    if timestamp is None:
        ts_bytes = b"\x00" * 8
    else:
        if len(timestamp) != 8:
            raise ValueError(f"timestamp must be 8 bytes, got {len(timestamp)}")
        ts_bytes = timestamp

    
    pdu_parts: list[bytes] = [
        _encode_tlv(TAG_GOCB_REF, gocb_ref.encode("ascii")),
        _encode_tlv(TAG_TAL_MS, _encode_uint(tal_ms)),
        _encode_tlv(TAG_DAT_SET, dat_set.encode("ascii")),
    ]
    if go_id is not None:
        pdu_parts.append(_encode_tlv(TAG_GO_ID, go_id.encode("ascii")))

    pdu_parts.extend([
        _encode_tlv(TAG_TIMESTAMP, ts_bytes),
        _encode_tlv(TAG_ST_NUM, _encode_uint(st_num)),
        _encode_tlv(TAG_SQ_NUM, _encode_uint(sq_num)),
        _encode_tlv(TAG_SIMULATION, b"\x01" if simulation else b"\x00"),
        _encode_tlv(TAG_CONF_REV, _encode_uint(conf_rev)),
        _encode_tlv(TAG_NDS_COM, b"\x01" if nds_com else b"\x00"),
        _encode_tlv(TAG_NUM_DAT_SET_ENTRIES, _encode_uint(len(all_data))),
        _encode_tlv(TAG_ALL_DATA, raw_all_data),
    ])
    apdu = _encode_tlv(TAG_GOOSE_PDU, b"".join(pdu_parts))

    header = struct.pack("!HHHH", appid, 8 + len(apdu), 0, 0)
    if vlan_id is None:
        return Ether(src=src_mac, dst=dst_mac, type=ETHERTYPE_GOOSE) / Raw(
            load=header + apdu
        )
    return (
        Ether(src=src_mac, dst=dst_mac)
        / Dot1Q(vlan=vlan_id, type=ETHERTYPE_GOOSE)
        / Raw(load=header + apdu)
    )

class GoosePublisher:
    def __init__(self, src_mac, gocb_ref, dat_set, dst_mac="01:0c:cd:01:00:01", appid=0x0001, vlan_id=None, min_time_ms: int = 4, max_time_ms: int = 1000):
       self.src_mac = src_mac
       self.gocb_ref = gocb_ref
       self.dat_set = dat_set
       self.dst_mac = dst_mac
       self.appid = appid
       self.vlan_id = vlan_id
       self.min_time_ms = min_time_ms
       self.max_time_ms = max_time_ms
       self.st_num = 1
       self.sq_num = 0
       self.current_interval_ms = self.max_time_ms
       self.all_data = [False]

    def trigger_event(self, new_data: list[bool | int]) -> tuple[Packet, int]:
        self.st_num += 1
        self.sq_num = 0
        self.all_data = list(new_data)
        self.current_interval_ms = self.min_time_ms
        tal_ms = self.current_interval_ms * 4
        packet = build_goose_packet(
            src_mac=self.src_mac,
            gocb_ref=self.gocb_ref,
            dat_set=self.dat_set,
            dst_mac=self.dst_mac,
            appid=self.appid,
            tal_ms=tal_ms,
            st_num=self.st_num,
            sq_num=self.sq_num,
            all_data=self.all_data,
            vlan_id=self.vlan_id,
        )
        return (packet, self.current_interval_ms)
    
    def next_retransmission(self) -> tuple[Packet, int]:
        self.sq_num += 1
        self.current_interval_ms = min(self.current_interval_ms * 2, self.max_time_ms)
        tal_ms = self.current_interval_ms * 4
        packet = build_goose_packet(
            src_mac=self.src_mac,
            gocb_ref=self.gocb_ref,
            dat_set=self.dat_set,
            dst_mac=self.dst_mac,
            appid=self.appid,
            tal_ms=tal_ms,
            st_num=self.st_num,
            sq_num=self.sq_num,
            all_data=self.all_data,
            vlan_id=self.vlan_id,
        )
        return (packet, self.current_interval_ms)

class GooseMonitor:
    def __init__(self):
        self.states: dict[str, SubscriberState] = {}
        self.anomalies: list[AnomalyEvent] = []

    def process_frame(self, frame: GooseFrame, rx_ns: int) -> list[AnomalyEvent]:
        if not frame.gocb_ref in self.states:
            self.states[frame.gocb_ref] = SubscriberState(last_tal_ms = frame.tal_ms, last_seen_ns=rx_ns, last_sq_num = frame.sq_num, last_st_num = frame.st_num)
            return []
        prev = self.states[frame.gocb_ref]
        found : list[AnomalyEvent] = []
        elapsed_ms = (rx_ns - prev.last_seen_ns) / 1_000_000
        if elapsed_ms > prev.last_tal_ms:
            found.append(AnomalyEvent(kind=AnomalyKind.TAL_EXPIRED, gocb_ref=frame.gocb_ref, timestamp_ns=rx_ns, detail=f"elapsed {elapsed_ms:.1f}ms > tal {prev.last_tal_ms}ms"))

        if frame.st_num == prev.last_st_num:
            if frame.sq_num <= prev.last_sq_num:
                found.append(AnomalyEvent(kind=AnomalyKind.SQ_NUM_REGRESSION, gocb_ref=frame.gocb_ref, timestamp_ns=rx_ns, detail=f"sqNum {frame.sq_num} <= {prev.last_sq_num}"))
            elif frame.sq_num > prev.last_sq_num + 1:
                found.append(AnomalyEvent(kind=AnomalyKind.PACKET_LOSS, gocb_ref=frame.gocb_ref, timestamp_ns=rx_ns, detail=f"sqNum jumped {prev.last_sq_num} -> {frame.sq_num}"))
        elif frame.st_num != prev.last_st_num:
            if frame.st_num != prev.last_st_num + 1:
                found.append(AnomalyEvent(kind=AnomalyKind.ST_NUM_JUMP, gocb_ref=frame.gocb_ref, timestamp_ns=rx_ns, detail=f"stNum jumped {prev.last_st_num} -> {frame.st_num}"))
            elif frame.st_num == prev.last_st_num + 1:
                if frame.sq_num != 0:
                    found.append(AnomalyEvent(kind=AnomalyKind.PACKET_LOSS, gocb_ref=frame.gocb_ref, timestamp_ns=rx_ns, detail=f"expected sqNum=0 after stNum increment, got {frame.sq_num}"))
        self.states[frame.gocb_ref] = SubscriberState(last_tal_ms = frame.tal_ms, last_seen_ns=rx_ns, last_sq_num = frame.sq_num, last_st_num = frame.st_num)
        self.anomalies.extend(found)
        return found

    def check_timeouts(self, now_ns: int) -> list[AnomalyEvent]:
        expired : list[AnomalyEvent] = []
        for gocb_ref, state in self.states.items():
            if (now_ns - state.last_seen_ns) / 1_000_000 > state.last_tal_ms:
                expired.append(AnomalyEvent(kind=AnomalyKind.TAL_EXPIRED, gocb_ref=gocb_ref, timestamp_ns=now_ns, detail=f"elapsed {(now_ns - state.last_seen_ns) / 1_000_000:.1f}ms > tal {state.last_tal_ms}ms"))
        self.anomalies.extend(expired)
        return expired

def compute_latency_summary(latencies_ms: list[float]) -> LatencySummary:
    if not latencies_ms:
        raise ValueError("Latency list is empty!")

    count = len(latencies_ms)
    min_ms = min(latencies_ms)
    max_ms = max(latencies_ms)
    mean_ms = statistics.mean(latencies_ms) 

    if count >= 2:
        jitter_ms = statistics.stdev(latencies_ms)
    else:
        jitter_ms = 0

    _latencies_ms = sorted(latencies_ms)
    p50_ms = _latencies_ms[round((50 / 100) * (count - 1))]
    p95_ms = _latencies_ms[round((95 / 100) * (count - 1))]
    p99_ms = _latencies_ms[round((99 / 100) * (count - 1))]

    over_3ms_count = 0
    for latency in _latencies_ms: 
        if latency > 3:
            over_3ms_count +=1

    return LatencySummary (count, min_ms, max_ms, mean_ms, jitter_ms, p50_ms, p95_ms, p99_ms, over_3ms_count)

def run_simulation(num_events: int = 3, retransmissions_per_event: int = 6, min_time_ms: int = 4, max_time_ms: int = 64):
    q : queue.Queue = queue.Queue()
    pub = GoosePublisher(
        src_mac="00:a0:f4:08:2f:77",
        gocb_ref="IED1/LLN0$GO$gcb01",
        dat_set="IED1/LLN0$ds01",
        min_time_ms=min_time_ms,
        max_time_ms=max_time_ms,
    )
    monitor = GooseMonitor()
    latencies_ms = []
    timeline = []
    start_ns = time.perf_counter_ns()

    def publisher_worker():
        for i in range(num_events):
            pkt, dt_ms = pub.trigger_event([i % 2 == 0])
            tx_ns = time.perf_counter_ns()
            q.put((tx_ns, bytes(pkt)))
            time.sleep(dt_ms / 1000)

            for _ in range(retransmissions_per_event):
                pkt, dt_ms = pub.next_retransmission()
                tx_ns = time.perf_counter_ns()
                q.put((tx_ns, bytes(pkt)))
                time.sleep(dt_ms / 1000)

        q.put(None)

    def subscriber_worker():
        while True:
            item = q.get()
            if item is None:
                break

            tx_ns, raw_bytes = item
            rx_ns = time.perf_counter_ns()

            frame = parse_goose_packet(Ether(raw_bytes))
            monitor.process_frame(frame, rx_ns)

            latencies_ms.append((rx_ns - tx_ns) / 1_000_000)
            timeline.append(((rx_ns - start_ns) / 1_000_000, frame.st_num, frame.sq_num))

    pub_thread = threading.Thread(target=publisher_worker)
    sub_thread = threading.Thread(target=subscriber_worker)

    sub_thread.start()
    pub_thread.start()

    pub_thread.join()
    sub_thread.join()

    return (
        latencies_ms,
        timeline,
        compute_latency_summary(latencies_ms),
        monitor.anomalies,
    )

def plot_latency_histogram(
    latencies_ms: list[float],
    out_path: str | Path = "analysis/latency_hist.png",
) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots()
    try:
        ax.hist(latencies_ms, bins=15, edgecolor="black")
        ax.axvline(3.0, color="red", linestyle="--", label="3 ms limit")
        ax.set_xlabel("Latency (ms)")
        ax.set_ylabel("Count")
        ax.set_title("GOOSE Latency Distribution")
        ax.legend()
        fig.savefig(path, dpi=150, bbox_inches="tight")
    finally:
        plt.close(fig)

    return path


def plot_counter_timeline(
    timeline: list[tuple[float, int, int]],
    out_path: str | Path = "analysis/counter_timeline.png",
) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    times_ms = [item[0] for item in timeline]
    st_nums = [item[1] for item in timeline]
    sq_nums = [item[2] for item in timeline]

    fig, (ax1, ax2) = plt.subplots(2, 1, sharex=True)
    try:
        ax1.step(times_ms, st_nums, where="post", marker="o", label="stNum")
        ax1.set_ylabel("stNum")
        ax1.legend()

        ax2.step(times_ms, sq_nums, where="post", marker="o", label="sqNum")
        ax2.set_xlabel("Time (ms)")
        ax2.set_ylabel("sqNum")
        ax2.legend()

        fig.suptitle("GOOSE Counter Timeline")
        fig.savefig(path, dpi=150, bbox_inches="tight")
    finally:
        plt.close(fig)

    return path


if __name__ == "__main__":
    latencies_ms, timeline, summary, _anomalies = run_simulation()
    print(summary)
    plot_latency_histogram(latencies_ms)
    plot_counter_timeline(timeline)

