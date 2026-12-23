import pytest

from src.goose_parser import parse_goose_packet
from src.latency_lab import (
    AnomalyKind,
    GooseMonitor,
    GoosePublisher,
    build_goose_packet,
    compute_latency_summary,
    plot_counter_timeline,
    plot_latency_histogram,
)


def test_build_and_parse_round_trip():
    packet = build_goose_packet(
        src_mac="02:00:00:00:00:01",
        gocb_ref="IED1/LLN0$GO$gcb01",
        dat_set="IED1/LLN0$ds01",
        vlan_id=100,
        st_num=7,
        sq_num=3,
        tal_ms=1500,
        all_data=[True, -5, 42],
    )

    frame = parse_goose_packet(packet)

    assert frame.src_mac == "02:00:00:00:00:01"
    assert frame.dst_mac == "01:0c:cd:01:00:01"
    assert frame.vlan_id == 100
    assert frame.appid == 0x0001
    assert frame.gocb_ref == "IED1/LLN0$GO$gcb01"
    assert frame.dat_set == "IED1/LLN0$ds01"
    assert frame.tal_ms == 1500
    assert frame.st_num == 7
    assert frame.sq_num == 3
    assert frame.all_data == [True, -5, 42]


def test_publisher_exponential_backoff():
    publisher = GoosePublisher(
        src_mac="02:00:00:00:00:01",
        gocb_ref="IED1/LLN0$GO$gcb01",
        dat_set="IED1/LLN0$ds01",
        min_time_ms=4,
        max_time_ms=16,
    )

    intervals = []
    sq_nums = []

    packet, interval = publisher.trigger_event([True])
    intervals.append(interval)
    sq_nums.append(parse_goose_packet(packet).sq_num)

    for _ in range(3):
        packet, interval = publisher.next_retransmission()
        intervals.append(interval)
        sq_nums.append(parse_goose_packet(packet).sq_num)

    assert intervals == [4, 8, 16, 16]
    assert publisher.st_num == 2
    assert sq_nums == [0, 1, 2, 3]


def test_monitor_detects_anomalies():
    monitor = GooseMonitor()

    def make_frame(st_num: int, sq_num: int):
        packet = build_goose_packet(
            src_mac="02:00:00:00:00:01",
            gocb_ref="IED1/LLN0$GO$gcb01",
            dat_set="IED1/LLN0$ds01",
            tal_ms=100,
            st_num=st_num,
            sq_num=sq_num,
        )
        return parse_goose_packet(packet)

    assert monitor.process_frame(make_frame(1, 0), 0) == []
    assert [
        event.kind
        for event in monitor.process_frame(make_frame(3, 0), 10_000_000)
    ] == [AnomalyKind.ST_NUM_JUMP]
    assert [
        event.kind
        for event in monitor.process_frame(make_frame(3, 0), 20_000_000)
    ] == [AnomalyKind.SQ_NUM_REGRESSION]
    assert [
        event.kind
        for event in monitor.process_frame(make_frame(3, 5), 30_000_000)
    ] == [AnomalyKind.PACKET_LOSS]
    assert [
        event.kind for event in monitor.check_timeouts(200_000_000)
    ] == [AnomalyKind.TAL_EXPIRED]


def test_compute_latency_summary():
    summary = compute_latency_summary([1.0, 2.0, 3.0, 4.0])

    assert summary.count == 4
    assert summary.min_ms == 1.0
    assert summary.max_ms == 4.0
    assert summary.over_3ms_count == 1

    with pytest.raises(ValueError):
        compute_latency_summary([])


def test_plot_outputs_created(tmp_path):
    histogram_path = tmp_path / "hist.png"
    timeline_path = tmp_path / "tl.png"

    plot_latency_histogram([1.0, 2.0, 3.0], out_path=histogram_path)
    plot_counter_timeline(
        [(0.0, 1, 0), (1.0, 1, 1), (2.0, 2, 0)],
        out_path=timeline_path,
    )

    assert histogram_path.exists()
    assert histogram_path.stat().st_size > 0
    assert timeline_path.exists()
    assert timeline_path.stat().st_size > 0
