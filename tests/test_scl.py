import pytest

from src.scl_parser import (
    build_topology_graph,
    find_critical_ieds,
    parse_scl,
    plot_topology,
)

SAMPLE_SCD = "frames/sample_substation.scd"


def test_parse_scl_extracts_ieds_and_subscriptions():
    topo = parse_scl(SAMPLE_SCD)

    assert len(topo.ieds) == 4
    assert set(topo.ieds) == {
        "IED_PROT_1",
        "IED_BREAKER_1",
        "IED_BREAKER_2",
        "IED_SCADA",
    }
    assert len(topo.subscriptions) == 4

    prot_to_breaker = [
        sub
        for sub in topo.subscriptions
        if sub.source_ied == "IED_PROT_1" and sub.target_ied == "IED_BREAKER_1"
    ]
    assert len(prot_to_breaker) == 1

    sub = prot_to_breaker[0]
    assert sub.cb_name == "gcbTrip"
    assert sub.appid == "0001"
    assert sub.mac_address == "01-0C-CD-01-00-01"
    assert sub.vlan_id == "100"


def test_build_topology_graph_and_critical_ieds():
    topo = parse_scl(SAMPLE_SCD)
    graph = build_topology_graph(topo)

    assert graph.number_of_nodes() == 4
    assert graph.number_of_edges() == 4

    critical = find_critical_ieds(graph)
    assert critical[0] == ("IED_PROT_1", 3)
    assert graph.has_edge("IED_BREAKER_1", "IED_SCADA")


def test_parse_scl_missing_file_raises():
    with pytest.raises(FileNotFoundError):
        parse_scl("frames/does_not_exist.scd")


def test_plot_topology_creates_png(tmp_path):
    topo = parse_scl(SAMPLE_SCD)
    graph = build_topology_graph(topo)

    out_path = tmp_path / "topo.png"
    result_path = plot_topology(graph, out_path=out_path)

    assert result_path == out_path
    assert out_path.exists()
    assert out_path.stat().st_size > 0