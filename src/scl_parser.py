from dataclasses import dataclass
from pathlib import Path
import xml.etree.ElementTree as ET
import networkx as nx
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

SCL_NS = "http://www.iec.ch/61850/2003/SCL"
NS = {"scl": SCL_NS}

@dataclass
class GseAddress:
    ied_name: str
    ld_inst: str
    cb_name: str
    mac_address: str | None = None
    appid: str | None = None
    vlan_id: str | None = None

@dataclass
class GooseSubscription:
    source_ied: str
    target_ied: str
    ld_inst: str | None = None
    cb_name: str | None = None
    mac_address: str | None = None
    appid: str | None = None
    vlan_id: str | None = None

@dataclass
class SubstationTopology:
    ieds: list[str]
    subscriptions: list[GooseSubscription]


def _extract_gse_addresses(root: ET.Element) -> dict[tuple[str, str, str], GseAddress]:
    addresses: dict[tuple[str, str, str], GseAddress] = {}
    for ap in root.findall(".//scl:ConnectedAP", NS):
        ied_name = ap.get("iedName", "")

        for gse in ap.findall("scl:GSE", NS):
            ld_inst = gse.get("ldInst", "")
            cb_name = gse.get("cbName", "")

            mac_address = ""
            appid = ""
            vlan_id = ""

            for p in gse.findall(".//scl:P", NS):
                p_type = p.get("type")
                p_text = (p.text or "").strip()

                if p_type == "MAC-Address":
                    mac_address = p_text
                elif p_type == "APPID":
                    appid = p_text
                elif p_type == "VLAN-ID":
                    vlan_id = p_text

            addresses[(ied_name, ld_inst, cb_name)] = GseAddress(
                ied_name=ied_name, 
                ld_inst=ld_inst, 
                cb_name=cb_name,
                mac_address=mac_address,
                appid=appid,
                vlan_id=vlan_id,
            )
    return addresses


def parse_scl(path: str | Path) -> SubstationTopology:
    root = ET.parse(str(path)).getroot()
    gse_map = _extract_gse_addresses(root)

    ieds: list[str] = []
    subscriptions: list[GooseSubscription] = []

    for ied in root.findall(".//scl:IED", NS):
        target_ied = ied.get("name")
        if target_ied:
            ieds.append(target_ied)

        for ext in ied.findall(".//scl:ExtRef", NS):
            source_ied = ext.get("iedName")
            if not source_ied:
                continue

            ld_inst = ext.get("srcLDInst")
            cb_name = ext.get("srcCBName")
            gse_addr = None

            if ld_inst and cb_name:
                gse_addr = gse_map.get((source_ied, ld_inst, cb_name))

            subscriptions.append(
                GooseSubscription(
                    target_ied=target_ied or "",
                    source_ied=source_ied,
                    ld_inst=ld_inst,
                    cb_name=cb_name,
                    mac_address=gse_addr.mac_address if gse_addr else "",
                    appid=gse_addr.appid if gse_addr else "",
                    vlan_id=gse_addr.vlan_id if gse_addr else "",
                )
            )
    return SubstationTopology(ieds=ieds, subscriptions=subscriptions)


def build_topology_graph(topology: SubstationTopology) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_nodes_from(topology.ieds)
    for sub in topology.subscriptions:
        graph.add_edge(sub.source_ied, sub.target_ied, label=f"{sub.cb_name} ({sub.appid})", cb_name=sub.cb_name, appid=sub.appid, mac_address=sub.mac_address, vlan_id=sub.vlan_id,)

    return graph

def find_critical_ieds(graph: nx.DiGraph) -> list[tuple[str, int]]:
    return sorted(graph.out_degree(), key=lambda x: x[1], reverse=True)

def plot_topology(
    graph: nx.DiGraph,
    out_path: str | Path = "analysis/scl_topology.png",
) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(10, 7))
    try:
        pos = nx.spring_layout(graph, seed=42)

        nx.draw_networkx(
            graph,
            pos=pos,
            ax=ax,
            arrows=True,
            with_labels=True,
            node_size=2000,
            node_color="#d6e9f8",
            font_size=9,
            font_weight="bold",
            edge_color="#555555",
        )

        edge_labels = nx.get_edge_attributes(graph, "label")
        nx.draw_networkx_edge_labels(
            graph,
            pos=pos,
            edge_labels=edge_labels,
            ax=ax,
            font_size=8,
        )

        ax.axis("off")
        fig.tight_layout()
        fig.savefig(path, dpi=150)
    finally:
        plt.close(fig)

    return path

if __name__ == "__main__":
    topology = parse_scl("frames/sample_substation.scd")
    graph = build_topology_graph(topology)

    critical_ieds = find_critical_ieds(graph)
    print("Critical IEDs (out-degree):")
    for ied_name, degree in critical_ieds:
        print(f"  - {ied_name}: {degree}")

    output_path = plot_topology(graph, "analysis/scl_topology.png")
    print(f"\nTopology graph saved to: {output_path}")