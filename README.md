# goose-lab — GOOSE / IEC 61850 Protocol Analyzer

> 🚧 **Status: just getting started.** This repo is a fresh scaffold — folders, docs and
> roadmap are in place, the implementation is ahead of us. Follow along as it grows.

A hands-on lab for understanding and analyzing **GOOSE**
(Generic Object-Oriented Substation Event) messaging from **IEC 61850** —
the protocol that carries protection trips and breaker statuses across
modern digital substations in under 3 ms, straight on Ethernet layer 2.

## Why

Substation automation replaced copper wires with Ethernet frames — but
TCP/IP is too slow and unpredictable for protection traffic. GOOSE solves
that with unacknowledged multicast retransmission directly over layer 2.
This project builds, parses and measures those frames with Python, and
visualizes substation topology from SCL configuration files.

## Roadmap

| Phase | Goal | Status |
|-------|------|--------|
| 1 — Parser | Parse raw GOOSE frames (`EtherType 0x88B8`, `stNum`/`sqNum`, `allData`) with scapy + unit tests | ✅ done |
| 2 — Latency lab | Multicast simulation, end-to-end latency/jitter histograms, `timeAllowedToLive` supervision | ✅ done |
| 3 — SCL graph | Parse substation SCL files, draw the topology with networkx | ✅ done |
| 4 — Report | 3–5 page report + demo video | ✅ done ([report.md](docs/report.md)) |

## Layout

```
goose-lab/
├── src/        # implementation (goose_parser, lab_network, scl_parser, ...)
├── frames/     # small sample pcaps only (large captures stay out of git)
├── analysis/   # latency plots (regenerated, not committed)
├── tests/      # pytest unit tests
└── docs/       # protocol notes
```

## Setup

```bash
python -m venv venv
# Windows: venv\Scripts\activate   |   Linux: source venv/bin/activate
pip install -r requirements.txt
```

(Windows needs [Npcap](https://nmap.org/npcap/) in WinPcap-compatible mode
for scapy to see the network card.)

### Sample Captures & Running Tests

`.pcap` files are ignored by `.gitignore`, so before running the unit tests:

1. Download [`GOOSE.pcap`](https://github.com/ITI/ICS-Security-Tools/blob/master/pcaps/IEC61850/GOOSE/GOOSE.pcap) from `ITI/ICS-Security-Tools` and place it at `frames/GOOSE.pcap`.
2. (Optional) Place any non-GOOSE capture at `frames/first.pcap` for the negative filter tests.
3. Run:

```bash
python -m pytest -v
```

## Results

### Phase 2 — GOOSE Latency & Retransmission Timeline

![GOOSE End-to-End Latency Distribution](docs/images/latency_hist.png)

![GOOSE Counter Timeline](docs/images/counter_timeline.png)

### Phase 3 — Substation SCL Topology

![Substation SCL Topology](docs/images/scl_topology.png)

## Author

**Mahbod BemaniCham** — B.Sc. Electrical Engineering (Control), Amirkabir
University of Technology (Tehran Polytechnic). SCADA/automation intern at
Modje Niroo. — [github.com/Mahbodbe](https://github.com/Mahbodbe)
