# IEC 61850 GOOSE Protocol Analysis, Latency Lab & Substation Topology

**Author:** Mahbod BemaniCham — B.Sc. Electrical Engineering (Control Systems), Amirkabir University of Technology (AUT)  
**Repository:** [Mahbodbe/goose-lab](https://github.com/Mahbodbe/goose-lab)

---

## 1. Executive Summary

Modern digital substations replace point-to-point copper protection wiring with **IEC 61850 GOOSE** (Generic Object-Oriented Substation Event) multicast frames transmitted directly over Ethernet Layer 2 (`EtherType 0x88B8`). Because protection trip signals require sub-3 ms transfer times, GOOSE bypasses the TCP/IP stack and achieves reliability through unacknowledged exponential retransmission (`T1 → T2 → T3 → T0`) coupled with `timeAllowedToLive` (TAL) supervision.

This project implements an end-to-end Python engineering lab covering three core layers of substation GOOSE analysis:
1. **Raw Layer-2 & ASN.1 BER Frame Parsing** (`src/goose_parser.py`)
2. **Multicast Latency, Jitter & TAL/Counter Anomaly Supervision** (`src/latency_lab.py`)
3. **Substation SCL Topology Extraction & Critical-Node Analysis** (`src/scl_parser.py`)

All modules are verified with a 21-test `pytest` suite (`21 passed in 2.21s`).

---

## 2. Layer-2 Frame & ASN.1 BER Parser (`src/goose_parser.py`)

### 2.1 Protocol Structure
Each GOOSE frame consists of:
- **Ethernet Layer-2 Header:** Destination MAC (multicast `01:0C:CD:01:xx:xx`), Source MAC, an optional **IEEE 802.1Q VLAN tag** (`0x8100`, 4 bytes), and `EtherType 0x88B8`.
- **Fixed 8-Byte GOOSE Header:** Big-endian (`!HHHH`) fields for `APPID`, `Length` (8-byte header + APDU length), `Reserved 1`, and `Reserved 2`.
- **GOOSE APDU (`goosePdu`, tag `0x61`):** Encoded using **ASN.1 BER** Tag-Length-Value (TLV) triples supporting both **Short Form** (`length < 0x80`) and **Long Form** (`length >= 0x80`) encodings.

### 2.2 Implementation & Verification on Real Capture
`read_tlv()` enforces strict bounds checking and rejects truncated headers, truncated values, out-of-range offsets, and indefinite BER lengths (`0x80`) with `ValueError`. `_extract_goose_payload()` handles both tagged (`Dot1Q`) and untagged frames and slices the APDU strictly to `[8:length]` to strip any Ethernet trailer padding.

Running `parse_pcap()` against the real **GE F650** relay capture (`frames/GOOSE.pcap`, 8 frames) confirmed exact agreement with Wireshark:
- `gocbRef`: `GEDeviceF650/LLN0$GO$gcb01`, `APPID`: `0x0001`, `numDatSetEntries`: `8` (4 pairs of `Boolean` + `Bitstring`).
- **Steady-state frames (#1–#3):** `sqNum` increments `10 → 11 → 12` with `tal_ms = 40000` (3-byte BER integer `00 9C 40`, total wire length 159 bytes).
- **Rapid retransmission (#4–#7):** `sqNum` restarts `1 → 2 → 3 → 4` with `tal_ms = 1000` then `2000` (2-byte BER integer, wire length drops to 158 bytes), before returning to `tal_ms = 40000` on frame #8.

---

## 3. Latency, Jitter & TAL Supervision Lab (`src/latency_lab.py`)

### 3.1 Round-Trip Encoder & Exponential Publisher
`build_goose_packet()` mirrors the parser by encoding `goosePdu` fields and `allData` (`Boolean` `0x83`, signed `Integer` `0x85`) into valid Layer-2 Scapy frames. `GoosePublisher` models the IEC 61850 retransmission state machine:
- On `trigger_event()`, `stNum` increments by 1, `sqNum` resets to `0`, and the inter-frame interval resets to `min_time_ms` (`T1`).
- On each `next_retransmission()`, `sqNum` increments while `stNum` stays constant, and the interval doubles exponentially (`4 → 8 → 16 → 32 → 64 ms`) up to `max_time_ms` (`T0`), with `tal_ms = 4 * interval`.

### 3.2 End-to-End Simulation Results
`run_simulation()` connects a `GoosePublisher` thread and a `GooseMonitor` thread over a `queue.Queue`, timestamping every frame with `time.perf_counter_ns()` before serialization and immediately upon reception/parsing (`num_events=3`, `retransmissions_per_event=6`, `21` total frames):

| Metric | Value |
|--------|-------|
| Total Frames | `21` |
| Min Latency | `0.1121 ms` |
| Mean Latency | `0.4191 ms` |
| Jitter (Std Dev) | `0.1732 ms` |
| P50 / P95 / P99 | `0.5167 ms` / `0.5952 ms` / `0.6040 ms` |
| Max Latency | `0.6040 ms` |
| Frames > 3.0 ms | `0` |

![GOOSE End-to-End Latency Distribution](images/latency_hist.png)

![GOOSE Counter Timeline](images/counter_timeline.png)

### 3.3 Supervision & Anomaly Detection (`GooseMonitor`)
`GooseMonitor` tracks `SubscriberState(last_st_num, last_sq_num, last_seen_ns, last_tal_ms)` per `gocbRef` and detects four classes of operational and security anomalies:
- `TAL_EXPIRED`: Elapsed time since the previous frame exceeds `prev.last_tal_ms` (checked both on frame arrival and via `check_timeouts()`).
- `ST_NUM_JUMP`: `stNum` skips values or decreases (`stNum != prev.last_st_num + 1`).
- `SQ_NUM_REGRESSION`: `sqNum <= prev.last_sq_num` while `stNum` is unchanged (classic replay or spoofing indicator).
- `PACKET_LOSS`: `sqNum` skips values within the same `stNum`, or `sqNum != 0` immediately after `stNum` increments.

---

## 4. Substation SCL Topology & Critical-Node Analysis (`src/scl_parser.py`)

In IEC 61850 engineering, substation communication bindings are defined in XML **SCL** files (`xmlns="http://www.iec.ch/61850/2003/SCL"`). `parse_scl()` resolves two XML sections using namespace-aware `ElementTree` queries:
1. `<Communication>/<SubNetwork>/<ConnectedAP>/<GSE>` to index `(ied_name, ld_inst, cb_name)` → `(MAC-Address, APPID, VLAN-ID)`.
2. `<IED>/<AccessPoint>/<Server>/<LDevice>/<LN0>/<Inputs>/<ExtRef>` to map each subscription as a directed edge `source_ied → target_ied`.

`build_topology_graph()` constructs a `networkx.DiGraph`, and `find_critical_ieds()` ranks IEDs by **out-degree** to highlight Single Points of Failure (SPOFs). On `frames/sample_substation.scd` (4 IEDs, 4 GOOSE subscriptions):
- `IED_PROT_1`: **out-degree = 3** (`gcbTrip`, `APPID 0001` → `IED_BREAKER_1`, `IED_BREAKER_2`, `IED_SCADA`)
- `IED_BREAKER_1`: **out-degree = 1** (`gcbStatus`, `APPID 0002` → `IED_SCADA`)
- `IED_BREAKER_2`, `IED_SCADA`: **out-degree = 0**

![Substation SCL Topology](images/scl_topology.png)

---

## 5. Cybersecurity Implications (IEC 62351-6 Context)

Because standard GOOSE runs unencrypted and unauthenticated over Layer-2 multicast, any compromised host on the station bus can inject spoofed trip frames. Combining the three phases of this lab yields practical defensive primitives:
1. **Counter-Based Intrusion Detection:** `GooseMonitor` catches naive replay (`SQ_NUM_REGRESSION`) and forged state transitions (`ST_NUM_JUMP`) in real time.
2. **Header Integrity & IEC 62351-6:** The 8-byte GOOSE header reserves `Reserved 1` and `Reserved 2` specifically for IEC 62351-6 security extensions (authentication/HMAC tags).
3. **Blast-Radius Prioritization:** Out-degree ranking on the SCL topology identifies which protection IEDs (e.g., `IED_PROT_1`) require strict VLAN segmentation, MAC filtering, and IDS priority.

---

## 6. Reproducibility & Test Verification

```bash
python -m pip install -r requirements.txt
python -m pytest -v            # 21 passed in 2.21s
python -m src.latency_lab       # regenerates latency_hist.png & counter_timeline.png
python -m src.scl_parser        # regenerates scl_topology.png & prints out-degree ranking
```
