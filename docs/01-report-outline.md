# Report Outline — IoT Forensics: A Smart Home Case Study

*Checkpoint 1 draft, 2026-11-16. Bracketed tags such as [Stoyanova20] are the planned main sources; see `02-reading-list.md`.*

## 1. Introduction
- IoT devices now sit in homes, hospitals, cities and vehicles, so they are often present at an incident, as witnesses (sensor logs, video), tools (a compromised device used to attack), or targets [Conti18].
- Classical digital forensics assumes a seizable computer with a standard file system; IoT evidence is spread over constrained devices, the network and vendor clouds, and much of it is short-lived [Servida19].
- Contribution: a survey of definitions, challenges and frameworks, then a reproducible smart-home case study in which we stage an incident, acquire evidence from every zone, and check each challenge from chapter 3 against what we observed.

## 2. Definitions and Taxonomies
- IoT reference architecture: perception layer (sensors, actuators), network layer (Wi-Fi, Zigbee, Z-Wave, BLE, MQTT/CoAP over IP), application layer (hub, cloud, companion app).
- IoT forensics defined as the union of device-level, network-level and cloud-level forensics [Zawoad15], and the 1-2-3 zone model (internal network, middle/perimeter, external/cloud) [Oriwoh13].
- Comparison with traditional digital forensics: evidence sources, volume, formats, ownership, volatility and how the boundary of the scene is defined (table).
- Taxonomy axes used throughout the report: forensic phase, evidence source, investigation zone, application domain, live vs. post-mortem acquisition [Yaqoob19; Stoyanova20].

## 3. Current Forensic Challenges
- **Identification and acquisition:** finding devices and evidence in an unclear scene; no standard acquisition interfaces; proprietary hardware and file systems; limited storage that overwrites volatile data; physical methods (UART, JTAG, chip-off) [Hou20].
- **Network:** encrypted traffic, proprietary and low-power protocols (Zigbee, Z-Wave, BLE, LoRaWAN), and usually no capture running before the incident.
- **Cloud and legal:** jurisdiction, multi-tenancy and dependence on the vendor; chain of custody and admissibility; privacy (GDPR and local law).
- **Analysis:** heterogeneous formats, data volume, clock synchronisation across sources, anti-forensics, and a lack of validated tools [Atlam20; Servida19].

## 4. Forensic Approaches and Frameworks
- General standards that IoT frameworks extend: NIST SP 800-86, ISO/IEC 27037/27043, RFC 3227 (order of volatility).
- IoT-specific frameworks: 1-2-3 Zones / Next-Best-Thing [Oriwoh13], FAIoT [Zawoad15], top-down model [Perumal15], DFIF-IoT [Kebande16], FSAIoT [Meffert17], application-specific model [Zia17], FoBI [AlMasri18], Probe-IoT / FIF-IoT [Hossain18], IoTDots [Babun].
- Comparison table: phases covered, zones covered, validated or theoretical only, tool support, limitations. This table justifies the framework the case study follows (NIST SP 800-86 phases mapped onto the three zones).

## 5. Open Issues and Research Directions
- Forensic readiness by design: standardised logging and acquisition interfaces on devices; Matter and Thread as a chance (or a new obstacle) for investigators.
- Evidence integrity: blockchain or public-ledger chain of custody; edge and fog forensics close to the device.
- Machine learning for triage and encrypted-traffic classification; LLM-assisted analysis; privacy-preserving investigation; tool validation and public datasets (Bot-IoT, IoT-23, TON_IoT, CICIoT2023). To be updated with 5–8 papers from 2023–2026.

## 6. Case Study: Burglary Assisted by a Compromised Smart Home
- Testbed (Home Assistant, Mosquitto, simulated lock, motion sensor, camera, plug, thermostat; gateway capture; attacker host; optional ESP32) and the staged incident; see `03-case-study-design.md`.
- Acquisition in order of volatility with SHA-256 hashing and chain-of-custody forms; analysis per zone (Wireshark/tshark, Zeek, Suricata, SQLite, binwalk) and a unified timeline.
- Findings: answers to the investigation questions, attribution of the attacker host, what the cover-up removed and what survived; comparison with the DFRWS 2017–18 IoT challenge.

## 7. Discussion and Conclusion
- Each challenge from chapter 3 marked as observed, not observed, or worked around in the case study (table).
- Limits of a simulated testbed compared with commercial devices and real cloud back-ends.
- Summary and future work (physical acquisition, mobile app artefacts, encrypted MQTT over TLS).
