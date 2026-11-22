# Project Plan — Network Forensics: IoT Forensics

## 1. Requirements (from the topic sheet)

| Part | What must be covered |
|---|---|
| Theory | Definition and taxonomies; current forensic challenges within the IoT; IoT forensic approaches and frameworks; open issues; research directions |
| Implementation | Case study with demonstration: IoT data acquisition and forensic analysis in one application domain (smart home, healthcare, smart city, vehicle automation) |

Assumptions to confirm with the lecturer or the team (the plan still holds if they change, only the pacing does):

- Deliverables are a written report, slides, and a live or recorded demo.
- Team of 3–4; first checkpoint around 2026-11-22; final deadline not fixed, probably a little over a month away.
- Testbed is simulated in Docker, plus one real ESP32 board (a few dollars) for the physical acquisition step. The project still works without the board.
- Demo is given live, with a recording made beforehand as backup.
- Citation style is IEEE unless the lecturer says otherwise.

## 2. Approach

### 2.1 Application domain: smart home

Smart home is the only one of the four domains that can be built, attacked, and investigated end to end on a laptop with open-source software. Healthcare, smart city, and vehicle automation need hardware or data we cannot legally or cheaply obtain, so they would force a dataset-only study with no real acquisition step.

### 2.2 Case study shape: our own testbed, with a public dataset as fallback

The requirement names *acquisition* explicitly, so analysing a downloaded pcap alone is weak. We build a small smart home, stage an incident in it, then investigate it as if we had never seen it.

- **Primary:** self-built testbed (section 4).
- **Fallback / comparison:** the DFRWS 2017–2018 IoT Forensic Challenge dataset (smart home scenario with Amazon Echo, Nest, iSmartAlarm, Arlo, Wink hub). If the testbed slips, we still have a real case to analyse; if it does not, we use it to compare our findings against commercial devices.

### 2.3 The thread that ties theory to implementation

The standard model in the literature splits IoT forensics into three zones: **device**, **network**, and **cloud/hub** (plus the companion mobile app). The report uses this model in the taxonomy chapter, and the case study collects and correlates evidence from each zone. Since the topic sits under "Network Forensics", the network zone gets the most depth; the other zones corroborate it.

The case study then closes the loop: each challenge listed in the theory part is marked as *observed*, *not observed*, or *worked around* in our investigation.

## 3. Theory part

### 3.1 Report outline

1. **Introduction** — IoT growth, why incidents involving IoT need their own forensic treatment.
2. **Definitions and taxonomies**
   - IoT architecture layers (perception, network, application).
   - IoT forensics defined as device + network + cloud forensics.
   - Comparison with traditional digital forensics (evidence sources, volume, formats, ownership, volatility).
   - Taxonomy axes: forensic phase, evidence source, investigation zone, application domain, live vs. post-mortem.
3. **Current forensic challenges**
   - Identification: locating devices and evidence, unclear boundaries of a "crime scene".
   - Acquisition: no standard interfaces, proprietary hardware and file systems, limited storage, volatile data overwritten quickly, physical access (JTAG, UART, chip-off).
   - Network: encrypted traffic, proprietary and low-power protocols (Zigbee, Z-Wave, BLE, LoRaWAN), no capture in place before the incident.
   - Cloud: jurisdiction, multi-tenancy, dependence on the vendor.
   - Analysis: heterogeneous formats, volume, time synchronisation across sources.
   - Legal: chain of custody, admissibility, privacy (GDPR and local law).
   - Anti-forensics and lack of validated tools.
4. **Approaches and frameworks** — comparison table (phases covered, zones covered, validated or theoretical, limitations) of the frameworks listed in section 3.2, plus the general standards they extend.
5. **Open issues and research directions**
   - Forensic readiness by design; standardised logging and acquisition interfaces.
   - Blockchain-based evidence integrity and chain of custody.
   - Edge and fog forensics; evidence collection close to the device.
   - Machine learning for triage and traffic classification, including encrypted traffic.
   - Privacy-preserving investigation.
   - Newer ecosystems: Matter, Thread, 5G, and what they change for investigators.
   - Tool validation and public datasets.
6. **Case study** (section 4).
7. **Discussion and conclusion.**

### 3.2 Reading list

These are cited from memory. Check each title, author list, year, and venue on Google Scholar before it goes into the bibliography.

**Start here (surveys; the first one matches our requirement text almost line by line)**

- Stoyanova et al., "A Survey on the Internet of Things (IoT) Forensics: Challenges, Approaches, and Open Issues", IEEE Communications Surveys & Tutorials, 2020.
- Yaqoob et al., "Internet of things forensics: Recent advances, taxonomy, requirements, and open challenges", Future Generation Computer Systems, 2019.
- Hou et al., "A Survey on Digital Forensics in Internet of Things", IEEE Internet of Things Journal, 2020.
- Atlam et al., "Internet of Things Forensics: A Review", Internet of Things (Elsevier), 2020.
- Conti et al., "Internet of Things security and forensics: Challenges and opportunities", Future Generation Computer Systems, 2018.
- Servida and Casey, "IoT forensic challenges and opportunities for digital traces", Digital Investigation (DFRWS EU), 2019.

**Frameworks and models**

- Oriwoh et al., "Internet of Things Forensics: Challenges and Approaches", 2013 — the 1-2-3 zones model and Next-Best-Thing triage.
- Zawoad and Hasan, "FAIoT: Towards Building a Forensics Aware Eco System for the Internet of Things", 2015 — the device/network/cloud definition.
- Perumal et al., "Internet of Things (IoT) Digital Forensic Investigation Model: Top-Down Forensic Approach Methodology", 2015.
- Kebande and Ray, "A Generic Digital Forensic Investigation Framework for Internet of Things (DFIF-IoT)", 2016.
- Meffert et al., "Forensic State Acquisition from Internet of Things (FSAIoT)", 2017.
- Zia et al., "Application-Specific Digital Forensics Investigative Model in Internet of Things", 2017.
- Al-Masri et al., "A Fog-Based Digital Forensics Investigation Framework for IoT Systems" (FoBI), 2018.
- Hossain et al., "Probe-IoT" and "FIF-IoT", 2018 — blockchain / public ledger approaches.
- Babun et al., "IoTDots: A Digital Forensics Framework for Smart Environments".

**Smart home case studies (models for our own chapter)**

- Chung, Park, Lee, "Digital forensic approaches for Amazon Alexa ecosystem", Digital Investigation, 2017.
- Dorai et al., "I Know What You Did Last Summer: Your Smart Home Internet of Things and Your iPhone Forensically Ratting You Out", 2018.
- Li et al., "IoT Forensics: Amazon Echo as a Use Case", IEEE Internet of Things Journal, 2019.
- Kim et al., "Smart Home Forensics — Data Analysis of IoT Devices", Electronics, 2020.
- DFRWS 2017–2018 IoT Forensic Challenge: scenario description and the published winning submissions.

**Standards and guidelines**

- NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response.
- ISO/IEC 27037 (identification, collection, acquisition, preservation) and ISO/IEC 27043 (investigation process).
- RFC 3227, Guidelines for Evidence Collection and Archiving (order of volatility).
- NISTIR 8228, Considerations for Managing IoT Cybersecurity and Privacy Risks.

**Datasets**

- DFRWS IoT Forensic Challenge 2017–2018 (device images, app data, network captures).
- Bot-IoT (Koroniotis et al., 2019), built specifically for network forensic analytics.
- IoT-23 (Stratosphere Lab), TON_IoT, CICIoT2023 — labelled IoT network traffic.

**Recent work**

- Search IEEE Xplore, ScienceDirect, and the DFRWS proceedings for 2023–2026 papers on "IoT forensics" with "Matter", "encrypted traffic", "LLM", and "forensic readiness" to bring the research directions section up to date. Aim for 5–8 recent papers.

## 4. Implementation part — smart home case study

### 4.1 Testbed

Everything runs in Docker on one machine, on an isolated virtual network.

| Component | Role |
|---|---|
| Home Assistant | Hub / local "cloud": automations, state history, auth log |
| Mosquitto (MQTT broker) | Message bus between devices and hub |
| Simulated devices (Python scripts using MQTT) | Door lock, motion sensor, camera, smart plug, thermostat |
| Gateway container | Routes the IoT network; runs the packet capture |
| Attacker container | Stages the incident |
| Optional: ESP32 with Tasmota or ESPHome | One real device, to demonstrate physical flash acquisition |
| Optional: Android emulator with the companion app | Mobile-side artefacts |

The broker is deliberately misconfigured (no TLS, weak password), which is realistic for consumer setups and keeps the traffic analysable.

### 4.2 Incident scenario

A burglary assisted by the smart home:

1. The attacker joins the home network and scans it.
2. They capture MQTT credentials sent in cleartext (or brute-force them).
3. They disable the motion sensor and camera, then publish an unlock command to the door lock.
4. They attempt to cover their tracks (for example, clearing retained messages or a log).

Investigation questions: what happened, when, from which host, how access was obtained, and which claims can be supported by more than one evidence source.

### 4.3 Acquisition

Collected in order of volatility, each item hashed (SHA-256) at collection and logged on a chain-of-custody form.

| Zone | Evidence | Method / tool |
|---|---|---|
| Network | Full packet capture at the gateway | tcpdump / dumpcap |
| Network | DHCP leases, ARP table, router logs | Export from the gateway |
| Hub / cloud | Home Assistant database, logbook, auth and automation logs | Copy of the SQLite database and log files from the volume |
| Hub / cloud | Mosquitto broker log, retained messages | Log file, subscribe to `#` |
| Device | ESP32 flash image (if the real device is used) | esptool `read_flash` over UART |
| Device | Simulated device state and logs | Container filesystem export |
| Mobile | App databases and cache (if the emulator is used) | adb pull |

### 4.4 Analysis

| Task | Tool |
|---|---|
| Protocol and session analysis (MQTT CONNECT, PUBLISH, credentials, topics) | Wireshark, tshark |
| Connection logs and protocol summaries | Zeek |
| Signature-based detection of the scan and brute force | Suricata |
| Host and artefact extraction from the capture | NetworkMiner |
| Hub database analysis (state changes, who or what triggered them) | DB Browser for SQLite, SQL queries |
| Firmware image analysis (Wi-Fi and MQTT credentials, config) | binwalk, strings, esptool |
| Disk and file artefacts | Autopsy |
| Unified timeline across all sources | plaso / Timesketch, or a small Python script producing one CSV |

Output: a timeline of the incident, attribution to the attacker host (MAC, IP, client ID), a list of findings each tied to its evidence item and hash, and a short section on what the cover-up attempt did and did not remove.

### 4.5 Process model

Follow one framework from the theory part explicitly (the NIST SP 800-86 phases — collection, examination, analysis, reporting — mapped onto the three zones) so the case study demonstrates a framework rather than an ad hoc procedure.

## 5. Steps and schedule

The work is split into phases rather than weeks because the final deadline is not fixed. The only firm date is the first checkpoint, around 2026-11-22, which is the end of Phase 1. Each phase ends when its "done when" check is met, not on a date. Theory writing (track A) and testbed work (track B) run in parallel within each phase.

### Phase 1 — Checkpoint package (due ~2026-11-22)

| Track | Work |
|---|---|
| A: Theory | Read the Stoyanova and Yaqoob surveys; write the report outline (section 3.1) with 2–3 bullet points per section; set up Zotero with the reading list |
| B: Testbed | Run Home Assistant + Mosquitto + one simulated device in Docker; capture its MQTT traffic in Wireshark |
| Shared | Split roles; write the one-page case study design: testbed diagram, incident scenario, evidence table (section 4.3); order the ESP32 |

**Done when** you can hand in: the outline, the reading list, the one-page design, and a screenshot of captured MQTT traffic showing a device message (and ideally the cleartext credentials).

### Phase 2 — Theory drafts and complete testbed

| Track | Work |
|---|---|
| A: Theory | Draft the definitions/taxonomy, challenges, and frameworks chapters, including the framework comparison table |
| B: Testbed | Add all simulated devices, the gateway capture, and the attacker container |

**Done when** chapters 2–4 exist as full drafts and every container in section 4.1 starts with one command.

### Phase 3 — Incident and acquisition

| Track | Work |
|---|---|
| A: Theory | Draft open issues and research directions; search for the 5–8 recent papers |
| B: Testbed | Script the incident so it replays identically; dry run and fix capture gaps; run it for real; collect every item in section 4.3 with SHA-256 hashes and custody forms; image the ESP32 if it has arrived |

**Done when** the evidence package is complete and hashed, and the incident script reproduces the same events on a fresh testbed.

### Phase 4 — Analysis and case study chapter

| Track | Work |
|---|---|
| A + B | Analyse each zone (section 4.4); build the unified timeline; write the case study chapter; mark each challenge from chapter 3 as observed, not observed, or worked around |

**Done when** every investigation question in section 4.2 has an answer tied to at least one evidence item.

### Phase 5 — Final deliverables

| Track | Work |
|---|---|
| Shared | Discussion and conclusion; record a full demo run as backup; slides; rehearse the live demo; verify every citation; proofread |

**Done when** the report, slides, live demo, and backup recording are ready.

### If time runs short

Cut in this order, so the core requirement stays intact:

1. The Android emulator and mobile artefacts.
2. The ESP32 (keep it in the report as a described method under future work).
3. Suricata and NetworkMiner (Wireshark and Zeek are enough for the network zone).
4. Extra simulated devices: keep the lock, the motion sensor, and the camera.

Never cut the acquisition with hashing, the unified timeline, or the link between theory chapter 3 and the case study. Those are what the requirement asks for.

Suggested roles: theory lead (survey and frameworks), testbed and scenario builder, acquisition and analysis lead, report and slides editor. Everyone reviews the case study.

## 6. Deliverables

- Report following the outline in section 3.1.
- Slides.
- Demo: recorded run of the incident, acquisition, and the key analysis steps, with a live version if time allows.
- Repository: testbed compose files, device simulators, incident script, analysis scripts and queries.
- Evidence package: captures, images, logs, hash list, chain-of-custody forms.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Testbed takes longer than planned | Start in week 2 with a minimal version; DFRWS dataset as fallback |
| Case study looks artificial because it is simulated | Add one real ESP32 device, and compare against the DFRWS commercial-device case |
| Scope creep (too many devices, protocols, tools) | Fix the scenario in week 4; anything else goes into "future work" |
| Network part too thin for a "Network Forensics" topic | Network zone is the primary analysis; Zeek and Suricata results get their own subsection |
| Legal and ethical issues | All attacks stay inside the isolated lab network; no third-party devices or networks |
| Wrong citation details | Verify every reference against the publisher page before submission |

## 8. Open questions for the lecturer

- What the first checkpoint must contain (proposal, outline, progress demo?).
- Report length.
- Whether a citation style is mandated (default: IEEE).
