% IoT Forensics: A Smart Home Case Study
% Network Forensics (HUST IT4450E) - Ha Minh Phong - Nguyen Dinh Khanh Nguyen
% 2026-12-26

# Why IoT forensics

- Connected devices are present at incidents as witnesses, tools, or targets.
- Evidence is split across device, network and cloud, in proprietary formats, and is often overwritten within seconds.
- Classical forensics assumes a seizable disk with a standard file system; IoT breaks that assumption.
- This project: survey the field, then investigate a staged smart-home burglary end to end.

# Zones and source categories

- Oriwoh's 1-2-3 model splits the scene into zones: internal (devices, hub), perimeter (gateway, router), external (cloud).
- Our case stays inside the internal zone and draws on three source categories of evidence:
- Network: the traffic between devices (our primary focus; this is a network-forensics course).
- Hub: the broker and Home Assistant, with their logs and state history.
- Devices: each device's own event log and filesystem.
- Claims are corroborated across source categories.

# The main challenges (Chapter 3)

- Identification: unclear scene boundary across many small devices.
- Acquisition: no standard interface; proprietary hardware; volatile data overwritten fast.
- Network: encrypted and proprietary protocols; often no capture in place beforehand.
- Analysis: heterogeneous formats, volume, clock skew across sources.
- Legal: chain of custody, admissibility, privacy.

# Frameworks, and why we used NIST SP 800-86

- Most IoT frameworks (1-2-3 Zones, FAIoT, DFIF-IoT, FSAIoT, FoBI, Probe-IoT/FIF-IoT, IoTDots) are conceptual; few span device, network and cloud evidence with a working procedure.
- The field lacks a validated, end-to-end method.
- We follow NIST SP 800-86 (collect, examine, analyse, report), order collection by RFC 3227, and apply each phase to the three source categories.

# The testbed

- All in Docker on one isolated bridge (`172.28.0.0/24`).
- Mosquitto broker (plain MQTT, weak passwords, insecure on purpose), Home Assistant hub, five simulated devices, an attacker host.
- A capture container sniffs the whole bridge, so it sees every flow, not just traffic to the broker.
- One-command bring-up and teardown.

# The staged incident

- G0: owner unlocks the door through Home Assistant (the legitimate control event).
- G1: attacker scans the subnet.
- G2: attacker brute-forces the broker (fails, then succeeds).
- G3/G4: attacker disables the motion sensor and camera.
- G5: attacker unlocks the door directly through the broker.
- G6: attacker clears retained messages to cover tracks.

# Acquisition and chain of custody

- Fifteen evidence items collected in RFC 3227 volatility order: 2 network, 7 hub, 6 device (the recorder database is hashed with its write-ahead log and the auth store).
- Each item hashed with SHA-256 at collection into a sealed manifest, plus a plain `hashes.sha256` anyone can check; post-seal custody is kept in a separate log so the seal stays intact.
- Verification passes on all fifteen items and the seal; a one-byte tamper flips a byte and the whole digest changes.
- Analysis runs only on verified working copies; originals are never touched.

# The analysis pipeline

- Network: `tshark` recovers cleartext credentials and every command; Suricata flags the scan and the CONNECTs.
- Hub: the Home Assistant recorder DB gives the lock state history; the broker log records the failed logins.
- Device: each device's own event log confirms the commands locally.
- All sources merged into one UTC timeline (915 rows), then reconstructed into event claims with evidence locators.

# Result: a measured reconstruction

- The reconstruction was scored against a ground truth sealed before analysis began.
- All seven events recovered: precision 1.00, recall 1.00, F1 1.00.
- Attribution correct for all seven, including the two unlocks that differ only in who issued them.
- The score is a checkable number, not an asserted narrative.

# Finding: owner vs attacker

- The owner's unlock is published from the Home Assistant host; the attacker's from `172.28.0.66`.
- The recorder stores a user context on the owner's unlock that links it to the authenticated owner account in the auth store; the attacker's unlock carries none.
- The script attributes each unlock by its network source, then independently verifies against the HA user ID; both checks agree, confirming the attribution across two source categories.
- Attribution identifies a host and a credentialed session, not a person; addresses and client identifiers can be spoofed.

# Finding: the cover-up

- The attacker cleared the retained state of all five devices.
- The retained-message snapshot shows the five state topics empty afterwards, while discovery configs survive.
- The clear is recorded independently in the broker log and the packet capture, and the earlier unlock survives in the recorder and device logs.
- A post-incident snapshot alone cannot establish who cleared the state or when; the two running records can, which is where forensic readiness matters.

# What this does not prove

- The broker is plaintext by design; results do not transfer to TLS-encrypted traffic.
- The analysis assumes logging and capture were running beforehand; without forensic readiness the cover-up would leave only an erased snapshot.
- All five devices in the scored run are simulated, so artefacts transfer in method, not in exact form.
- Shared host clock hides real clock skew.
- The reconstruction is scenario-aware of a known, staged incident; the 7/7 score does not measure detection of unseen techniques.

# Future work

- Repeat with TLS enabled and attempt recovery from encrypted traffic features.
- Add a real device (ESP32) for genuine physical acquisition.
- Introduce clock skew to exercise timeline alignment.
- Forensic readiness by design, Matter multi-admin acquisition, and LLM-assisted triage.

# Conclusion

- A smart-home intrusion staged and investigated end to end across three source categories, under a verifiable chain of custody.
- Full attack recovered, owner and attacker separated, cover-up exposed by the broker log and the packet capture.
- NIST SP 800-86 applies cleanly to a consumer smart home, though only the internal zone was examined.
- The results depend on conditions real homes rarely provide; closing that gap is a matter of forensic readiness.

# Demonstration

- `scripts/demo.sh` runs the whole case end to end with one command:
- reset → testbed → incident → acquire → verify + tamper → analyse → score → report.
- Output: a sealed evidence package and `analysis-out/report.html`.
