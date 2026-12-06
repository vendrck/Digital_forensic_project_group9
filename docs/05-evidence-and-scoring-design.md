# Evidence Ledger, Chain of Custody, and Blind-Analysis Scoring — Design

*Design document. Feeds Phase 3 (acquisition) and Phase 4 (analysis) of PLAN.md. Implements changes 2 and 3 from `04-peer-submissions-review.md`: a hashed evidence ledger with a verify procedure and a one-byte tamper demo, and a sealed ground-truth timeline scored against a blind reconstruction.*

This document specifies two mechanisms. The first, the evidence ledger, records every artefact we collect and lets anyone re-prove that the copies we analysed are the copies we acquired. The second, the blind-analysis protocol, turns "we reconstructed the incident correctly" from an assertion into a measured result by comparing our reconstruction against a timeline the incident script sealed before we looked at any evidence.

Both are deliberately small: everything here is implementable with `sha256sum`, `stat`, `date`, and two short scripts (one Bash collector, one Python scorer). Nothing depends on a tool we have not already listed in PLAN.md section 4.4.

Two conventions hold throughout:

- **All timestamps are UTC**, written in RFC 3339 form with a trailing `Z` (for example `2026-11-28T21:04:17Z`). This matches peer-review signal 2 (timeline in UTC with the timezone stated). Where a value is an *ingestion* or *write* time rather than the time the event actually happened, the field name says so.
- **Originals are never analysed.** Every analysis runs on a working copy; the manifest records the hash of the original, and the working copy is verified against that hash before use.

---

## Part 1 — Evidence Ledger and Chain of Custody

### 1.1 Goals and principles

1. One machine-readable manifest (`evidence/manifest.json`) is the single source of truth for what was collected, by whom, when, how, and with what hash.
2. Every item is hashed with SHA-256 at the moment of acquisition, before any copy or analysis.
3. The manifest is append-only in spirit: custody actions are added over the life of the case, but acquisition facts and the original hash are written once and never edited.
4. The manifest is itself hashed and sealed (section 1.9) so that tampering with the ledger is as detectable as tampering with an item.
5. A verify run (section 1.7) can be executed by anyone, at any time, and either passes cleanly or names the exact item and field that failed.

> Scripts here read the evidence tree and write `manifest.json` and `hashes.sha256` under `evidence/`. They do not touch anything outside the case directory and make no network calls except the explicit acquisition commands (`tcpdump`, `mosquitto_sub`, `docker export`, `esptool`), which read from the isolated lab network only.

### 1.2 Acquisition order — RFC 3227 order of volatility for this testbed

RFC 3227 collects evidence most-volatile first so that the act of collecting slower evidence does not destroy faster evidence. The generic order (registers/cache → routing and ARP, memory → temporary filesystems → disk → remote logs → physical/topology → archival media) maps onto this Docker testbed as four tiers. **Acquire strictly top to bottom.**

| Tier | Volatility | Evidence (item) | Why it is here |
|---|---|---|---|
| 1 | Live wire traffic | **E1** — packet capture at the broker/gateway span | The capture is *already running* before the incident; "acquire" means stop it cleanly and seal the file. The packets themselves are the most volatile data in the system and exist nowhere else once the wire goes quiet. |
| 1 | Volatile broker/network RAM state | **E3a** — current retained MQTT messages (`mosquitto_sub -t '#' -v`); **E2** — ARP cache and DHCP leases on the gateway | Retained messages live in broker memory and are exactly what the attacker clears; the current snapshot is ephemeral. ARP entries age out, DHCP leases expire. |
| 2 | Logs being appended | **E3b** — Mosquitto broker log; **E4a** — `home-assistant.log` | On disk but rotate and are appended live; copy before they roll. |
| 3 | Data at rest (disk) | **E4b** — HA recorder DB `home-assistant_v2.db` and `.storage/auth`; **E5** — simulated-device event logs and container filesystem export | Stable on the config volume; collected after volatile state is safe. |
| 4 | Physical / archival | **E6** — ESP32 flash image (`esptool read_flash`); **E7** — companion-app databases (`adb pull`) | Non-volatile; physical acquisition that can wait. Both optional per PLAN.md. |

Note the ordering consequence we must document in the report: because retained messages (E3a) sit in Tier 1 but the attacker clears them in incident step 4, the *live snapshot* at response time will already be empty. That is expected. The retained messages that matter are reconstructed from E1 (the PUBLISH packets on the wire), and the empty E3a snapshot is itself corroborating evidence that the clear happened. The order of volatility is still correct; it just tells us where the surviving copy lives.

### 1.3 Manifest format (JSON schema)

`evidence/manifest.json` is one object with a `case` header and an `items` array. One array entry per evidence item.

```json
{
  "case": {
    "case_id": "SH-2026-001",
    "title": "Burglary assisted by a compromised smart home",
    "testbed_git_commit": "<sha of the testbed repo at incident time>",
    "incident_run_id": "<run id emitted by incident.py>",
    "timezone": "UTC; all t_* fields are RFC 3339 with trailing Z",
    "manifest_created_utc": "2026-11-28T21:30:00Z",
    "manifest_schema": "evidence-ledger-v1"
  },
  "items": [
    {
      "id": "E1",
      "zone": "network",
      "description": "Full packet capture at the broker/gateway span for the incident window",
      "source_path": "broker netns, interface eth0 (container mosquitto 172.28.0.10)",
      "stored_original": "evidence/E1/capture.pcap",
      "stored_working_copy": "work/E1/capture.pcap",
      "acquisition": {
        "method": "stop the running span capture and seal the pcap",
        "tool": "tcpdump",
        "tool_version": "4.99.4",
        "command": "tcpdump -i eth0 -w /cap/capture.pcap (started pre-incident; SIGINT to stop)",
        "collector": "acq-lead (Member B)",
        "host": "gateway-capture container",
        "t_start_utc": "2026-11-28T20:55:00Z",
        "t_end_utc": "2026-11-28T21:10:42Z",
        "volatility_tier": 1
      },
      "sha256": "<64 hex chars of the original>",
      "size_bytes": 4812390,
      "custody": [
        {
          "t_utc": "2026-11-28T21:11:03Z",
          "actor": "acq-lead (Member B)",
          "action": "acquired",
          "note": "capture stopped, file closed",
          "from": "broker netns",
          "to": "evidence/E1/capture.pcap"
        },
        {
          "t_utc": "2026-11-28T21:11:20Z",
          "actor": "acq-lead (Member B)",
          "action": "hashed",
          "note": "sha256 recorded in manifest and hashes.sha256"
        },
        {
          "t_utc": "2026-11-28T21:40:00Z",
          "actor": "analysis-lead (Member C)",
          "action": "copied",
          "note": "working copy created and verified against manifest hash",
          "to": "work/E1/capture.pcap"
        }
      ]
    }
  ]
}
```

#### Field reference — what produces each field

| Field | Meaning | Produced by |
|---|---|---|
| `id` | `E1`..`En`, stable item identifier | Assigned by hand from the evidence plan (doc 03) |
| `zone` | `network` / `hub` / `device` / `mobile` | By hand |
| `description` | one line, human-readable | By hand |
| `source_path` | where the evidence lived in the testbed (container, interface, volume path) | By hand |
| `stored_original` | path of the sealed original in the package | Collector script |
| `stored_working_copy` | path of the copy analysis runs on | Collector script |
| `acquisition.tool` | tool name | By hand |
| `acquisition.tool_version` | version string | `tcpdump --version`, `mosquitto_sub --help \| head -1`, `esptool version`, `docker --version` — captured into the field |
| `acquisition.command` | exact command run | Echoed verbatim by the collector script |
| `acquisition.collector` | person/role | Script argument (`--collector`) |
| `acquisition.host` | where the command ran | Script argument |
| `acquisition.t_start_utc` / `t_end_utc` | acquisition window | `date -u +%Y-%m-%dT%H:%M:%SZ` taken immediately before and after the acquisition command |
| `acquisition.volatility_tier` | 1–4 per section 1.2 | By hand, from the tier table |
| `sha256` | hash of the **original** | `sha256sum "$f" \| awk '{print $1}'` |
| `size_bytes` | size of the original | `stat -c %s "$f"` |
| `custody[]` | ordered custody actions | Appended by the collector, verify, and analysis steps |

`custody[].action` is drawn from a fixed vocabulary: `acquired`, `hashed`, `copied`, `verified`, `analysed`, `transferred`, `sealed`. Each custody entry carries `t_utc`, `actor`, and `action`; `note`, `from`, and `to` are optional.

### 1.4 Acquisition commands per item

Run in tier order. Each block ends by recording the hash and size into the manifest.

```bash
# Tier 1 ---------------------------------------------------------------
# E1  stop the running capture (it was started before the incident)
docker kill -s INT gateway-capture          # closes capture.pcap cleanly
docker cp gateway-capture:/cap/capture.pcap evidence/E1/capture.pcap

# E3a current retained messages (expected empty post-incident; that is evidence)
mosquitto_sub -h 172.28.0.10 -p 1883 -u <u> -P <p> -t '#' -v -W 3 \
  > evidence/E3a/retained_snapshot.txt

# E2  ARP + DHCP + router state from the gateway
docker exec gateway sh -c 'ip neigh show; echo ---; cat /var/lib/misc/dnsmasq.leases' \
  > evidence/E2/arp_dhcp.txt

# Tier 2 ---------------------------------------------------------------
# E3b Mosquitto broker log
docker cp mosquitto:/mosquitto/log/mosquitto.log evidence/E3b/mosquitto.log
# E4a Home Assistant log
docker cp homeassistant:/config/home-assistant.log evidence/E4a/home-assistant.log

# Tier 3 ---------------------------------------------------------------
# E4b HA recorder DB + auth store
docker cp homeassistant:/config/home-assistant_v2.db evidence/E4b/home-assistant_v2.db
docker cp homeassistant:/config/.storage/auth       evidence/E4b/auth
# E5  device event logs + container filesystem
docker cp door-lock:/var/log/device.jsonl evidence/E5/door-lock.jsonl   # (repeat per device)
docker export door-lock -o evidence/E5/door-lock-fs.tar

# Tier 4 (optional) ----------------------------------------------------
# E6  ESP32 flash
esptool.py --port /dev/ttyUSB0 read_flash 0 ALL evidence/E6/esp32-flash.bin
# E7  companion app
adb pull /data/data/<pkg> evidence/E7/appdata
```

### 1.5 Ledger generation (`scripts/acquire.sh` + `scripts/ledger.py`)

Design, not full code:

- `acquire.sh` wraps each command above. For every item it: records `t_start_utc`, runs the command, records `t_end_utc`, then calls `ledger.py add` with the item id, zone, description, source path, tool, version, command string, collector, host, and the stored path.
- `ledger.py add` computes `sha256` and `size_bytes` of the stored original, writes/updates the item entry in `manifest.json`, appends an `acquired` and a `hashed` custody entry, and appends a `<sha256>  <stored_original>` line to `evidence/hashes.sha256` (the plain format `sha256sum -c` understands).
- `manifest.json` is written with sorted keys and a trailing newline so that re-serialising it is byte-stable (important for sealing, section 1.9).

The flat `hashes.sha256` file is kept deliberately, in addition to the JSON, because `sha256sum -c evidence/hashes.sha256` is a zero-dependency check any examiner can run without our scripts.

### 1.6 Working copies

Before analysis, `ledger.py checkout <id>` copies the original to `work/<id>/`, recomputes the hash of the copy, compares it to the manifest, and on success appends a `copied` custody entry naming the working path. Analysis tools point only at `work/`. The `evidence/` tree is made read-only (`chmod -R a-w evidence/`) after acquisition.

### 1.7 Verify procedure

`scripts/verify.py` (or, minimally, `sha256sum -c`) proves the package is intact.

Steps:

1. Load `manifest.json`.
2. For each item: recompute `sha256sum` and `stat -c %s` of `stored_original`; compare to the manifest's `sha256` and `size_bytes`.
3. Confirm every `stored_original` listed in the manifest exists, and that no extra files sit in `evidence/` that the manifest does not list (detects additions as well as modifications).
4. Verify the manifest seal (section 1.9).
5. Append a `verified` custody entry to each item (timestamp, actor, pass/fail).

Output is a one-line-per-item PASS/FAIL table and a non-zero exit code if anything fails. A failure names the item id, the field (`sha256` / `size_bytes` / `missing` / `unlisted`), the expected value, and the observed value.

Equivalent zero-dependency check:

```bash
cd evidence && sha256sum -c hashes.sha256      # prints "<file>: OK" or "FAILED"
```

### 1.8 Tamper test (the one-byte demo)

This is a reproducible demonstration for the report and demo, run on a **throwaway copy**, never on the real evidence.

```bash
cp evidence/E1/capture.pcap /tmp/tamper/capture.pcap

# Record the original hash
sha256sum /tmp/tamper/capture.pcap

# Flip exactly one byte in the middle of the file
SIZE=$(stat -c %s /tmp/tamper/capture.pcap)
OFF=$(( SIZE / 2 ))
printf '\x00' | dd of=/tmp/tamper/capture.pcap bs=1 seek=$OFF count=1 conv=notrunc

# Recompute: the hash is now completely different
sha256sum /tmp/tamper/capture.pcap
```

Then point `verify.py` at a manifest whose `stored_original` is the tampered file and show it reports:

```
E1  FAIL  sha256   expected <a1b2...>  observed <9f3c...>
```

The demo makes three points: (1) a single changed byte changes the whole digest (avalanche), (2) `size_bytes` alone would *not* have caught an in-place byte flip, which is why we check the hash and not just the size, and (3) because the manifest is itself sealed, an attacker who edits both the file and its manifest hash is still caught by the manifest seal.

### 1.9 Sealing the manifest

After acquisition completes, hash the manifest and record that hash somewhere it cannot be silently rewritten:

```bash
sha256sum evidence/manifest.json > evidence/manifest.json.sha256
git add evidence/manifest.json evidence/manifest.json.sha256 && git commit -m "seal evidence manifest"
```

The git commit (and its own hash) timestamps the seal. `verify.py` step 4 recomputes the manifest hash and compares it to `manifest.json.sha256`. An examiner can independently confirm the seal predates the analysis by checking the commit history. For the report we note that a production system would use an append-only or externally notarised store (the "blockchain-based chain of custody" research direction in PLAN.md section 3.1 item 5); the git commit is the lab-scale stand-in.

---

## Part 2 — Blind Analysis versus Ground Truth

### 2.1 Protocol

The point is to measure the investigation, not to grade it by eye. The flow:

1. **Emit.** `incident.py` runs the staged incident and, as a side effect, writes a complete `ground-truth.json` (section 2.2): every event it caused, with the actor and timing it used. This includes the legitimate owner unlock (the control event).
2. **Seal.** Immediately hash `ground-truth.json` and commit the hash (`sha256sum ground-truth.json > ground-truth.json.sha256`, git commit), exactly as the manifest is sealed. Then move `ground-truth.json` out of the analyst's working tree (a separate `sealed/` directory, or hand it to a team member who is not doing the analysis).
3. **Blind analysis.** The analysis team reconstructs the incident from the evidence package alone, producing `reconstructed.json` (section 2.3). They do **not** open `ground-truth.json`. The sealed hash proves afterwards that the ground truth was fixed before the reconstruction and not edited to match it.
4. **Score.** `scripts/score.py` loads both files, verifies the ground-truth seal, runs the matching rule (section 2.4), and prints the metrics and confusion matrices (section 2.5).
5. **Report.** The scorecard, the owner-vs-attacker result, the single-vs-multi-source table, and the "does not prove" boundaries go into the case-study chapter.

### 2.2 Ground-truth record schema

```json
{
  "schema": "ground-truth-v1",
  "generated_by": "incident.py @ <git sha>",
  "run_id": "SH-2026-001-run07",
  "timezone": "UTC",
  "events": [
    {
      "gid": "G0",
      "t_utc": "2026-11-28T19:12:05Z",
      "actor": "owner",
      "action": "unlock",
      "target": "frontdoor_lock",
      "src": { "host": "homeassistant", "ip": "172.28.0.20", "mac": "02:42:ac:1c:00:14", "mqtt_clientid": "homeassistant" },
      "via": "HA UI (authenticated user session)",
      "evidence_expected": ["E4a", "E4b"],
      "notes": "Legitimate control event. Originates from HA, carries an auth context_user_id."
    },
    {
      "gid": "G1",
      "t_utc": "2026-11-28T21:01:30Z",
      "actor": "attacker",
      "action": "scan",
      "target": "subnet-172.28.0.0/24",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": null },
      "evidence_expected": ["E1", "E2"],
      "notes": "nmap SYN scan"
    },
    {
      "gid": "G2",
      "t_utc": "2026-11-28T21:03:10Z",
      "actor": "attacker",
      "action": "credential_capture",
      "target": "broker",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": null },
      "evidence_expected": ["E1"],
      "notes": "Sniffs cleartext MQTT CONNECT. Passive — single-source by nature."
    },
    {
      "gid": "G3",
      "t_utc": "2026-11-28T21:05:00Z",
      "actor": "attacker",
      "action": "disable",
      "target": "motion_sensor",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": "atk-cli" },
      "evidence_expected": ["E1", "E4b", "E5"]
    },
    {
      "gid": "G4",
      "t_utc": "2026-11-28T21:05:20Z",
      "actor": "attacker",
      "action": "disable",
      "target": "camera",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": "atk-cli" },
      "evidence_expected": ["E1", "E4b", "E5"]
    },
    {
      "gid": "G5",
      "t_utc": "2026-11-28T21:06:02Z",
      "actor": "attacker",
      "action": "unlock",
      "target": "frontdoor_lock",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": "atk-cli" },
      "evidence_expected": ["E1", "E4b", "E5"],
      "notes": "Same action+target as G0 but a different actor. The owner/attacker discrimination case."
    },
    {
      "gid": "G6",
      "t_utc": "2026-11-28T21:07:15Z",
      "actor": "attacker",
      "action": "clear_retained",
      "target": "broker",
      "src": { "host": "attacker", "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": "atk-cli" },
      "evidence_expected": ["E1", "E3a"],
      "notes": "Zero-length retained PUBLISH. E3a snapshot should be empty (negative corroboration)."
    }
  ]
}
```

Field semantics: `t_utc` is the true event time; `actor` is `owner` or `attacker`; `action` is from a fixed vocabulary (`scan`, `credential_capture`, `brute_force`, `disable`, `unlock`, `clear_retained`); `target` is a normalised subject id; `src` carries the network/identity facts an investigator would try to recover; `evidence_expected` lists the item ids where a trace *should* appear, which lets us later check evidence coverage and flag single-source events.

### 2.3 Reconstructed-event schema

The analyst produces one entry per event they believe happened. It mirrors the ground truth and adds the evidence that *actually* supported the claim, so each reconstructed event is traceable (peer-review signal 4).

```json
{
  "schema": "reconstructed-v1",
  "events": [
    {
      "rid": "R1",
      "t_utc": "2026-11-28T21:06:03Z",
      "actor": "attacker",
      "action": "unlock",
      "target": "frontdoor_lock",
      "src": { "ip": "172.28.0.66", "mac": "02:42:ac:1c:00:42", "mqtt_clientid": "atk-cli" },
      "evidence_actual": [
        { "item": "E1", "locator": "pcap frame 1423, MQTT PUBLISH home/frontdoor_lock/set" },
        { "item": "E4b", "locator": "states row id 884, entity lock.frontdoor, context_user_id NULL" },
        { "item": "E5", "locator": "door-lock.jsonl line 57" }
      ],
      "actor_basis": "src ip/clientid not HA; HA state change has no auth context_user_id",
      "confidence": "high"
    }
  ]
}
```

`t_utc` is the analyst's best estimate of the event time. Where only an ingestion/write time is available (for example a recorder-DB row), the analyst records that and the scorer treats it under the relaxed tolerance (section 2.4). `evidence_actual` is the claim-to-evidence trace: item id plus a locator (frame number, DB row id, log line).

### 2.4 Matching rule

A reconstructed event `R` **matches** a ground-truth event `G` when all of:

1. **action matches** — `R.action == G.action` after normalisation (synonyms folded: `brute_force` and `credential_capture` both normalise to the credential-access class; `unlock` stays distinct).
2. **target matches** — `R.target == G.target` after normalisation (`motion_sensor`, `motion`, `motion_hall` fold to one id via a small alias map fixed before scoring).
3. **time within tolerance** — `|R.t_utc − G.t_utc| ≤ Δ`.

`Δ` has two values, chosen for this testbed where every container shares the host clock (so true skew is zero and any error is write/ingestion latency, not clock drift):

- **Δ = ±5 s** for events whose time comes from a packet or a log line (E1, E3, E5) — these carry the real event time.
- **Δ = ±120 s** for events whose only timestamp is a database write time (E4b recorder rows), because the recorder can batch writes after the state change. The analyst flags such events; the scorer applies the relaxed window to them.

**Actor is deliberately NOT part of the match condition.** If actor were required, a correct event with the wrong actor would count as both a false negative and a false positive, double-penalising it and hiding the fact that we found the event. Instead, actor correctness is scored separately as attribution accuracy (section 2.5), which is the metric that actually captures the owner-vs-attacker question.

**One-to-one assignment.** A ground-truth event matches at most one reconstructed event and vice versa. When several candidates satisfy all three conditions (notably G0 and G5, both `unlock` + `frontdoor_lock`, within their windows), assign greedily by smallest time difference, then remove both from the pool. This prevents one reconstructed unlock from matching both unlock events.

After assignment:

- **TP** = assigned (G, R) pairs.
- **FP** = reconstructed events with no assignment (we claimed something that did not happen, or mis-typed it).
- **FN** = ground-truth events with no assignment (we missed it).

### 2.5 Metrics

All computed by `scripts/score.py` from the assignment above.

**Detection precision / recall / F1** (did we find the events, regardless of attribution):

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2·P·R / (P + R)

**Event-type confusion matrix.** Rows = ground-truth `action`; columns = reconstructed `action`, plus a `MISSED` column (FN) and a `SPURIOUS` row (FP with no GT counterpart). The diagonal is correct-type detections. This yields per-type precision and recall (e.g. we may detect `unlock` perfectly but miss `credential_capture`), which is more honest than a single aggregate and mirrors Group 11's per-rule precision/recall.

```
                      reconstructed →
ground truth ↓   scan  cred  disable  unlock  clear  MISSED
scan               1     .      .        .      .       0
credential         .     1      .        .      .       0
disable            .     .      2        .      .       0
unlock             .     .      .        2      .       0
clear_retained     .     .      .        .      1       0
SPURIOUS           0     0      0        0      0
```

**Per-event correctness.** For each TP pair, a field-level check: `actor` correct?, `target` correct (always true by construction of the match)?, time within the *tight* ±5 s window?, and `src` fields (`ip`, `mac`, `mqtt_clientid`) correct where the ground truth has them. Reported as a per-event table and an aggregate "fields correct / fields checked" fraction.

**Attribution accuracy (owner vs attacker).** Over the TP pairs that carry an actor, a 2×2 confusion matrix:

```
                 predicted owner   predicted attacker
actual owner           TN?                FP_attr
actual attacker        FN_attr            TP_attr
```

Attribution accuracy = correct actor labels / TP pairs with an actor. The decisive cell is the pair {G0 owner-unlock, G5 attacker-unlock}: getting both labels right is the whole point of the control event, and this metric reports it as a number rather than a claim.

`score.py` reads `ground-truth.json` and `reconstructed.json`, verifies the ground-truth seal first (refuses to score if the seal fails), runs the assignment, and prints: the P/R/F1 line, the event-type confusion matrix, the per-event correctness table, the attribution confusion matrix, and a coverage note (how many events were single-source, from section 2.8). Pure standard-library Python; no dependencies.

### 2.6 Owner-versus-attacker discrimination

G0 and G5 are the same action on the same target. The reconstruction must separate them from evidence alone. The discriminators, in order of strength:

1. **Origin host / identity.** The owner's unlock is issued by Home Assistant: in E1 the MQTT PUBLISH to `home/frontdoor_lock/set` comes from the HA container (172.28.0.20, HA's client id); the attacker's comes directly from 172.28.0.66 with client id `atk-cli`.
2. **HA auth context.** In E4b the owner's state change carries a `context_user_id` linked to an authenticated user session in `.storage/auth` and `home-assistant.log`; the attacker's state change, driven straight through the broker, has a null/absent user context.
3. **Time and correlation.** The owner's unlock is earlier in the evening, in isolation; the attacker's sits in a cluster with the scan, credential capture, sensor/camera disables, and retained-message clear.

The report must state plainly (and the "does not prove" section repeats) that these discriminators attribute an event to a **host and credential**, not to a person, and that IP, MAC, and client id are all spoofable.

### 2.7 Single-source versus multi-source claims

Each reconstructed claim is tagged by how many independent evidence zones support it. Multi-source claims are stronger; single-source claims must be labelled as such in the findings table.

| Event | Supporting evidence | Independence | Strength |
|---|---|---|---|
| G1 scan | E1 (SYN scan) + E2 (new MAC/IP in ARP/DHCP) | E1 and E2 are independent captures | Multi-source |
| G2 credential capture (sniffing) | E1 only | Passive sniffing leaves no second trace | **Single-source** |
| G2 if brute force instead | E1 (repeated CONNECT) + E3b (failed CONNACKs in broker log) | Independent | Multi-source |
| G3/G4 disable sensor/camera | E1 (PUBLISH) + E4b (state change) + E5 (device log) | Three zones | Multi-source |
| G5 attacker unlock | E1 (PUBLISH) + E4b (state change) + E5 (device log) | Three zones | Multi-source |
| G0 owner unlock | E4b (state + auth context) + E4a (HA log) | Both from the hub zone | **Single-zone** (two files, one zone — note the weaker independence) |
| G6 clear retained | E1 (zero-length retained PUBLISH) + E3a (empty retained snapshot) | Positive + negative corroboration | Multi-source |

Note the subtlety for G0: the owner unlock is corroborated by two *files* but both live in the hub zone, so a compromise of the hub would affect both. We record it as single-zone, which is weaker than the attacker-unlock claim that spans network, hub, and device. Suricata alerts derived from E1 do **not** count as independent corroboration of E1, because they are computed from the same packets.

### 2.8 What this does NOT prove

The boundaries, to be stated explicitly in the report (peer-review signal 3, Group 12's "what this does not prove" slide):

1. **Simulation, not commercial reality.** All devices except the optional ESP32 are Python MQTT scripts. Timings, protocol quirks, and firmware artefacts differ from real products. Results transfer in *method*, not in exact artefact.
2. **Cleartext by design.** The broker runs plain MQTT with weak credentials on purpose. Real deployments using TLS would make the network zone far harder; our strong E1 results do not generalise to encrypted traffic.
3. **Synchronised clocks.** Every container shares the host clock, so our ±5 s matching window is optimistic. A real investigation faces clock skew between devices, hub, and capture point; the method would need per-source clock-offset estimation that this testbed does not exercise.
4. **Attribution is to a host and credential, not a person.** IP, MAC, and MQTT client id are all spoofable; `context_user_id` proves an authenticated session, not who sat at the keyboard.
5. **The ground truth bounds what we can measure.** Precision and recall are computed against a *known script*. A high score proves the method reconstructs a staged incident we designed; it does not prove the method would catch a novel technique absent from the script. There is no measurement of detection for attack types we never staged.
6. **Passive actions may be unprovable.** Pure sniffing (G2) is single-source and, in a TLS deployment, might leave no recoverable trace at all; absence of evidence for it is not evidence it did not happen.
7. **The cover-up is only partially reconstructable.** We recover the retained-message clear because the capture was already running. Had capture not been in place before the incident (the realistic "no readiness" case), the clear would have left only a gap. The result depends on forensic readiness that most homes lack.

---

## Part 3 — How this feeds the phases

- **Phase 3 (acquisition):** `incident.py` emits and seals `ground-truth.json`; `acquire.sh`/`ledger.py` collect items in the Part 1 tier order and build the sealed `manifest.json`; the tamper demo is recorded. Done-when: `verify.py` passes and both seals are committed.
- **Phase 4 (analysis):** blind reconstruction → `reconstructed.json` with per-claim evidence locators; `score.py` produces the scorecard, confusion matrices, attribution result, and single-vs-multi-source table. Done-when: every investigation question in doc 03 is answered by a claim tied to at least one verified evidence item, and the scorecard is in the case-study chapter.
- **Report:** the manifest, verify/tamper procedure, scorecard, owner-vs-attacker confusion matrix, corroboration table, and the "does not prove" list become the evidence-integrity and evaluation sections, satisfying peer-review signals 1–4 and 6.
