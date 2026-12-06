## 2 Definitions and Taxonomies

### 2.1 Reference Architecture of an IoT System

Forensic work on the Internet of Things depends on a shared picture of where data is generated, transported and stored, so this report adopts the three-layer architecture that recurs in the surveys of the field [1], [2]. The perception layer contains the sensors and actuators that observe or change the physical world, such as motion detectors, cameras, smart plugs, locks and thermostats. The network layer carries their data over short-range and low-power links (Wi-Fi, Zigbee, Z-Wave and Bluetooth Low Energy) and over IP-based application protocols such as MQTT and CoAP. The application layer contains the hub or gateway, the vendor cloud and the companion mobile application, where data is aggregated, interpreted and presented to the user. Each layer holds a different kind of trace, and an investigation that examines only one of them sees only a fraction of the events that took place [3].

### 2.2 Definition of IoT Forensics and the Zone Models

Zawoad and Hasan define IoT forensics as the union of three established branches of the discipline, namely device-level forensics, network forensics and cloud forensics [8]. The definition is useful because it explains why no single existing toolset suffices. A smart-home incident leaves traces in the firmware and local storage of devices, in packets exchanged inside and outside the home, and in the accounts and logs that the vendor maintains on remote servers [4].

Oriwoh et al. express the same idea in spatial terms with the 1-2-3 zone model [7]. Zone 1 is the internal network, which contains the devices and the local hub. Zone 2 is the middle or perimeter region, which includes the gateway, the router and the firewall. Zone 3 is the external region, which includes the cloud services and every other network that the devices contact. The authors pair this model with a "Next-Best-Thing" principle: when the ideal source of evidence is not available, the investigator turns to the nearest device or network element that holds a related record [7]. This report uses the same logic when it later compares what can be recovered from each part of the environment. To keep two distinct ideas apart, it refers to the network, the hub and the devices as **source categories** of evidence, and reserves the word zone for Oriwoh's internal, perimeter and external regions. The case study in Chapter 6 draws its evidence from source categories that all sit within the internal zone, so it does not examine the perimeter or external zones, and any claim it makes is scoped accordingly.

### 2.3 Comparison with Traditional Digital Forensics

Traditional digital forensics assumes that an investigator can seize a computer or a phone, create a bit-for-bit image of its storage and analyse a recognisable file system. IoT environments weaken each of these assumptions, as the comparison in Table 2.1 summarises. The table is based on the contrasts drawn in the surveys by Stoyanova et al. [1], Hou et al. [3] and Servida and Casey [6].

Table 2.1. Traditional digital forensics compared with IoT forensics.

| Aspect | Traditional digital forensics | IoT forensics |
|---|---|---|
| Evidence sources | Computers, servers, phones, removable media | Constrained devices, hubs, mobile apps, network traffic, vendor cloud |
| Volume | Large but concentrated on a few devices | Small per device, large in aggregate and across time |
| Formats | Standard file systems and well-known artefact formats | Proprietary firmware, flash layouts and message formats |
| Ownership | Usually one owner, with the device in custody | Shared between users, device vendors and cloud providers |
| Volatility | Disk contents are persistent; memory is the main volatile source | Little storage, frequent overwriting, and state held only in RAM or in transit |
| Scene boundary | A defined physical machine or account | Diffuse; extends from the room to the vendor's servers |

The consequence of these differences is that acquisition in the IoT setting is rarely a single imaging step. It is a coordinated collection from several parties, and the order and speed of that collection decide which evidence survives [6].

### 2.4 Taxonomy Axes Used in This Report

The surveys classify the literature along several dimensions [1], [2]. This report combines five of them so that the later chapters and the case study can refer to evidence consistently. The first axis is the forensic phase, which follows the collection, examination, analysis and reporting sequence of NIST SP 800-86 [22]. The second is the evidence source, meaning the device, the network, the hub or the cloud. The third is the investigation zone defined by the 1-2-3 model [7]. The fourth is the application domain, such as smart home, healthcare, industrial or vehicular settings, which changes both the evidence available and the legal constraints [2], [5]. The fifth is the acquisition mode, which distinguishes live acquisition from a running system from post-mortem analysis of a device that has been powered down or isolated [1].

These axes are not independent. A live acquisition is typically needed for volatile network and memory evidence in the internal zone, whereas a device that has been powered down or isolated calls for post-mortem acquisition. Acquisition mode is defined by the state of the source when the data is collected, so the later examination of a cloud export obtained from a vendor is an offline analysis step rather than a mode of acquisition in its own right. Treating them together allows the report to state precisely which kind of evidence a particular method can reach, and which kind it misses. The IoT-specific risk considerations published by NIST also stress that the number and diversity of connected devices complicate any uniform handling of data [25], which supports the decision to keep the taxonomy explicit.
