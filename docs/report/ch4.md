## 4 Forensic Approaches and Frameworks

### 4.1 General Standards Extended by IoT Frameworks

Most IoT-specific proposals build on guidance written for conventional systems, so the general standards form the starting point for any comparison. NIST SP 800-86 describes forensics as a four-phase process of collection, examination, analysis and reporting, and places it inside incident response [22]. ISO/IEC 27037 sets out guidelines for the identification, collection, acquisition and preservation of digital evidence, while ISO/IEC 27043 describes the wider principles and processes of an incident investigation [23]. RFC 3227 contributes the order of volatility, which instructs the collector to gather the most short-lived data first and to document every step [24]. Together these documents define what a sound investigation must achieve, namely that evidence is identified, preserved without alteration and handled in a documented sequence. None of them, however, says how to reach data inside a constrained device or a vendor cloud, which is the gap that the IoT frameworks attempt to fill [1], [3].

### 4.2 IoT-Specific Frameworks

The earliest proposal is the 1-2-3 Zones and Next-Best-Thing approach of Oriwoh et al., which partitions the environment into internal, perimeter and external zones and directs the investigator to the closest available evidence source [7]. Zawoad and Hasan introduce FAIoT, a forensics-aware ecosystem that places evidence preservation and access mechanisms into the IoT infrastructure itself, so that investigators do not depend on the devices alone [8]. Perumal et al. describe a top-down model that proceeds from the overall investigation to the individual devices [9], and Kebande and Ray propose DFIF-IoT, a generic framework that combines proactive and reactive processes in the manner of ISO/IEC 27043 [10]. Zia et al. argue that one model cannot suit every deployment and therefore present an application-specific model whose steps depend on the domain [12].

A second group concentrates on how evidence is obtained and protected. Meffert et al. propose FSAIoT, a controller-based system that collects device state through three acquisition modes, controller-to-device, controller-to-cloud and controller-to-controller, and thereby reaches evidence held on devices, in vendor clouds and on other controllers [11]. Al-Masri et al. place analysis in the fog layer, close to the devices, to reduce the delay and volume of data that must travel to the cloud [13]. Hossain et al. present Probe-IoT and its fuller companion FIF-IoT; FIF-IoT collects and acquires evidence and records its handling on a public digital ledger, implemented as a prototype, so that the chain of custody can be verified independently [14], [15]. Finally, Babun et al. describe IoTDots, which collects application and sensor activity in smart environments to reconstruct what occurred; it is available as a preprint, and its published successor is a later system by the same group [16].

Table 4.1 compares these frameworks on the zones they address, the forensic phases they cover, their level of validation and their principal limitation. The entries reflect the descriptions given by the original authors and by the surveys [1], [3], and they are summarised at a coarse level.

Table 4.1. Comparison of IoT-specific forensic frameworks.

| Framework | Zones covered (device / network / cloud) | Forensic phases covered | Validated or conceptual | Key limitation |
|---|---|---|---|---|
| 1-2-3 Zones and Next-Best-Thing [7] | Device, network, cloud (zone model) | Identification and collection | Conceptual | No concrete acquisition procedure or tool support |
| FAIoT [8] | Device, cloud | Preservation, evidence access and monitoring | Conceptual architecture | Requires changes to the ecosystem; not usable on existing devices |
| Top-down model [9] | Device, network | Investigation from planning to reporting | Conceptual | General steps without evidence-specific guidance |
| DFIF-IoT [10] | Device, network, cloud | Proactive, reactive and post-investigation processes | Conceptual | Generic; no implementation reported |
| FSAIoT [11] | Device, cloud (through controllers) | Collection of device, cloud and controller state | Practical approach, three acquisition modes demonstrated | Depends on controllers or interfaces that expose device state |
| Application-specific model [12] | Depends on the application | Investigation phases tailored per domain | Conceptual | Requires a separate model for each domain |
| FoBI [13] | Device, network (fog) | Collection and analysis near the edge | Proposed framework | Relies on fog infrastructure that homes seldom have |
| Probe-IoT [14] | Evidence handling across zones | Preservation and chain of custody | Conceptual (short paper) | Brief description with little evaluation |
| FIF-IoT [15] | Evidence handling across zones | Collection, acquisition and chain of custody | Prototype-based | Integrity depends on a public ledger, with storage and privacy costs |
| IoTDots [16] | Application and device activity | Collection and analysis of events | Preprint, evaluated on smart-home apps | Preprint status; tied to supported app platforms |

### 4.3 Selection of the Framework for the Case Study

Two observations follow from Table 4.1. The first is that most proposals remain conceptual, and only a minority describe a prototype that was run against real or emulated devices [1], [3]. The second is that few frameworks span all three zones with an operational procedure, since the zone-oriented models give structure but not technique, while the acquisition-oriented work gives technique for one or two source categories but stops short of a procedure that runs from identification through to reporting. This pattern is consistent with the conclusion of the surveys that the field lacks a validated, end-to-end method [1], [4].

For this reason the case study does not adopt any one IoT framework as its procedure. It follows the four phases of NIST SP 800-86 [22], orders collection by RFC 3227 [24], and applies each phase to the three source categories of evidence, the network, the hub and the devices, which all sit within the internal zone of the 1-2-3 model [7], so that every source category has an identified acquisition method and a documented order. The ledger-based ideas of Probe-IoT and FIF-IoT [14], [15] are not implemented, but the hashing and custody records that the case study keeps address the same integrity requirement in a simpler way.
