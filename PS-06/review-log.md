# PS-06 review log

How the idea changed from version 0 to version 3. Each round lists the flaws, the evidence, the ideas considered and what changed. The final text is in [abstract.md](abstract.md).

| Version | Core idea | Why it was not good enough |
|---|---|---|
| 0 | Scan everything, then compare code, configuration and endpoint | Claimed novelty that does not exist |
| 1 | Reuse detectors, reconcile them, verify supplier CBOMs | Three technical assumptions failed when tested |
| 2 | Evidence kinds, full endpoint enumeration, two queues, ask only useful questions | Too many headline ideas, and one benefit was overstated |
| **3** | **Typed contradictions as the one core idea, everything else supports it** | Final |

## Version 0

> A tool scans source, binaries, containers, configuration and endpoints into one CycloneDX 1.7 CBOM. Our main innovation is a three-way comparison **that no existing tool performs**: what the code declares, what the configuration allows, and what the endpoint **actually negotiates**. Each asset gets a **risk score** and a rank. We will measure precision and recall **on a planted test environment**.

The bold phrases are the ones that did not survive.

## Round 1: is it new?

**Flaws found**

| Flaw | Evidence |
|---|---|
| "No existing tool" is false as written | CyberSeQ's guide already grades an asset "Confirmed" when two independent methods agree. CipherIQ markets configuration-versus-runtime drift, although its public code showed no such feature. |
| Wide scanning is not special | `qryx` already covers code, configuration, binaries, containers and live TLS and SSH, under Apache-2.0. |
| Better source-code detection is a poor goal | In the BF-CBOM study, 11 of 14 generators passed its basic test, and the best scored F1 of 0.97 to 0.99. |
| The Indian requirement was missing | CERT-In's guideline of July 2025 (Table 9 and section 8.4) lists minimum CBOM elements. It says suppliers must provide a CBOM and buyers must align their own with it. |

**Ideas considered**

| Idea | Decision |
|---|---|
| Build only the layer that reconciles detectors | **Kept.** It is also exactly what the PS says must be our own work. |
| Check a supplier's CBOM against evidence | **Kept, but not as the headline.** Projects such as TriBOM already do this for IoT firmware. |
| Export mapped to CERT-In's minimum elements | **Kept.** Low effort and specific to India. |
| AI model to detect cryptography | **Dropped.** Rule-based tools already do well, and every entry needs evidence. |
| Zero-knowledge proofs over the CBOM | **Dropped.** They prove facts about the list, not that the list matches reality. |

**Version 1**

> Existing detectors feed one engine that normalises their findings and compares code, configuration, the negotiated endpoint result and the supplier's CBOM. Mismatches become findings. Output is CycloneDX 1.7 mapped to CERT-In's minimum elements, with one ranked backlog.

## Round 2: does it work technically?

I tested the assumptions with small throwaway scripts, now in [checks](checks/). They used localhost and temporary files only.

**Test 1, TLS endpoints** (OpenSSL 3.6.5, TLS 1.3, three local servers)

| Server allows | Modern client sees | Older client sees | Full enumeration |
|---|---|---|---|
| Hybrid, X25519, P-256 | X25519MLKEM768 | X25519 | All three |
| Hybrid only | X25519MLKEM768 | Connection refused | Hybrid only |
| X25519, P-256 | X25519 | X25519 | Both classical groups |

One handshake says the first server is quantum-safe. It still accepts classical key exchange. "What the endpoint negotiates" depends on who is asking, so the tool must list everything the endpoint accepts.

**Test 2, binaries** (one Kali Linux install, five well-known constants)

- A static program that only uses SHA-256 also contained the AES, P-256 and Blowfish constants.
- A dynamic program that uses SHA-256 contained no constants at all. Its imported function names gave it away.
- Of 596 programs in `/usr/bin`, 54 link a crypto library. Constant matching flagged 8 of those 54.

Constant matching alone both over-reports and under-reports. Imported functions must come first, and a constant only proves "present".

**Flaws found**

| Flaw | Fix |
|---|---|
| One handshake is not proof | Enumerate every group and algorithm the endpoint accepts |
| Constants do not prove use | Record the kind of evidence, and use imports first |
| Business service and data class cannot be scanned | A short owner file per service |
| One score mixes two different threats | Two queues. Recorded traffic can be decrypted later, but a past signature cannot be forged retroactively in the same way |
| RSA may encrypt or sign, and the replacement differs | Map by function: key establishment to FIPS 203, signatures to FIPS 204 or 205 |
| Line numbers shift and create false changes | A stable identity that ignores line moves |

**Ideas considered**

| Idea | Decision |
|---|---|
| Show rank as a range when facts are missing, and ask only questions that could change the top 10 | **Kept for now.** In my first simulation, a 200-asset estate needed only 26 to 39% of the missing facts. |
| Kernel-level (eBPF) monitoring of real use | **Dropped.** Kernel-dependent, a large effort, and open tools exist. |
| Automatic code fixes | **Dropped.** The PS says the backlog is decision support only. |

**Version 2**

> Each entry climbs an **evidence ladder**: present, linked, called, configured, accepted. Endpoints are fully enumerated. Two queues separate key exchange from signatures. Ranks are shown as ranges, and a **question planner** asks only what could change the top 10.

## Round 3: would it survive the jury?

**Flaws found**

| Flaw | Evidence | Fix |
|---|---|---|
| The question planner was oversold | With facts held per service, as in real life, it still asked 82% of questions on 100 assets. The saving grew with size: 64% asked on 300 assets, 41% on 1,000. | Moved to Beta, for large estates only |
| A "ladder" is the wrong picture | "Configured" is not stronger than "called". They are different views. | Store which kinds of evidence exist, not one level |
| Exact ranks give false precision | With weights changed by up to 20%, the exact top-10 order survived in 2% of simulated runs. 94% of assets kept their tier and none jumped two tiers. | Show tiers, with a reason code for every rank |
| Testing on our own lab proves little | We would be grading our own homework | Public ground truth, a teammate plants the lab, rules frozen first |
| The gain over the baseline could look inflated | The baseline's docs do not claim binary or endpoint scanning | Report those source types separately |
| Too many innovations | A jury remembers one | Typed contradictions lead, and the rest support them |
| The CBOM itself is sensitive | CERT-In asks for encryption, access control and integrity | Signed, access-controlled reports with no private key material |
| Migrating in the wrong order breaks connections | Clients must be able to verify a new signature before servers use it | Order by dependency: verifiers first, classical fallback off last |

**New idea that came out of this round:** contradictions also prove completion. After a fix, the next scan must show that the hidden fallback has closed. That turns the CBOM from a list into a progress check.

**Version 3** is the text in [abstract.md](abstract.md).

## Final check: the novelty claim, tested again

Before closing, I looked for the tools closest to the final idea. This narrowed the claim.

| Found | What it already does | What it does not do |
|---|---|---|
| CryptoClaim (SafeIoT hackathon, MIT) | Compares a declared CBOM with loaded libraries, live TLS probes and a runtime monitor. Labels include "contradicted" and "undeclared". | Does not read source code. Its probe has no post-quantum groups. |
| CBOM-Lens (Apache-2.0) | Work marked done in December 2026 records every TLS group an endpoint accepts | Merges sources into one CBOM without comparing them |
| `quantum-cbom` | Its README promises multi-source discovery and a fallback check | The scanner and the checker we opened are unfinished stubs |
| Paper arXiv 2609.07849 | Argues that "declared" and "delivered" differ, and that no single client can prove an endpoint is safe | Does not compare source code, configuration and endpoint |
| `cbomctl` | Reports where national policies disagree about one CBOM | Does not scan code or endpoints |

**What changed:** endpoint enumeration moved from "our own work" to "reused". "Undeclared crypto" and "unproven claim" are no longer presented as new on their own. The title no longer promises to "prove" what is in use, because the tool shows evidence and not proof of every use. The claim is now only the comparison of source code, configuration and live endpoint with each other.

The paper also helps the case. It reports that a one-word change in an nginx setting altered what clients received while the CBOM stayed the same.

## Check against the problem statement

| PS-06 asks for | Covered by |
|---|---|
| Source in three languages, binaries, containers, configuration, IaC, TLS and SSH, certificates and keystores | Collect step. Keystores: public details only. |
| Normalisation with file, line and confidence | Normalise step. Confidence comes from the number of independent views. |
| Relationship graph to service and data class | Link step, with an owner file |
| Six risk factors, visible weights, FIPS 203, 204, 205 or hybrid | Rank step |
| Change tracking in CI/CD | Track step |
| Schema-valid CycloneDX 1.7 | The 1.7 schema has fields for evidence, technique, confidence, file and line |
| Gain over the PQCA baseline | Validation plan |

## Weak points that remain

- **Novelty is narrow.** Each ingredient exists somewhere. The defensible claim is comparing source code, configuration and live endpoints with each other, with measured accuracy.
- **Only a prototype exists.** It found all 16 planted contradictions in a 21-service lab with no false alarms. The rules, the lab and the answers have the same author, so this shows the idea works and is not an accuracy result. See [prototype](prototype/README.md).
- **Patentability is uncertain.** Indian law excludes software as such, and US patent 12695783 describes detecting downgrades from quantum-safe connections. Get a proper search done before claiming anything.
- **The ranking and question results are simulations** on random data, not measurements of a real organisation.
- **The binary test used one machine.** Repeat it on container images.

## Round four: a working prototype and a new search (29 December 2026)

- **A rival appeared.** ShorSight covers more sources than we can. Competing on breadth would lose, so the pitch is now the path from code to client.
- **Our own tool was wrong about shared ports.** It believed each nginx site's own group list. The default server's list decides. Fixed.
- **Our own demo repair was harmful.** It closed the finding and locked three of six clients out. Now it is shown as the wrong way, and the CI step catches it.
- **"Accepts post-quantum" is not enough.** A server can accept it and still give every client classical. That is the new type, silent downgrade.
- **A declared fallback is not a contradiction.** Counting it as one made a good migration step look worse. It is now listed as unfinished work.

## Round five: does the idea hold beyond TLS? (1 January 2027)

- **Yes, with the same rules.** SSH needed a new reader and a new probe. The contradiction rules needed only different words for the fixes.
- **SSH is easier to prove.** The server lists everything in its first message, and the client's order decides. So the tool calculates what a client gets, and real clients confirmed it 8 of 8 times.
- **SSH showed a flaw in our plan.** If a file is stricter than the running server, a restart cuts old clients off. The plan used to say "restart". Now it first widens the file, for TLS as well.
- **Check claims against the source, not the installed version.** I first wrote that SSH has no post-quantum host keys, because OpenSSH 10.2 has none. The [release notes](https://www.openssh.com/releasenotes.html) show `ssh-mldsa44-ed25519` enabled from 10.6. The plan now adds the new host key beside the old one, then updates clients, then removes the old one.

## Round six: every source the PS names (1 January 2027)

- **The comparison with CBOMkit improved our tool.** On nine real packages it showed gaps in our Python scanner. The score before the repair is the one we report.
- **The order of two steps mattered.** With an unknown group in the list, real nginx and real `sshd` do not start. The plan now updates an old library before it touches the setting.
- **A published rule is confirmed.** On real nginx, the default site decides the group list for every site on its port.
- **Two faults came from checking, not from tests.** Some backlog items had no step in the plan, and server blocks without a listed endpoint were missing from the inventory. Both are fixed.
- **Accuracy is still unmeasured.** The scoring is ready, and the examples must come from a teammate.

## Questions the jury may ask

1. *How is this different from CBOMkit?* It finds assets and links them. It does not document live endpoint checks, risk ranking or scan comparison. We ran both tools: [comparison.md](comparison.md).
2. *Why should we trust your contradictions?* Each one cites the two pieces of evidence that disagree.
3. *What if your detectors miss something?* We report which areas were not scanned, and treat silence as unknown.
4. *Why two queues?* Secrets can be recorded today and decrypted later. Signatures can only be forged once a capable quantum computer exists, so the urgent ones are those that must stay trusted for many years.
5. *Isn't this CryptoClaim?* It checks a supplier's claim against one device. We also read source code and configuration, link to services, and rank the migration.
6. *What did you build yourselves?* Normalisation, linking, contradiction rules, the risk model and change tracking.

## Sources

Read directly:
- [CERT-In BOM guidelines v2.0](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf), sections 8.1 to 8.4
- PS-06 and the CSIC 2.0 rule book

Pages read for me by an assistant agent. Open them before citing:
- [BF-CBOM findings](https://github.com/SEG-UNIBE/BF-CBOM/blob/main/docs/findings.md) and [mutation study](https://github.com/SEG-UNIBE/BF-CBOM/blob/main/docs/findings-mutation.md)
- [Hidden Ciphers and Where to Find Them](https://arxiv.org/abs/2608.04857), the closest academic work. Static only, with no migration ranking.
- [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography), [CBOMkit](https://github.com/cbomkit/cbomkit), [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia)
- [Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery](https://arxiv.org/abs/2609.07849), read in part
- [CryptoClaim](https://github.com/engr-dr-ammad/SafeIoT-Track-2), [CBOM-Lens issue 244](https://github.com/OmniTrustILM/cbom-lens/issues/244), [quantum-cbom](https://github.com/poorgholamhamed-beep/quantum-cbom), [cbomctl](https://github.com/lvlrSajjad/cbomctl)
- [qryx](https://github.com/TAIPANBOX/qryx), [TriBOM](https://github.com/AdminNull0/tribom), [CipherIQ](https://github.com/CipherIQ)
- [CyberSeQ discovery guide](https://www.cyberseq.biz/guides/cryptographic-discovery-and-cbom)
- [Rethinking CBOM](https://postquantum.com/post-quantum/rethinking-cbom/)
- [CycloneDX 1.7 schema](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json)

Seen only in search results:
- [US patent 12695783](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/12695783)
