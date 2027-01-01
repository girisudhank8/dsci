# When code, configuration and endpoint disagree

**A contradiction-aware CBOM for post-quantum migration**
CSIC 2.0, PS-06 (Cryptography). Updated on 1 January 2027 after a working prototype. The reasoning is in [review-log.md](review-log.md), and the comparison with other tools is in [novelty.md](novelty.md).

## Abstract

India's critical sectors are being asked to inventory their cryptography and demand CBOMs from vendors by 2027. Most tools list what they find in each place they look, without checking whether those places agree. A library that contains RSA may never call it, and an endpoint that negotiates a post-quantum key exchange may still accept a classical one. A plain list hides both problems, so the migration plan built on it cannot be trusted.

We propose a CBOM platform that reconciles evidence instead of only collecting it. Existing open-source detectors scan Java, Python and Go source, binaries, container images, configuration and infrastructure-as-code files, certificates, and TLS and SSH endpoints in a lab. Our engine resolves their findings to one algorithm identity and records which kinds of evidence support it: present, linked, called, configured, or accepted by the endpoint. It then follows each service from code through configuration to the live endpoint, and on to what recorded real clients receive. Where post-quantum gets lost on the way, it names the place and the fix: a setting blocked by a proxy, a hidden classical fallback, or a server that accepts post-quantum yet still picks classical.

Each asset is linked to its certificate, endpoint, service and data class. Quantum-vulnerable assets join one of two queues: key exchange, driven by how long data must stay secret, and signatures, driven by how long they must be trusted. The backlog shows priority tiers with reason codes, editable weights, FIPS 203, 204 or 205 replacements and a change order that cuts off no recorded client. Every CI/CD run reports which contradictions opened or closed, and fails if a change locks a client out.

The output is a schema-valid CycloneDX 1.7 CBOM mapped to CERT-In's minimum elements. We will report precision and recall per source type against the PQCA baseline, using public ground truth and a lab planted by someone who did not write the rules.

## Short version, if the form is tight

Most CBOM tools list cryptography from each source without checking whether the sources agree. We propose a platform that reconciles evidence from source code, binaries, containers, configuration, live lab endpoints and supplier CBOMs. It follows each service from code to configuration to endpoint to real clients, and names the point where post-quantum gets lost. Each asset is linked to the service and data it protects, then placed in a priority tier with reason codes, a FIPS 203, 204 or 205 replacement and a change order that cuts off no recorded client. Output is CycloneDX 1.7, mapped to CERT-In's minimum elements, and accuracy is measured per source type against the PQCA baseline.

## Current prototype

A working prototype runs on a lab of 21 small services with planted faults: 17 behind TLS and 4 behind SSH. The TLS servers are local OpenSSL servers, and the nginx rules were checked separately on real nginx 1.30. The SSH servers are real OpenSSH.

![Dashboard before any change, five of the 21 services](screenshots/1-before-five-services.png)

*Current prototype. Each line runs from code to client and breaks where post-quantum gets lost.*

![The same services after the first steps of the plan](screenshots/2-after-following-the-plan-five-services.png)

*The same lab after the first steps of the tool's own plan. No recorded client was cut off.*

![The four SSH servers before any change](screenshots/5-ssh-before.png)

*The same rules work for SSH. On `bastion`, someone tightened the file and never restarted the server.*

![What the service licences relies on](screenshots/6-graph.png)

*One service and everything it relies on. Its proxy image holds OpenSSL 3.0.17, which cannot do ML-KEM, so the plan updates the library before the setting.*

| Measured in the lab on 1 January 2027 | Result |
|---|---|
| Planted findings detected | 16 of 16, with no false alarms |
| Post-quantum connections, before and after the first steps of the plan | 14, then 52, of 104 pairs of client and service |
| Predictions for SSH that real SSH clients confirmed | 8 of 8 before the changes, and 8 of 8 after |
| Clients cut off by those first steps | 0 |
| Real nginx 1.30: sites that accept exactly what the tool read from the file | 28 of 28 |
| Calls found in nine real Python packages, compared with CBOMkit | 42 of 56, CBOMkit 27 of 56, neither with a wrong report |
| Clients cut off by the obvious repair of one service | 3 of 6, and the CI step fails |

Only the first steps, which add post-quantum beside the old choice, were rehearsed. Updating clients and closing the old choice were not. The rules, the lab and the expected answers also have the same author, so this shows that the idea works. It is **not an accuracy result**.

We judged the CBOMkit comparison ourselves, for Python only ([comparison.md](comparison.md)).

Working today: Python, Java and Go source; Linux and Windows programs; container images; nginx and OpenSSH configuration; Kubernetes and Terraform files; live TLS and SSH endpoints; eight recorded clients; certificates and keystores; CycloneDX 1.7; risk tiers, change order, relationship graph and dashboard. On GitHub, every push is checked, and [a demo change that cuts off three clients](https://github.com/girisudhank8/dsci/actions/runs/53167506481) is refused.

Still missing: accuracy per source type, which needs examples planted by a teammate, and the check of supplier CBOMs.

## What is new

The core is the contradiction engine. Four of these six types work today. A fifth working type, configuration drift, covers other differences between file and server.

| Contradiction | What it means | Why it matters |
|---|---|---|
| Hidden fallback | The endpoint accepts classical although the configuration does not admit it | It looks migrated and is not |
| Silent downgrade | Server and client both support post-quantum, and the server still picks classical | A list of accepted groups cannot show it |
| Blocked upgrade | Code or configuration asks for post-quantum, but the endpoint in front refuses it | The fix belongs in the proxy, not the application |
| Undeclared crypto (planned) | We observe something the supplier's CBOM leaves out | The supplier's claim is incomplete |
| Unproven claim (planned) | The CBOM states something no evidence supports | Ask the supplier for proof |
| Dormant crypto | Present or linked, with no evidence of use | Moves down the queue instead of adding noise |

**How far the novelty claim goes.** The parts are known. testssl.sh already simulates real clients, CryptoClaim checks supplier claims against a running device, and a September 2026 paper tests configuration changes against a set of clients. ShorSight covers far more sources than we do. In our December 2026 search we found no tool that follows a service from **source code to configuration to live endpoint to real clients**, names where post-quantum gets lost, and derives a safe change order from it. Claim only that. The full comparison is in [novelty.md](novelty.md). Say "we found none", never "none exists", and repeat the search before submitting.

## How it works

1. **Collect.** Run existing detectors and store every finding with its file, line, tool and evidence kind.
2. **Normalise.** Map names, OIDs, provider strings and wrappers to one identity: family, parameters, mode, padding and function. If the algorithm is chosen at run time, record it as *unresolved*.
3. **Link.** Build the graph from algorithm to key, certificate, endpoint, application, service and data class. Service and data class come from a short owner file per service, because no scanner can discover them.
4. **Reconcile.** Apply the contradiction rules, and ask the endpoint again with the recorded first message of each real client. Two scanners reading the same file count as one view, not two.
5. **Rank.** Split into the two queues, then set each tier from two questions: when must the change start, and how much does the service matter? A score over all six factors the PS lists orders items inside a tier. Classically broken items such as MD5 or RSA-1024 go in a separate "fix now" lane.
6. **Order.** First allow post-quantum beside the old choice, then update the clients that lag, then close the old choice. Each step names the steps it waits for.
7. **Track.** Give each entry a stable identity that ignores line shifts, then compare scans in CI. The step fails on a new contradiction or a locked-out client.

## What is reused and what is ours

| Reused, with credit | Our own work |
|---|---|
| CBOMkit, sonar-cryptography and cbomkit-theia (the baseline), Semgrep, Syft, OpenSSL 3.5 or later or CBOM-Lens for endpoints, ssh-audit, CycloneDX libraries, NetworkX | Normalisation, relationship linking, contradiction rules, client comparison, two-queue risk model, change order, change tracking |

## Scope that three people can finish

| Stage 2 MVP | Stage 3 Beta |
|---|---|
| Java, Python and Go source; nginx and SSH configuration; Terraform and Kubernetes files | More frameworks and configuration formats |
| Container images; Linux and Windows binaries through their imported functions | Firmware images; static binaries beyond "present" |
| TLS and SSH endpoints in the lab, listing everything they accept | Supplier CBOM check across many suppliers |
| Hidden fallback, silent downgrade, blocked upgrade and dormant crypto | Undeclared crypto and unproven claim |
| CLI, CI step, CycloneDX 1.7 export, one simple dashboard | Encrypted storage, roles, CERT-In report, "what to ask next" for large estates |

## How we will prove it

- **Source code:** the public BF-CBOM test projects for Java, Python and Go, which have known calls and decoys. Check their licence first.
- **Other source types:** examples planted by a teammate who did not read the rules, with the answers sealed before the first run ([accuracy-test.md](accuracy-test.md)).
- **Fair comparison:** report the gain where the baseline competes separately from source types it does not claim to cover.
- **Contradictions:** precision and recall for each type.
- **Ranking:** no ground truth exists for "correct" priority. Report whether any order breaks a dependency, and how stable tiers are when weights change.

## Limits we state openly

- Obfuscated or stripped static binaries stay at "present".
- Algorithms chosen at run time may stay unresolved.
- We show what the recorded clients get. Clients nobody recorded may behave differently, and a recording ages when the client is updated.
- CERT-In asks for key state, creation and activation dates. Files often do not reveal these, so we mark them "not observable" rather than leave them blank.
- "Nothing found" is reported as unknown, never as safe.
- We scan only our own lab, never store private key material, and the backlog is advice, not approval.
- A CBOM is a map for attackers, so its reports need access control and signatures. The prototype has neither yet.

## Decisions for the team

1. **Make it yours.** Rule 17 says the idea, design and core work must be the team's own. Change what you disagree with, and be ready to defend every line without notes.
2. **Pick a product name** and check that it is free.
3. **Confirm Java, Python and Go.** They were chosen because public ground truth exists for all three.
4. **Disclose AI use.** This draft and its review were produced with Claude.
