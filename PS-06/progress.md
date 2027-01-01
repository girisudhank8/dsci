# PS-06 progress

Last updated: 1 January 2027

**Stage:** preparing Stage 1 (idea submission). The abstract is written but not submitted. A prototype runs in a lab on one computer.

**Main idea:** follow each service from source code to configuration to live endpoint to real clients, show where post-quantum protection gets lost, and give a change order that cuts off no recorded client. See [abstract.md](abstract.md).

## What the problem statement asks for

| Deliverable | Status | What exists, and what is missing |
|---|---|---|
| Source code in three languages | Working | Python, Java and Go. Go has only been tried on our own small files, not on a real project |
| Compiled binaries | Working | Linux and Windows programs: the crypto libraries they load and the functions they take from them. Matched `readelf` and `objdump` on 13 real programs. That a function is taken does not prove it is called. Crypto code built into a program is only a hint. macOS and .NET programs are gaps |
| Container images | Working | Reads files written by `docker save`. Lists crypto libraries, certificates, keystores and nginx and SSH settings, each with its layer. Matched Debian's own package list for the official `nginx:1.30` and `postgres:18` images. RPM-based images are a gap, and program code inside images is not read |
| Configuration files | Partly | nginx and OpenSSH |
| Infrastructure-as-code files | Working | Kubernetes (ingress-nginx, Traefik, Envoy Gateway, cert-manager) and Terraform (AWS load balancers, keys on AWS, Azure and Google). Tested only on our own files. Helm templates and other load balancers are named as gaps |
| Live TLS endpoints | Working | Tested on local OpenSSL servers and on real nginx 1.30 in Docker |
| Live SSH endpoints | Working | Tested on real OpenSSH 10.2 servers. Real clients confirmed every prediction. Source code that uses SSH is not read |
| Certificates | Partly | PEM files only |
| Keystores | Working | JKS and PKCS#12, checked on files made by Java's `keytool`. Private keys are never unlocked. Files locked with old methods (RC2, 3DES) are named but not opened |
| Normalisation | Working | Keeps file, line and a confidence score. In Python, algorithms passed between functions stay unresolved |
| Relationship graph | Working | Links data class, service, program, image, keystore, configuration, library, endpoint, certificate and algorithm. The dashboard draws it: pick a library or key to see which services rely on it. For libraries named in source code the version is not known |
| Risk ranking | Working | Six factors, editable weights, FIPS 203, 204 and 205 replacements, and a reason code for every rank |
| Change tracking | Working | Every push is checked on GitHub with real nginx. A [safe change](https://github.com/girisudhank8/dsci/actions/runs/53167280036) passed, and a [demo that cuts off three clients](https://github.com/girisudhank8/dsci/actions/runs/53167506481) was refused |
| CycloneDX 1.7 CBOM | Working | Passes schema validation |
| CLI and dashboard | Working | |
| Precision and recall per source type | Partly | The scoring is ready, with sealed answers and confidence intervals. **A teammate has to plant the examples:** [accuracy-test.md](accuracy-test.md) |
| Gain over the PQCA baseline | Working | Measured in [comparison.md](comparison.md). A teammate should repeat the judging |

**Working: 14. Partly: 3. Not started: 0.**

## Extra features, beyond the problem statement

- Shows what each of eight recorded clients gets, over TLS or SSH
- Finds servers that accept post-quantum but still give clients classical encryption
- Names the nginx line that really decides when several sites share a port
- Says when the library is too old for post-quantum, and puts its update first. Measured on real nginx and real `sshd`: with an unknown group in the list, neither starts
- Notices private keys in an image, including keys that a later layer deleted
- Orders the changes, and fails the build if one locks a client out

## Lab results, 1 January 2027

| Measured | Result |
|---|---|
| Automated tests | 760 passed |
| Planted findings detected | 16 of 16, no false alarms |
| Post-quantum connections, before and after the plan's first steps | 14, then 52, of 104 |
| SSH predictions confirmed by real clients | 8 of 8, before and after the changes |
| Clients cut off by those first steps | 0 |
| Real nginx 1.30: sites that accept exactly what the tool read from the file | 28 of 28 |
| Real nginx 1.30 after the plan: post-quantum connections | 21, then 42, of 84. No client cut off |
| Calls found in 9 real Python packages, compared with CBOMkit | 42 of 56, CBOMkit 27 of 56, neither with a wrong report |

One author made the lab, the answers and the rules. This shows that the idea works. It is not an accuracy result.

## Next steps

Everything in [todo.md](todo.md) is finished except planting the accuracy examples, which a teammate has to do. After that come the points below.

## For the team

- [ ] One teammate who has not read the rules plants the accuracy examples: [accuracy-test.md](accuracy-test.md)
- [ ] Rewrite the eight core modules marked "Yes" in [prototype/README.md](prototype/README.md). The current code was written by Claude
- [ ] Make sure every member can explain every part (rule 17)
- [ ] Disclose the AI tools used (rule 17)
- [ ] Find the Stage 1 deadline on the portal. Registration closes on 15 January 2027
- [ ] Repeat the search for similar tools just before submitting ([novelty.md](novelty.md))
- [ ] Submit the abstract

## Log

| Date | What happened |
|---|---|
| 26 December 2026 | Compared all ten problem statements |
| 29 December 2026 | Wrote the PS-06 abstract and reviewed it three times |
| 29 December 2026 | Built the prototype: Python, then Java, nginx, TLS and the dashboard |
| 29 December 2026 | Rebuilt the risk model on published dates and evidence ([risk-model.md](risk-model.md)) |
| 29 December 2026 | Added real clients, silent downgrade and the safe change order |
| 29 December 2026 | Put the project on GitHub |
| 30 December 2026 | Started this file |
| 1 January 2027 | Added SSH. It also exposed a flaw in the plan: restarting into a stricter file would cut old clients off. Fixed for TLS too |
| 1 January 2027 | Wrote the [to-do list](todo.md) |
| 1 January 2027 | Compared with CBOMkit on the lab and on 23 real packages. It showed gaps in our Python scanner, now fixed |
| 1 January 2027 | Added Go and keystores |
| 1 January 2027 | Added Kubernetes and Terraform files. Checking the result showed backlog items without a step in the plan; every item now has one |
| 1 January 2027 | Ran the lab configuration on real nginx. The rule about shared ports is confirmed, and nginx starts with the lists that the plan writes |
| 1 January 2027 | Added container images. The official `postgres:18` image turned out to hold a private key (Debian's placeholder for localhost) |
| 1 January 2027 | Added compiled programs |
| 1 January 2027 | Added the relationship graph, with libraries |
| 1 January 2027 | Prepared the accuracy test. This showed that server blocks without a listed endpoint were missing from the inventory. Fixed |
| 1 January 2027 | Set up the check on GitHub, and updated the abstract, the screenshots and the other documents |
