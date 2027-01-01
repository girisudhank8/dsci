# PS-06 to-do list

Written 1 January 2027. Registration closes on 15 January 2027.

Item 1 was approved separately and is finished. Items 2 to 12 were approved on 1 January 2027. They are done in this order, one after another, without asking again. Each item is finished only when its tests pass, the lab still passes, and [progress.md](progress.md) is updated.

## Work on the prototype

| # | Item | Finished when | Download |
|---|---|---|---|
| 1 | **SSH (done on 1 January 2027)**: read `sshd_config`, ask live servers, replay real SSH clients | Real OpenSSH servers run in the lab, and every predicted result matches what a real client gets | None |
| 2 | **Comparison with CBOMkit (done: [comparison.md](comparison.md))**, the baseline to beat | One table shows what each tool finds in the same lab, including where CBOMkit is better | A |
| 3 | **Go (done)**, the third source language | Planted Go services are found with file and line | B |
| 4 | **Keystores (done)**: JKS and PKCS#12 | Type, size and fingerprint are listed, and no private key is ever read | None |
| 5 | **Infrastructure files (done)**: Terraform and Kubernetes | TLS settings in them are compared with the live endpoint | None |
| 6 | **Container images (done)** | Certificates, configuration and crypto libraries are found inside an image, by layer | C |
| 7 | **Real nginx (done: `python -m lab.real_nginx`)** in place of the test servers | The rule about shared ports is confirmed on real nginx, or corrected | C |
| 8 | **Binaries (done)** for Linux and Windows | Linked crypto libraries and imported functions are found. Constants count only as weak evidence | D |
| 9 | **Relationship graph (done)**: add library to application, and a graph view | The graph is in the CBOM and on the dashboard | None |
| 10 | **Accuracy per source type (ready for the teammate: [accuracy-test.md](accuracy-test.md))** | Precision and recall are reported on a lab planted by a teammate. I can prepare everything except the planting | None |
| 11 | **CI/CD (done)** on GitHub | A GitHub Actions run fails when a change locks a client out | None |
| 12 | **Abstract, screenshots and dashboard (done)** updated to match | Every number in the abstract comes from the latest run | None |

The comparison comes second because the problem statement requires it, and because it may show that later items need to change.

## Downloads to approve

| | What | From | Size |
|---|---|---|---|
| A | CBOMkit 3.0.0 for Windows (Apache-2.0) | its official GitHub releases page | 125 MB |
| B | `tree-sitter-go` 0.25.0 (MIT) | PyPI | 0.1 MB |
| C | Docker images `nginx:1.30` and `postgres:18` | Docker Hub, official images | 64 MB and 169 MB, larger once unpacked |
| D | `pyelftools` 0.33 (public domain) | PyPI | 0.2 MB |

- Drive C has 18 GB free, and Docker stores images there. That is enough, but worth watching.
- Docker Desktop has to be started for items 6 and 7.
- CryptoAPI-Bench is not included, because you said no to that download.

## Also covered by your approval

- Commit after each finished item, and push to the GitHub repository. **The repository is public.** Make it private first if you do not want other teams to see the work.

## I will still stop and ask if

- something needs a download that is not in the table
- a result shows that the main idea is wrong
- something would cost money, need an account or password, or delete your files

If one item gets stuck, I note the reason in [progress.md](progress.md) and go on with the next.

## Only your team can do these

- [ ] Register on the portal before 15 January 2027
- [ ] Find the Stage 1 deadline on the portal
- [ ] Plant the separate test lab for item 10, without showing it to me
- [ ] Rewrite the seven core modules, starting with `contradictions.py`
- [ ] Make sure everyone can explain every part, and disclose the AI tools used (rule 17)
