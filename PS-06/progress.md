# PS-06 progress

Last updated: 1 January 2027

**Stage:** preparing Stage 1 (idea submission). The abstract is written but not submitted. A prototype runs in a lab on one computer.

**Main idea:** follow each service from source code to configuration to live endpoint to real clients, show where post-quantum protection gets lost, and give a change order that cuts off no recorded client. See [abstract.md](abstract.md).

## What the problem statement asks for

| Deliverable | Status | What exists, and what is missing |
|---|---|---|
| Source code in three languages | Partly | Python and Java work. A third language is missing |
| Compiled binaries | Not started | |
| Container images | Not started | |
| Configuration files | Partly | nginx and OpenSSH |
| Infrastructure-as-code files | Not started | |
| Live TLS endpoints | Working | Tested on local OpenSSL servers, not on real nginx |
| Live SSH endpoints | Working | Tested on real OpenSSH 10.2 servers. Real clients confirmed every prediction. Source code that uses SSH is not read |
| Certificates | Partly | PEM files only |
| Keystores | Not started | |
| Normalisation | Working | Keeps file, line and a confidence score. In Python, algorithms passed between functions stay unresolved |
| Relationship graph | Partly | Links service, data class, configuration, endpoint, certificate and algorithm. Links from library to application are missing, and there is no graph view |
| Risk ranking | Working | Six factors, editable weights, FIPS 203, 204 and 205 replacements, and a reason code for every rank |
| Change tracking | Partly | The `diff` command can fail a build. It has not been set up in a real CI/CD pipeline |
| CycloneDX 1.7 CBOM | Working | Passes schema validation |
| CLI and dashboard | Working | |
| Precision and recall per source type | Not started | Needs a test set that the rule writer did not make |
| Gain over the PQCA baseline | Not started | Needs CBOMkit to be downloaded and run |

**Working: 6. Partly: 5. Not started: 6.**

## Extra features, beyond the problem statement

- Shows what each of eight recorded clients gets, over TLS or SSH
- Finds servers that accept post-quantum but still give clients classical encryption
- Names the nginx line that really decides when several sites share a port
- Orders the changes, and fails the build if one locks a client out

## Lab results, 1 January 2027

| Measured | Result |
|---|---|
| Automated tests | 522 passed |
| Planted findings detected | 14 of 14, no false alarms |
| Post-quantum connections, before and after the plan's first steps | 14, then 43, of 86 |
| SSH predictions confirmed by real clients | 8 of 8, before and after the changes |
| Clients cut off by those first steps | 0 |

One author made the lab, the answers and the rules. This shows that the idea works. It is not an accuracy result.

## Next steps

The order, the downloads and what counts as finished are in [todo.md](todo.md). Next is the comparison with CBOMkit.

## For the team

- [ ] Rewrite the seven core modules marked "Yes" in [prototype/README.md](prototype/README.md). The current code was written by Claude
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
