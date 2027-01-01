# PS-06 comparison with CBOMkit

Measured on 1 January 2027 with CBOMkit 3.0.0 (command line, Windows). Repeat it with `python -m lab.baseline.score` from the prototype folder.

**In short:** CBOMkit lists cryptographic assets well and covers more places to look. It does not say whether code, configuration, server and clients agree, because it does not ask live servers and does not read nginx or OpenSSH settings. That comparison is our contribution. On real Python packages our scanner also finds more, but that is a side result and CBOMkit can close it.

## The same lab, both tools

| Question | CBOMkit 3.0.0 | This tool |
|---|---|---|
| Algorithms in Java source | All planted ones | All planted ones |
| Algorithms in Python source | 3 of 5 services that use some (misses `AESGCM` in `archive` and the TLS groups in `notifier`) | All 5 |
| Algorithms in Go source | Not in this version's command line | All planted ones |
| Certificates in PEM files | All, with their links | All, with their links |
| JKS keystore without a password | All entries | All entries |
| Key-exchange groups in `nginx.conf` | Not reported | 14 server blocks |
| Settings in `sshd_config` | Not reported | 4 files |
| What a live TLS or SSH server accepts | No such command | 17 endpoints |
| What each real client gets | No such command | 86 pairs of client and service |
| Places where these disagree (14 planted) | **0** | **14**, no false alarm |
| Order of change, CI step for cut-off clients | No | Yes |

The 14 disagreements were planted by us for the question our tool asks, so 14 to 0 shows a difference in purpose. It is not an accuracy score.

## Real Python packages

Both tools read the same packages. None was written by us.

**First set** (14 packages, such as requests, urllib3, PyJWT, passlib and Tornado), before any change to our tool:

| | CBOMkit | This tool |
|---|---|---|
| Places reported | 57 | 77 |
| Reported by both | 53 | 53 |
| Time | 62 s | 5 s |

A plain text search then showed real uses that **both** tools missed: HMAC, PBKDF2, scrypt, RC4 and hash functions that are handed on. One of our own results was wrong: a parameter called `jwt` was taken for the library. We fixed these, so this set can no longer be used to score us.

**Second set** (9 packages, named in [second-set.txt](prototype/lab/baseline/second-set.txt)), which neither tool was adjusted to. The true places were judged by hand from a list that did not show which tool found what:

| | CBOMkit | This tool |
|---|---|---|
| Real calls found | 27 of 56 (48%) | **42 of 56 (75%)** |
| With hash functions that are only handed on | 27 of 82 (33%) | **64 of 82 (78%)** |
| Wrong reports | 0 | 0 |

## Limits of this comparison

- The judging was done by the author of our tool. A teammate should repeat it.
- A use that neither the tools nor the text search noticed is missing from the count, so both true percentages are lower.
- `ecdsa` and `scapy` were left out because they implement cryptography themselves. This was decided before their results were seen.
- Java was compared only on our own small lab file. CBOMkit's rules for Java are older and broader than ours, and we expect it to win on real Java projects. Go and C# were not compared.
- CBOMkit stopped with an error when all 11 packages (1,640 files) were scanned together on a computer with 16 GB of memory. Scanned one by one they all worked, and those results are used here.

## Where CBOMkit is better

- It reads C# and container images from a registry, finds credentials in files, and knows public trust stores.
- It records keys as their own assets, linked to the algorithm. We record the algorithm, and the key only as a kind.
- It is used and maintained by a community. Ours is a prototype by a student team.

## What this means for us

- Do not claim a better inventory. Claim the comparison of views, the clients and the safe order.
- The CBOM we write is CycloneDX 1.7, as CBOMkit's is. Reading a CBOMkit file as an extra source would combine both strengths, and is a sensible later step.
