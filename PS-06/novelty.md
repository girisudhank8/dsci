# What is new here, and what is not

Searched on 29 December 2026. Repeat this search before you submit. Say "we found none", never "none exists".

## The claim you can defend

> In our December 2026 search we found no tool that follows one service from **source code**, through **configuration**, to the **live endpoint** and on to what **real clients** receive, names the point where post-quantum is lost, and turns that into a change order that cuts no recorded client off.

Each part exists somewhere. What we did not find is the chain.

## What others already do

| Work | What it already does | What we did not find in it |
|---|---|---|
| [ShorSight](https://github.com/BeyondShor/ShorSight) | Far more languages and sources than we have, risk tables, CycloneDX 1.7, `diff --fail-on-new` | Reporting where code, configuration and endpoint disagree |
| [testssl.sh](https://github.com/testssl/testssl.sh) | **Sends recorded messages of real clients** and shows what each one gets | Reading configuration or source code to explain the result |
| [pqfault](https://github.com/BardLaudian/pqfault) | Resends a captured client message to a server, and finds faults in transit | Linking to services, or a change order |
| [Nothing Breaks](https://arxiv.org/abs/2609.07849) (paper with a tool, `pqgate`) | **Tests a configuration change against a set of clients**, before and after. Shows that nginx's default server decides the key exchange | Source code, business services, a change order. Its check for clients that get cut off is not described |
| [Observability for Post-Quantum TLS](https://arxiv.org/abs/2605.02978) | Compares traffic, probes and certificates, and keeps "contradictory" as a result | Source code and configuration |
| [Survey, December 2026](https://arxiv.org/abs/2612.11211) | Lists comparing sources and dependency-aware order as open problems | A working tool |
| [cbom-scanner](https://github.com/PQBlocks/cbom-scanner), [cryptosweep](https://github.com/maximilliangrand/cryptosweep), [AC-Scanner](https://github.com/qubitac/AC-Scanner), [CBOMkit](https://github.com/cbomkit/cbomkit) | Inventories | Comparing the sources with each other |

These were read from their public pages. Only CBOMkit was run, for [comparison.md](comparison.md). ShorSight's own page on sources and the `pqgate` code could not be read.

## Do not claim

- That replaying real client messages is new. testssl.sh has done it for years.
- That testing a change against several clients is new. The "Nothing Breaks" paper does it.
- That we found the nginx default-server problem. Credit the paper. We only confirmed it on nginx 1.30.
- That we cover more than others. ShorSight covers more languages, files and protocols.

## Three examples that show the difference

All three are planted in our lab, on local test servers. The same rules also hold on real nginx 1.30 and real OpenSSH servers.

1. **`grievance`: the endpoint accepts post-quantum, yet none of the six recorded TLS clients gets it.** The server prefers the classical group. A scan that only lists accepted groups would call this service ready.
2. **`pension`: its own configuration line is right, and has no effect.** Another site on the same port decides. The fix belongs on a different line from the one everybody would look at.
3. **`payments`: the obvious repair locks out three of six clients.** Allowing only post-quantum closes the finding and cuts off Java, Python and Windows curl. The CI step fails. The planned order adds post-quantum beside the old group first, and it passes.
