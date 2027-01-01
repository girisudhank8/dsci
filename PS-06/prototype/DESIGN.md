# Prototype design

**Question this prototype answers:** can a tool match source code and configuration to the right live endpoint *on its own*, and then report where they disagree without raising false alarms?

That was the untested part of the abstract. Everything else here is only as big as it needs to be to answer it.

## What goes in

One file, `estate.toml`, written by the owner. It lists where the source, configuration and endpoints are, and the facts no scanner can find: data class, how long data must stay secret, criticality and exposure. It does **not** say which configuration or endpoint belongs to which service. The tool works that out.

## Steps

| Step | Module | Does |
|---|---|---|
| Collect | `source_python`, `source_java`, `source_go`, `keystore`, `config_nginx`, `config_ssh`, `config_infra`, `image`, `binary`, `endpoint_tls`, `endpoint_ssh`, `certs` | Each returns findings with file, line and kind of evidence |
| Normalise | `identity` | Many names, one algorithm identity |
| Link | `link` | App port = proxy target, proxy listen port = endpoint. If two answers fit, it reports a gap and does not guess |
| Ask as a client | `clients` | Sends the recorded first message of each real client and reads which group the server picks. No handshake is completed |
| Compare | `contradictions` | Typed mismatches, each citing the evidence on both sides |
| Rank | `rank` | Two queues and a fix-now lane, tiers set by dates and importance, reason codes. Rule and evidence: [risk-model.md](../risk-model.md) |
| Order | `steps` | Allow post-quantum beside the old choice, update the clients that lag, then close the old choice. Issuer and clients before certificates |
| Relate | `graph` | What relies on what, from data class to algorithm |
| Export | `export`, `dashboard` | CycloneDX 1.7 and one HTML page |
| Track | `changes` | Compares two scans, ignoring line shifts. Reports clients that were locked out |

## Contradiction types

| Type | Rule |
|---|---|
| `hidden-fallback` | The endpoint accepts post-quantum **and** classical key exchange, and the configuration does not admit the classical part, or does not say |
| `silent-downgrade` | Server and client both support post-quantum, and the server still picks classical |
| `blocked-upgrade` | Server code or configuration asks for post-quantum, and the endpoint refuses it. This includes a group written in `ssl_ciphers`, where OpenSSL ignores it |
| `config-drift` | The endpoint accepts or refuses groups differently from its configuration, in a way the two types above do not cover. *New: not in the abstract.* |
| `dormant` | An algorithm is imported and never used |

`open-fallback` is listed separately. The configuration admits the classical option, so nothing disagrees. It is a normal stage of a safe migration, and unfinished until it is closed.

**The setting that decides.** If several nginx sites share a port, the default server's group list applies to all of them. The tool names that line, and marks the other lists as having no effect. The nginx manual does not say this; it was measured in [arXiv 2609.07849](https://arxiv.org/abs/2609.07849), and we confirmed it on nginx 1.30.

**SSH uses the same rules.** The server sends its full list first, so one connection is enough. The client's order decides (RFC 4253, 7.1), so what a client gets is calculated from the two lists. `mlkem768x25519-sha256` in SSH and `X25519MLKEM768` in TLS become one identity. `sntrup761x25519` protects connections too, but is not a NIST standard, so the plan still asks for ML-KEM. Host keys follow the same safe order: add `ssh-mldsa44-ed25519` (OpenSSH 10.6 or later) beside the old key, update the clients, then remove the old key. The lab has OpenSSH 10.2, so this part is tested with made-up servers only.

## Rules the code must keep

- **Unclear is not "no".** A timeout or unexpected reply is "inconclusive" and never supports a contradiction.
- **Gaps are printed.** Anything not read, not resolved or not linked is listed.
- **Refused is not "lost".** A client that is already refused has no access to lose, so nothing waits for it.
- **Lab only.** Endpoints must be literal IP addresses. Loopback is allowed, private ranges only if listed, public addresses never.
- **No private keys.** Key files are recorded by path. Inside an image or a shared file, a key is noticed, dropped at once and never stored.

## Approaches considered

1. **Vertical slice in Python (chosen).** One language, one proxy, TLS only, but it runs end to end and tests the risky step.
2. **Build on CBOMkit now.** Gives three languages early, but needs Java and Docker set up first and leaves the risky step untested for longer.
3. **All collectors first, comparison later.** Matches the PS list, but the main idea would be tested last.

## Left out on purpose

Supplier CBOMs, macOS and .NET programs, and a test set for accuracy made by someone else. These are next steps, not finished work.
