# PS-06 prototype

Finds where source code, configuration and live endpoints **disagree** about cryptography, shows where post-quantum gets lost on the way to real clients, then ranks what to migrate and in which order. The reasoning is in [DESIGN.md](DESIGN.md).

## Run it

Needs Python 3.11 or later. The lab also needs OpenSSL 3.5 or later (Git for Windows includes it). Its SSH part needs OpenSSH 9.9 or later with a server, on Linux or inside WSL. Without one, the lab leaves SSH out and says so.

```powershell
pip install -r requirements.txt
```

```powershell
python -m lab.run
```

This starts small TLS and SSH servers on your own machine, scans 21 planted services (15 in Python, one in Java, one in Go, four SSH servers) and checks the result against [lab/expected.json](lab/expected.json). Then it changes the lab twice. A hasty repair locks three clients out, and the CI step fails. Following the tool's own plan locks nobody out, and the CI step passes. Real SSH clients then confirm what the tool says they get. It takes under a minute.

With Docker running, `python -m lab.real_nginx` checks our rules on real nginx (image `nginx:1.30`). The tool reads from the file what each of 28 sites will accept, then asks the server. It also confirms a [published measurement](https://arxiv.org/abs/2609.07849): when sites share a port, the default site decides the group list for all of them. Then the tool's plan is written into the file, and nginx has to start with it. This takes about 45 seconds.

To scan something else, write an `estate.toml` like [lab/estate.toml](lab/estate.toml):

```powershell
python -m cbomviews scan estate.toml --out results
```

```powershell
python -m cbomviews diff old/scan.json new/scan.json --fail-on-new
```

For Kubernetes and Terraform, list the files or folders as `infrastructure = ["deploy"]`. These files do not say at which address a service is reached, so add it under `[addresses]`, as in the lab: `"Ingress/permits" = "127.0.0.1:18454"`. If it is missing, the tool prints the exact name to use.

Compiled programs inside a service's source folder are found automatically. List others under the service as `programs = ["vendor.exe"]`. They are never run.

For a container image, save it with `docker save NAME -o proxy.tar` and list it as `images = ["proxy.tar"]`. Its ports go under `[addresses]` too, as `"proxy.tar:443"`. The image is never started or unpacked.

For SSH, list the file as `ssh_configs = ["sshd_config"]` and the server as `endpoints = ["ssh://127.0.0.1:22"]`. Give the service the same `port`, because nothing else shows which service an SSH server belongs to.

To see what your real clients get, record each one once. The command waits on your own machine, you point the client at the address it prints, and the client reports an error, which is expected:

```powershell
python -m cbomviews record my-client --out clients
```

Add `--ssh` for an SSH client.

Then list the files in `estate.toml` as `clients = ["clients/my-client.hello"]`. A recording holds only the client's first message: public values, no keys, and not the site it asked for. A service can name the clients it really has with its own `clients = ["my-client"]`.

Tiers depend on when quantum computers may arrive and on India's dates. You can change these in `estate.toml` (the values shown are the defaults). The rule and its evidence are in [../risk-model.md](../risk-model.md).

```toml
[plan]
quantum_early = 2030
quantum_late = 2035
critical_infrastructure = false   # true uses India's earlier dates; one service can also set it for itself
```

The `diff` command is the CI step: it exits with 1 if a new contradiction appeared or a client was locked out. `results` holds `scan.json`, `cbom.json` (CycloneDX 1.7) and `dashboard.html`, which opens in any browser and needs no server.

On GitHub, [crypto-check.yml](../../.github/workflows/crypto-check.yml) does this on every push for the small deployment in [lab/shop](lab/shop). It starts real nginx with the old and the new file, and the run page names every client that would be cut off. To try it on your computer: `python -m lab.ci OLD_FOLDER NEW_FOLDER`.

To measure accuracy, follow [../accuracy-test.md](../accuracy-test.md).

To run the tests:

```powershell
python -m pytest
```

## What each file does

| File | Job | Must be the team's own work? |
|---|---|---|
| `identity.py` | Many names, one algorithm | **Yes** (normalisation) |
| `link.py` | Joins service, configuration and endpoint by port | **Yes** (relationship linking) |
| `contradictions.py` | The mismatch rules | **Yes** (the main idea) |
| `clients.py` | Records real clients and shows what each one gets | **Yes** (part of the main idea) |
| `steps.py` | The change order, and what has to wait for what | **Yes** (part of the main idea) |
| `graph.py` | What relies on what | **Yes** (relationship linking) |
| `rank.py` | Queues, factors, tiers, reasons | **Yes** (risk model) |
| `changes.py` | Compares two scans | **Yes** (change tracking) |
| `source_python.py`, `source_java.py`, `source_go.py`, `source.py`, `keystore.py`, `config_nginx.py`, `config_ssh.py`, `config_infra.py`, `image.py`, `binary.py`, `endpoint_tls.py`, `endpoint_ssh.py`, `certs.py` | Collect evidence | Existing tools could replace these |
| `scan.py`, `export.py`, `dashboard.py`, `__main__.py` | Run it, write the CBOM and the page, command line | No |

**This code was written by Claude.** PS-06 says normalisation, linking, the risk model and change tracking must be your own work, and Rule 17 says you must disclose AI tools and be able to explain every part. Treat this as a reference that shows the idea works. Redesign and write the eight modules marked "Yes" yourselves before you submit.

It reuses ideas from the team's earlier Qubit-Guard project: the list of post-quantum algorithms, one endpoint probe group, an nginx rule and the dashboard layout.

## What it does not do yet

- Reads Python, Java and Go source, nginx and OpenSSH configuration, Kubernetes and Terraform files, TLS and SSH endpoints, PEM certificates, JKS and PKCS#12 keystores, container images, and Linux and Windows programs.
- SSH: source code that opens SSH connections is not read, `Match` blocks are skipped, and a list that only changes the default (`+`, `-`, `^`) is reported as a gap.
- Python: follows a key only inside one function or at file level. Algorithms passed between functions are listed as unresolved. The Java scanner does follow constants, wrapper methods and constructors across files.
- Go: follows values inside one package only, and has not been tried on a real project.
- Kubernetes and Terraform: only values written in the files are used. Helm templates, Terraform modules from elsewhere and values given on the command line become gaps. AWS policies come from [a table](cbomviews/aws-policies.txt) that was read from the AWS manual on 1 January 2027 and has to be refreshed. The lab plays both services with local servers, not with a real cluster or cloud account.
- Programs: a finding means that the program takes this function from a library. Whether it ever calls it is not known. Tables of constants and algorithm names are listed as gaps and never counted.
- Images: whether a library can do ML-KEM is judged by its version number, and only for OpenSSL and OpenSSH. Package lists of RPM-based images are not read. The reason given for a refused setting assumes that the running container uses this image.
- Keystores: types and sizes come from the certificates. Private keys are never unlocked. A PKCS#12 file shows its certificates only with a password, which is read from an environment variable and never stored.
- Java: does not read BouncyCastle's own classes, SSLContext versions, or ports in Spring YAML files. It ignores the order of statements, so if a variable may hold two algorithms, both are listed.
- The main lab uses OpenSSL test servers in place of nginx. Real nginx 1.30 was checked separately, and only that one version: `python -m lab.real_nginx`.
- What clients get is known only for the clients that were recorded. The eight in the lab come from one Windows computer.
- The change order knows endpoints, clients, certificates and issuers. It does not know which application calls which other application.
- The lab, the expected answers and the rules have the same author, so a perfect score shows consistency, not accuracy.
- Compared with CBOMkit in [comparison.md](../comparison.md), but the author of this tool did the judging.
- One change can appear as several backlog items, such as X25519 and P-256 on the same nginx line. The change order lists it once.
- The tier rule agrees with published guidance, but the time a change takes is a guess, and nobody has tried the rule in a real organisation.
