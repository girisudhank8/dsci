# How to measure accuracy per source type

The problem statement asks for precision and recall per source type. The lab in `prototype/lab` cannot give them, because the same author planted the answers and wrote the rules. So **one teammate plants new examples, without reading the rules first.** Everything else is ready.

## Who may do this

Somebody who has not read `prototype/cbomviews`, `prototype/tests` or `prototype/lab/expected.json`. Please do not ask the rule writer what the tool can find, either.

## Steps

Run these in `PS-06/prototype`.

1. Make an empty folder:

   ```powershell
   python -m lab.accuracy new ../accuracy/set-1
   ```

2. Plant your examples in it, and write each one in `truth.csv` (see below).
3. Look for typing mistakes. This does not show what the tool finds:

   ```powershell
   python -m lab.accuracy check ../accuracy/set-1
   ```

4. Seal the answers, then **commit and push before the next step**. The date of the commit proves that the answers came first:

   ```powershell
   python -m lab.accuracy seal ../accuracy/set-1
   ```

5. Measure:

   ```powershell
   python -m lab.accuracy run ../accuracy/set-1
   ```

The table goes to `results.md` in the folder. **Only the first run counts.** Afterwards the tool may be repaired, but then a new number needs a new folder. The script marks later runs, and it refuses to run if anything changed after the seal.

## What to plant

- At least **30 examples per source type**. With 27 of 30 found, the real share lies between 74% and 97%. With fewer examples the result says very little.
- Real code is better than invented code. Take files from open-source projects, and keep the name and licence of the project in the note.
- Also plant things that only look like cryptography: comments, text, variables named `md5`, functions of your own with a familiar name.
- Include what you expect to be hard. Missing something is a result too.

| Type in `truth.csv` | What it covers | Line number |
|---|---|---|
| `python`, `java`, `go` | A call in source code that uses an algorithm | The line where the call starts |
| `configuration` | nginx and `sshd` files | Required |
| `infrastructure` | Kubernetes and Terraform files | Required |
| `endpoint` | What a server in `servers.toml` accepts, for example `127.0.0.1:18501` | Empty |
| `certificate` | The key type of a certificate. Files under `certs/` are made for you | Empty |
| `keystore` | JKS and PKCS#12 files: the key types | Empty |
| `image` | Files made by `docker save`: `library OpenSSL 3.0.17`, or a setting inside, written as `p.tar!/etc/nginx/nginx.conf` | For settings |
| `binary` | Compiled programs: `library OpenSSL`, or an algorithm taken from a library | Empty |

## How to write `truth.csv`

```text
type,place,line,what,note
python,apps/shop/login.py,14,MD5,
python,apps/shop/login.py,31,RSA-2048,key for signing
endpoint,127.0.0.1:18501,,X25519,
python,apps/shop/login.py,40,? SHA-256,only a constant
```

- **List every algorithm in every file you put in the folder.** Whatever the tool reports and you did not list counts as its mistake.
- `RSA` accepts any RSA size, `RSA-2048` only that one. Write the size if the file shows it.
- Two algorithms on one line are two rows.
- Put `?` before the name if reasonable people could disagree. Then the place counts neither for nor against.
- Import lines do not have to be listed.

Names you can use: RSA, DSA, DH, EC, ECDH, ECDSA, EdDSA, Ed25519, Ed448, X25519, X448, P-256, P-384, P-521, X25519MLKEM768 and the other ML-KEM names, ML-DSA, SLH-DSA, MD5, SHA-1, SHA-256 and the other hashes, AES, DES, 3DES, RC2, RC4, Blowfish, ChaCha20, ChaCha20-Poly1305, HMAC, PBKDF2, HKDF, scrypt, bcrypt, Argon2id. A size follows after a dash, as in `AES-256`.

## Rules

- Use throwaway keys only. Never put a real private key, password or certificate of a real service in the folder. Keys in `certs/` are made on your computer and are not committed.
- Only use servers on your own computer (`127.0.0.1`).
