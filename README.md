# secure-messaging-protocol

A small end-to-end secure messaging protocol written from scratch in Python 3.11+ with only the standard library. Alice and Bob authenticate each other with RSA, agree on keys with Diffie-Hellman, and exchange encrypted messages. An attacker proxy sits in the middle and tries to eavesdrop, tamper, forge, replay, and decrypt recorded traffic with a stolen key.

There are two protocol versions, and every attack runs against both:

- **v1:** XOR keystream encryption, an unkeyed SHA-256 hash and an RSA signature per message, and one session key.
- **v2:** hand-written ChaCha20-Poly1305 authenticated encryption, HKDF, and an HMAC key ratchet that gives forward secrecy within a session.

The live demo is at **https://ab2.jmistry.com**.

> **For learning only.** RSA, Diffie-Hellman, padding, the keystream cipher and the protocol in this repo are all hand-rolled. They are not constant-time and have not been audited. They leave out things a real protocol needs (see [Threat model](#threat-model)). Do not use this code to protect anything real. For real systems use TLS 1.3, Noise, or libsodium / `cryptography`.

## Contents

- [Layout](#layout)
- [Protocol flow](#protocol-flow)
- [Protocol v2](#protocol-v2)
- [Threat model](#threat-model)
- [Running locally](#running-locally)
- [Running the demos](#running-the-demos)
- [Docker](#docker)
- [Web viewer](#web-viewer)
- [Deploying on Dokploy](#deploying-on-dokploy)
- [Operations: CI, uptime, updates, Cloudflare](#operations)
- [Lesson: timing side channels](#lesson-timing-side-channels)
- [Tests](#tests)

## Layout

```
src/smp/
  rsa.py        Miller-Rabin, 2048-bit keygen, modular inverse, PKCS#1 v1.5 encrypt/decrypt, sign/verify over SHA-256
  dh.py         RFC 3526 group 14 (2048-bit MODP), keypairs, shared secret, SHA-256 session key derivation
  protocol.py          v1: signed handshake, JSON data messages, verification, protocol exceptions
  chacha20poly1305.py  ChaCha20, Poly1305 and the AEAD construction from RFC 8439
  kdf.py               HKDF-SHA256 (RFC 5869) and the HMAC chain ratchet
  protocol_v2.py       v2: same signed handshake, transcript-bound HKDF, AEAD messages, per-message keys
  leak.py              simulated key compromise: write a leaked key, try it on recorded traffic
  channel.py           length-prefixed TCP framing on localhost
  attacker.py          man-in-the-middle proxy: passive, tamper, forge, replay, record
  cli.py               smp keygen | bob | alice | attacker (Bob accepts v1 and v2)
  scenarios.py         the attack catalog and expected outcomes for v1 and v2
  demo.py              Alice's runner: scripted runs, hourly reruns, run requests, history
  report.py            turns the logs of one run into stages, outcomes and a verdict
  timing.py            the timing side-channel lesson
  logtee.py            copies demo output to stdout and to a JSONL file for the viewer
  viewer.py            the web page and its small JSON API (plus viewer_static/)
tests/                 pytest suite (unit, RFC vectors, integration, CLI subprocess, runner, viewer)
docker/                container entrypoint scripts
.github/               CI, uptime check, Dependabot
CONTRACT.md     the interface contract the modules were built against
```

## Protocol flow

Each party has a long-term RSA-2048 identity key. Public keys are distributed ahead of time (`smp keygen` writes them to `keys/`). Each side knows the other's public key before connecting.

### 1. Transport

Every message is one frame: a 4-byte big-endian length, then that many bytes of UTF-8 JSON. Frames larger than 1 MiB are refused.

### 2. Handshake (authenticated Diffie-Hellman)

1. **Alice → Bob: `hello`.** Alice generates an ephemeral DH keypair `(a, A = g^a mod p)` over RFC 3526 group 14 and a random 16-byte nonce `Na`. She sends:
   ```json
   {"type":"hello","version":1,"sender":"alice","recipient":"bob",
    "dh_public":"<A hex>","nonce":"<Na>","peer_nonce":null,"signature":"<hex>"}
   ```
   `signature` is Alice's RSA signature (PKCS#1 v1.5, SHA-256) over the canonical JSON of every other field.
2. **Bob verifies Alice's hello** in this order: structure, `sender == alice` and `recipient == bob`, the signature against Alice's public key, `peer_nonce` is null, and `2 ≤ A ≤ p-2`.
3. **Bob → Alice: `hello`.** Bob generates `(b, B)` and a nonce `Nb`. He replies with the same shape, signed with his key. His `peer_nonce` is set to `Na`, which ties his reply to this handshake.
4. **Alice verifies Bob's hello** the same way. She also checks that `peer_nonce == Na`, so an old reply from Bob can't be replayed to her.
5. **Both sides derive keys:**
   ```
   salt        = Na || Nb
   shared      = B^a mod p = A^b mod p
   session_key = SHA-256(salt || shared as 256 bytes)
   session_id  = SHA-256("smp-session" || salt)[:16 bytes, hex]
   ```

Each hello is signed by its sender and covers that sender's DH value and both identities. Bob's hello also covers Alice's nonce. A man in the middle can't swap in its own DH value without breaking a signature.

### 3. Data messages

For each plaintext Alice sends:

```json
{"type":"data","version":1,"session":"<session_id>","sender":"alice","seq":1,
 "nonce":"<16 random bytes hex>","ciphertext":"<hex>","hash":"<sha256 hex>","signature":"<hex>"}
```

- `ciphertext = plaintext XOR keystream`, where the keystream is `SHA-256(session_key || nonce || counter)` for counter = 0, 1, 2, ...
- `hash` is SHA-256 over the canonical JSON of every field except `hash` and `signature`.
- `signature` is Alice's RSA signature over those same fields.
- `seq` starts at 1 and increases by one per message.

### 4. Verification on receipt

Bob checks each message in this order and stops at the first failure. A rejected message changes no state.

| Step | Check | Failure raises |
|---|---|---|
| 1 | Valid JSON, exact field set, correct types and hex lengths | `MalformedMessageError` |
| 2 | `sender` is the expected peer | `UnknownSenderError` |
| 3 | Recomputed SHA-256 equals `hash` | `HashMismatchError` |
| 4 | RSA signature verifies under the peer's public key | `BadSignatureError` |
| 5 | `session` equals this session's id | `ReplayError` |
| 6 | `seq` greater than the last accepted seq, and the nonce not seen before | `ReplayError` |
| 7 | Decrypt and deliver | n/a |

All of these inherit from `ProtocolError`. Network failures, such as a connection reset, raise `ChannelError` and are reported separately from protocol rejections.

## Protocol v2

v2 keeps v1's handshake and transport and changes everything after it. Bob reads the `version` of the first `hello` and speaks whichever version Alice opened with.

### Handshake

The handshake is the same three steps as v1, with `"version": 2` in each `hello`. Each hello's RSA signature covers the version field, so an attacker can't rewrite a v2 hello as v1 to force the weaker protocol: the signature breaks (tested).

### Key derivation

```
salt     = Na || Nb
info     = "smp-v2 session keys" || SHA-256(alice_hello || bob_hello)
okm      = HKDF-SHA256(salt, shared_secret as 256 bytes, info, 80 bytes)
ck_a2b   = okm[0:32]     chain key, Alice -> Bob
ck_b2a   = okm[32:64]    chain key, Bob -> Alice
session  = okm[64:80]    session id (hex)
```

Binding the transcript hash means both sides only agree on keys if they saw byte-identical hellos.

### Messages and the ratchet

For message `n` in one direction:

```
message_key = HMAC-SHA256(ck, 0x01)
ck          = HMAC-SHA256(ck, 0x02)          old chain key is overwritten
header      = {"type":"data","version":2,"session":...,"sender":"alice","seq":n}
ciphertext, tag = ChaCha20-Poly1305(message_key, nonce = 0x00000000 || n as 8 bytes, plaintext, aad = canonical(header))
wire        = header + {"ciphertext": hex, "tag": hex}
```

On receipt Bob checks the structure, sender, session and that `seq` is new. He then steps his copy of the chain forward to `seq`, derives that one key, and verifies the Poly1305 tag over the header and ciphertext. If anything fails, the message is rejected and his state doesn't change. If it verifies, he keeps only the next chain key.

### What changes for each attack

| Attack | v1 result | v2 result |
|---|---|---|
| Flip a ciphertext bit | `HashMismatchError` (unkeyed SHA-256) | `TagMismatchError` (Poly1305) |
| Flip a bit and fix the checksum | The attacker recomputes the public SHA-256; only the RSA signature catches it: `BadSignatureError` | The tag is keyed; the attacker can only guess: `TagMismatchError` |
| Replay | `ReplayError` | `ReplayError` (each key is used once and deleted) |
| Change `seq` or `session` in the header | Signature fails | The header is AEAD associated data, so the tag fails |
| Steal the current key after message 2 | **All 4** messages decrypt (one session key) | Messages 1 and 2 stay **locked**; 3 and 4 decrypt |

v2 has no per-message RSA signature. Authenticity comes from the signed handshake plus the AEAD tag, which is cheaper, and Bob can no longer prove to a third party what Alice wrote.

### Self-checks

The ChaCha20 block function, Poly1305 and the full AEAD are checked against the test vectors in RFC 8439 sections 2.3.2, 2.5.2 and 2.8.2, and HKDF against RFC 5869 cases 1 and 3. While building them I also cross-checked against the `cryptography` package on random inputs, but that package is not a dependency.

## Threat model

**Attacker capabilities.** The attacker controls the network between Alice and Bob: it can read, drop, modify, reorder, replay and inject frames. It does not have Alice's or Bob's RSA private keys, and it cannot break SHA-256, RSA-2048 or discrete log in group 14.

**What the protocol defends against**

| Attack | Defence | What the demo shows |
|---|---|---|
| Eavesdropping on messages | Keystream encryption under a DH-derived session key | Passive attacker logs only ciphertext |
| Modifying ciphertext | SHA-256 hash over all fields | `REJECTED HashMismatchError` |
| Modifying ciphertext and fixing the hash | RSA signature over all fields | `REJECTED BadSignatureError` |
| Replaying a message within a session | Strictly increasing `seq` plus a nonce cache | `REJECTED ReplayError` |
| Replaying a message from an older session | `session` id bound to fresh handshake nonces | `REJECTED ReplayError` (tested) |
| Man in the middle on the handshake | Signed DH values; Bob's reply echoes Alice's nonce | Impostor handshake fails (tested) |

v2 adds defences against forging a checksum without keys (keyed Poly1305 tags) and against a mid-session key leak exposing earlier messages (the HMAC ratchet). The [table above](#what-changes-for-each-attack) compares the two.

**Known limitations (deliberately out of scope)**

- **v1's hash is not a secret.** It only catches naive tampering; integrity actually comes from the RSA signature. v2 fixes this with keyed AEAD tags.
- **v1's signatures give non-repudiation.** Bob can prove to a third party that Alice sent a message. v2 only signs the handshake.
- **v2 heals forward but not backward.** A stolen chain key exposes every *later* message in that session until a new handshake. Signal's double ratchet also mixes in fresh DH outputs to recover; this demo does not.
- **No key management.** DH keys are ephemeral, so recorded sessions stay safe if RSA keys leak later. But there are no certificates and no revocation.
- **No constant-time arithmetic.** Python big-int `pow` leaks timing (see the [timing lesson](#lesson-timing-side-channels)). `rsa.decrypt` uses PKCS#1 v1.5 padding, which is open to Bleichenbacher-style padding oracles if its errors are exposed. The protocol itself never uses RSA encryption.
- **The responder can be tricked into doing work.** A replayed Alice `hello` makes Bob do a DH handshake, but the attacker cannot finish it without Alice's DH private key.
- **Trust on first use of key files.** Public keys are exchanged out of band through the `keys/` directory or a Docker volume.
- **Messages are not padded to a fixed length,** so message lengths are visible to an eavesdropper.

## Running locally

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

That installs the `smp` command. `python -m smp` works too.

## Running the demos

Generate identity keys once. This writes `keys/<name>.pub.json` and `keys/<name>.priv.json`, and the private file gets mode `0600`. `keys/` is git-ignored.

```bash
smp keygen --name alice
smp keygen --name bob
```

Each demo uses three terminals, or two when there is no attacker. Start Bob first. Alice retries her connection for 10 seconds, so the order is forgiving.

### Normal exchange

```bash
smp bob --once                                              # terminal 1
smp alice -m "hello bob" -m "transfer 10 coins to carol"    # terminal 2
```

Bob prints:

```
[bob] handshake complete with alice (session 0574ff30...)
[bob] ACCEPTED seq=1 from alice: hello bob
[bob] ACCEPTED seq=2 from alice: transfer 10 coins to carol
```

### Passive eavesdropper

```bash
smp bob --once                                                         # terminal 1
smp attacker --mode passive --once                                     # terminal 2 (listens on 9001)
smp alice --port 9001 -m "hello bob" -m "transfer 10 coins to carol"   # terminal 3
```

Bob accepts both messages. The attacker sees only hellos and ciphertext:

```
[attacker:passive] client->server data from alice seq=1 ciphertext=2dc6d4d4...(9 bytes)
```

### Tampering

```bash
smp bob --once
smp attacker --mode tamper --once
smp alice --port 9001 -m "hello bob" -m "transfer 10 coins to carol"
```

The attacker flips one bit of each ciphertext, and Bob rejects every message:

```
[bob] REJECTED HashMismatchError: hash mismatch: message was modified in transit
```

To have the attacker also recompute the hash, add `--recompute-hash`. The signature then catches it:

```bash
smp attacker --mode tamper --recompute-hash --once
```
```
[bob] REJECTED BadSignatureError: bad signature: not signed by alice
```

### Replay

```bash
smp bob --once
smp attacker --mode replay --once
smp alice --port 9001 -m "hello bob" -m "transfer 10 coins to carol"
```

The attacker forwards every data message twice. Bob accepts the originals and rejects the copies:

```
[bob] ACCEPTED seq=1 from alice: hello bob
[bob] REJECTED ReplayError: replay detected: seq 1 already accepted
[bob] ACCEPTED seq=2 from alice: transfer 10 coins to carol
[bob] REJECTED ReplayError: replay detected: seq 2 already accepted
```

### Protocol v2

Add `--protocol-version 2` to Alice. Bob needs no flag. The tamper modes now end in `REJECTED TagMismatchError`, including with `--recompute-hash`.

```bash
smp alice --port 9001 --protocol-version 2 -m "hello bob" -m "transfer 10 coins to carol"
```

### Key leak

The attacker records the session. After message 2, Alice writes her current key to a directory the attacker can read, which simulates a compromised device. Once the session ends, the attacker tries that key on everything it recorded.

```bash
mkdir -p leak
smp bob --once
smp attacker --mode record --leak-dir leak --once
smp alice --port 9001 --protocol-version 2 --leak-after 2 --leak-dir leak -m one -m two -m three -m four
```

With v2 the attacker prints `seq=1 LOCKED`, `seq=2 LOCKED`, `seq=3 DECRYPTED: three` and `seq=4 DECRYPTED: four`. Run the same commands with `--protocol-version 1` and all four messages decrypt.

### CLI reference

```
smp keygen   --name NAME [--bits 2048] [--keys-dir keys]
smp bob      [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name bob] [--peer alice] [--once]
smp alice    [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name alice] [--peer bob]
             [--protocol-version {1,2}] [--leak-after N --leak-dir DIR] -m TEXT [-m TEXT ...]
smp attacker --mode {passive,tamper,replay,record} [--host 127.0.0.1] [--listen-port 9001]
             [--target-host HOST] [--target-port 9000] [--recompute-hash] [--leak-dir DIR] [--once]
python -m smp.demo   --once {full,normal,passive,tamper,forge,replay,leak}  [paths and hosts, see --help]
python -m smp.timing [--bits 1024] [--samples 15] [--out timing.json]
```

## Docker

`docker-compose.yml` runs the demo as four services on an **internal-only** Docker network, plus the web viewer:

| Service | What it does | Network | Keys it can see |
|---|---|---|---|
| `keygen` | Generates fresh RSA-2048 keys for Alice and Bob on every deploy, then exits | none | writes both key volumes |
| `bob` | `smp bob` on port 9000. Speaks v1 or v2, whichever Alice opens with | `smp-internal` | Bob's private key, Alice's public key |
| `attacker` | Five proxies in front of `bob:9000`: passive on 9101, tamper on 9102, forge on 9103, replay on 9104, record on 9105 | `smp-internal` | none of its own; reads leaked keys from the `leaked-keys` volume |
| `alice` | The runner (`python -m smp.demo`). Runs the full demo on deploy, again every hour, and whenever the page queues a run | `smp-internal` | Alice's private key, Bob's public key |
| `viewer` | Serves the [web viewer](#web-viewer) on port 8080 | `default` only, not `smp-internal` | none |

| Volume | Written by | Read by |
|---|---|---|
| `alice-keys`, `bob-keys` | keygen | alice, bob (read-only) |
| `demo-logs` | keygen, alice, bob, attacker (through `logtee`) | viewer (read-only) |
| `run-requests` | viewer (one `pending.json` at a time) | alice (picks it up and deletes it) |
| `leaked-keys` | alice, during the key-leak stage only | attacker (read-only) |

How the containers are locked down:

- No `ports:` anywhere. The viewer only declares `expose: 8080`, so nothing is published until you attach a domain to it (or use the local override below).
- The viewer isn't on `smp-internal`, so it can't open a connection to Bob, Alice or the attacker. The only thing it can do to the demo is drop a request file naming one of seven fixed scenarios.
- `smp-internal` is declared `internal: true`, so those containers have no route to the internet and nothing outside Docker can reach them. `keygen` runs with `network_mode: none`.
- The image is `python:3.15.3-slim`, pinned by digest (Dependabot proposes updates), and runs as a non-root `smp` user (uid 10001).
- Containers run with a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`.
- No keys are baked into the image. Logs and run history survive redeploys; keys don't.

Settings, as environment variables on `alice` and `viewer` in `docker-compose.yml`:

| Variable | Default | Meaning |
|---|---|---|
| `SMP_RERUN_MINUTES` | `60` | Minutes between scheduled full runs |
| `SMP_COOLDOWN_SECONDS` | `30` | Minimum gap between runs started from the page (site-wide) |
| `SMP_HISTORY` | `24` | Number of runs kept in the history menu |

Run it locally, with the viewer published on `127.0.0.1:8080` only:

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up --build -d
open http://127.0.0.1:8080
docker compose logs -f alice bob attacker   # raw logs, Ctrl-C to stop following
docker compose down -v                      # stop and delete all volumes
```

A full run has 12 stages: six attacks (normal, passive, tamper, forge, replay, key leak), each against v1 and then v2. It takes about a minute. Alice's log announces every stage with its route, expected result and the reason. Bob's log shows `ACCEPTED` / `REJECTED <Error>`, and the attacker's log shows what it saw and did. A run ends with `[demo] run <id> verdict: PASS`.

Run the test suite inside a container. The image has a separate `test` build stage, and the runtime image doesn't include pytest.

```bash
docker build --target test -t smp-test .
docker run --rm smp-test
```

## Web viewer

`python -m smp.viewer` serves one page in a dark "terminal HUD" style. The design system came from the UI UX Pro Max skill.

**Controls, always visible:**
- *Full demo* plus one button per attack. Each runs that attack against v1 and v2.
- A menu of the last 24 runs. By default it follows the latest run live.
- Copy link, and a keyboard-shortcut help dialog.

**Tabs** (each has its own link, e.g. `/?run=<id>#compare`):

| Tab | What it shows |
|---|---|
| **Live run** | Stats tiles (history, delivered, blocked, how much each version exposed after the key leak, next run). A 12-step stage picker. A route diagram of Alice → attacker → Bob, with the attacker's action and a packet animation during live stages, plus per-message results. The log for the selected stage. |
| **v1 vs v2** | Each attack side by side for both protocols, with a short reason, and the property table |
| **Timeline** | Every stage's full interleaved log |
| **Lessons** | The timing side-channel measurements as cards with bar charts |

Colours carry meaning, and every status also has an icon and text, so colour is never the only signal:

| Colour | Meaning |
|---|---|
| Green | Delivered, or still locked |
| Amber | An attack was detected and blocked |
| Red | The attacker could read the text, or a stage failed |

**Shortcuts:** `1` to `4` switch tabs, `←` and `→` move between tabs, `J` and `K` step through stages, `R` runs the full demo, `L` follows the latest run, `C` copies the link, and `?` opens help.

**Accessibility:**
- A skip link, and tabs that follow the standard ARIA pattern.
- One atomic status region, so screen readers announce one message at a time.
- Visible focus rings and 44px touch targets.
- WCAG AA contrast on every text and background pair (the lowest is 5.3:1).
- Animations turn off when `prefers-reduced-motion` is set, and the layout reflows at small widths.

**Polling:** it refreshes every 2 seconds while a run is live and every 10 seconds otherwise, and pauses while the tab is hidden.

**Assets:** Fira Sans and Fira Code (SIL Open Font License 1.1; licence files in `src/smp/viewer_static/fonts/`) and Phosphor icons (MIT, `LICENSE-phosphor-icons.txt`) are served from the viewer itself, inlined as an SVG sprite. Nothing loads from a third party, so the CSP stays `'self'`-only.

### Data flow

Each container's script pipes its output through `python -m smp.logtee <name> /logs`. That prints every line as normal, so Dokploy's Logs tab still works, and also appends it with a timestamp to `/logs/<name>.jsonl`. Files rotate at 2 MB, and one old file is kept. The runner writes `runs.json` (history), `runner.json` (idle or running, next scheduled run, cooldown) and `timing.json`. The viewer cuts the log streams into runs by their start and finish times.

### API

| Method and path | What it does |
|---|---|
| `GET /api/report[?run=<id>]` | Report for one run, the latest by default: verdict, stages, matrix, history, runner status |
| `GET /api/runs` | History and runner status |
| `GET /api/timing` | The latest timing measurements |
| `POST /api/run` | Body `{"scenario": "<full\|normal\|passive\|tamper\|forge\|replay\|leak>"}`. Returns 202 when queued, 409 while a run is active or queued, 429 during the cooldown (both with `Retry-After`), 400 for a bad scenario, 403 for a cross-site request |
| `GET /healthz` | `ok` |

### Abuse protection on `POST /api/run`

- Only seven fixed scenario names are accepted. Nothing from the request reaches a command line or a file path.
- One run at a time, one queued request at most (the file is created with `O_EXCL`), and a 30-second site-wide cooldown. Anyone can watch, and at most one run starts every 30 seconds whatever the traffic.
- Every request needs a custom `X-SMP-Request: run` header and an `application/json` body. A cross-site page can't send either without a CORS preflight, and the server refuses preflights (`OPTIONS` gets 405). If an `Origin` header is present, it must match the host.
- Bodies over 1 KB are refused, and the connection is closed after every POST.

### Headers

Every response, including 404s and 405s, carries the six headers securityheaders.com grades:

- `Strict-Transport-Security` (2 years)
- a strict `Content-Security-Policy` (same-origin scripts, styles and fonts only) with no `unsafe-inline` or `unsafe-eval`
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- a deny-all `Permissions-Policy`

It also sends cross-origin isolation headers and no `Server` header. `tests/test_viewer.py` checks all of these on every kind of response. Log text is rendered with `textContent`, never as HTML. What visitors see is exactly what the containers logged: demo plaintexts, ciphertext prefixes, session ids and DH public values. During the key-leak stage, the leaked key itself is never logged, only what it decrypted.

## Deploying on Dokploy

### 1. Create the compose service

1. In Dokploy, open (or create) a **Project** and click **Create Service → Compose**.
2. Choose Compose Type **Docker Compose**, not Stack, because Stack mode does not support `build:`.
3. Under **Provider**, pick one:
   - **Git**: repository URL `https://github.com/anirvanbagchi/secure-messaging-protocol.git`, branch `main`. No credentials are needed for a public repo.
   - **GitHub**: select the `secure-messaging-protocol` repository and branch `main`. This needs the Dokploy GitHub app connected to your account.
4. Set **Compose Path** to `./docker-compose.yml` and **Save**.
5. Leave **Isolated Deployments** off and don't add any ports.

### 2. Point the domain at the server

At the DNS provider for `jmistry.com`, add a record for `ab2`:

| Type | Name | Value |
|---|---|---|
| `A` | `ab2` | your Dokploy server's public IPv4 address |
| `AAAA` (optional) | `ab2` | the server's IPv6 address, if it has one |

If the zone is on Cloudflare, set the record to **DNS only** (grey cloud) for the first deploy so Let's Encrypt can issue the certificate. You can switch it to proxied afterwards, with SSL mode **Full (strict)**. Check with `dig +short ab2.jmistry.com`, which should print the server IP.

### 3. Attach the domain to the viewer only

In the compose service, open the **Domains** tab (`u`) and add a domain:

| Field | Value |
|---|---|
| Service Name | `viewer` |
| Host | `ab2.jmistry.com` |
| Path | `/` |
| Container Port | `8080` |
| HTTPS | on |
| Certificate | Let's Encrypt |

Add a domain **only** for `viewer`. Never add one for `bob`, `alice`, `attacker` or `keygen`. Dokploy adds its Traefik labels and `dokploy-network` only to the service the domain points at. The other services stay on the internal-only `smp-internal` network, which the viewer isn't part of.

### 4. Deploy

Click **Deploy** (on the **General** tab). The **Deployments** tab (`d`) shows the build. When it finishes:

- `keygen` exits with code 0. That's expected.
- After about a minute, `https://ab2.jmistry.com` shows all 12 stages as **pass** and the verdict **pass**. The timing table fills in shortly after.
- The **Logs** tab (`l`) still shows each container's raw output: `alice` for stage banners, `bob` for `ACCEPTED`/`REJECTED`, `attacker` for what the man in the middle did, and `viewer` for HTTP access lines.

### 5. Check that only the viewer is reachable

- **Domains → Preview Compose** should show Traefik labels and `dokploy-network` on `viewer` only. There should be no `ports:` on any service.
- On the server, `docker ps` should show an empty PORTS column for every container.
- `curl -I https://ab2.jmistry.com` should return `200` with the `Content-Security-Policy` header.
- `curl -X POST https://ab2.jmistry.com/` should return `405`.

### Rerun, stop, remove

- **Rerun the demo:** press a button on the page, or wait for the hourly run. **Deploy** also starts a run, with fresh keys.
- **Take the page offline but keep the demo:** delete the domain in the **Domains** tab and redeploy.
- **Stop:** use **Stop** on the **General** tab.
- **Delete:** tick the delete-volumes option to also remove the key and log volumes.

### Troubleshooting

- **Certificate not issued, or a browser warning:** the DNS record isn't pointing at the server yet, or Cloudflare is proxying it during issuance. Fix DNS, then redeploy or re-save the domain.
- **404 from Traefik:** the domain is attached to the wrong service or port. It must be `viewer` on port `8080`.
- **Page says "waiting" forever:** open the `alice` and `keygen` logs. `keygen` must have exited with code 0 before the others start.
- **Buttons stay disabled:** a run is active or the 30-second cooldown hasn't passed. The status line above the buttons says which.

## Operations

### CI (`.github/workflows/ci.yml`)

Every push and pull request runs:

- the test suite on Python 3.11, 3.12, 3.13, 3.14 and 3.15, failing if any test is skipped or any code file has a comment
- the suite inside the Docker `test` image
- the whole compose stack, waiting for the first run's verdict to be `pass`
- a check that `docker-compose.yml` publishes no ports

Dokploy still deploys on every push, so CI flags a bad commit but doesn't block the deploy.

### Uptime (`.github/workflows/uptime.yml`)

Every 15 minutes GitHub runs a check against the live site:

- `/healthz` answers
- the latest run's verdict is `pass` or `running`
- all six security headers are present

If any check fails, the run fails and GitHub emails the repository owner. Set a repository variable `SITE_URL` to check a different host. GitHub pauses scheduled workflows after 60 days without commits; re-enable it from the Actions tab if that happens.

### Dependency updates (`.github/dependabot.yml`)

Each week Dependabot proposes updates to the pinned base image digest, the GitHub Actions versions and pytest. Each pull request runs CI first.

### Cloudflare edge settings

The site sits behind Cloudflare. For an A+ on SSL Labs and securityheaders.com:

- **SSL/TLS → Overview:** Full (strict)
- **SSL/TLS → Edge Certificates:** Minimum TLS Version 1.2, TLS 1.3 on, Always Use HTTPS on
- Leave Cloudflare's own HSTS setting **off**, because the app already sends HSTS and two copies are flagged.

If Cloudflare's bot protection ever challenges the uptime check, add a WAF rule that skips it for `/healthz` and `/api/report`.

## Lesson: timing side channels

When the runner starts, it measures four things on the server and shows them on the page (`python -m smp.timing` prints the same table locally):

| Measurement | What it shows | Measured (laptop / live server) |
|---|---|---|
| Naive square-and-multiply, 1024-bit exponent with 64 vs 960 one-bits | Every 1 bit costs an extra multiplication, so runtime tracks the secret exponent | 1.9× / 1.3× |
| Python's `pow()`, same exponents | A windowed method hides most of the pattern, but it isn't designed to be constant time | 1.15× / 0.95× |
| Early-exit byte compare, mismatch at byte 1 vs byte 4096 | Response time reveals how many leading bytes of a guessed MAC were right | 297× / 253× |
| `hmac.compare_digest`, same inputs | Constant time | 1.01× / 1.00× |

The numbers vary from run to run and machine to machine. The comparison results are dramatic everywhere, while the modexp gap depends on the CPU and on load.

This is why the protocol checks hashes, tags and nonces with `hmac.compare_digest`, and why real RSA implementations use blinding and constant-time ladders, which this project doesn't.

## Tests

```bash
python -m pytest
```

The suite covers:

- **Unit tests** for RSA (primality, keygen, inverse, padding, sign/verify), DH (the group 14 prime is checked against the RFC formula), the protocol (every rejection path and its order), framing and the attacker.
- **Integration tests** that run Alice, Bob and the attacker over real sockets in every mode.
- **CLI tests** that run `python -m smp` as separate processes.
- **Extra cases:** cross-session replay, impostor handshake, and a connection reset being reported as an error rather than a clean close.
- **v2:** RFC 8439 and RFC 5869 test vectors, the AEAD rejecting any changed byte, the handshake agreeing on keys, tag and header tampering, replay, gaps, cross-session replay, version downgrade, and checking that earlier message keys can't be derived from a later chain key.
- **Key leak:** v1 exposes all messages, and v2 only the ones after the leak, both in unit tests and over real sockets through the record proxy.
- **Runner:** a full 12-stage run against real Bob and attacker threads must pass, plus history capping, request handling, scheduling, and stage errors failing the run.
- **Viewer:** the report builder (pass, fail, running, plaintext leak, matrix), log rotation, every API endpoint, rate limiting and cross-site refusal, and the security headers on every response.
- **Timing:** the lesson's measurements show the expected direction.

The suite runs with no skipped tests.

## License

MIT. See [LICENSE](LICENSE).
