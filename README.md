# secure-messaging-protocol

A small end-to-end secure messaging protocol written from scratch in Python 3.11+ with only the standard library. Alice and Bob authenticate each other with RSA, agree on a session key with Diffie-Hellman, and exchange encrypted messages that carry a hash, a signature, a sequence number and a nonce. An attacker proxy sits in the middle and tries to eavesdrop, tamper and replay. The demo shows each attack failing.

> **For learning only.** RSA, Diffie-Hellman, padding, the keystream cipher and the protocol in this repo are all hand-rolled. They are not constant-time and have not been audited. They leave out things a real protocol needs (see [Threat model](#threat-model)). Do not use this code to protect anything real. For real systems use TLS 1.3, Noise, or libsodium / `cryptography`.

## Contents

- [Layout](#layout)
- [Protocol flow](#protocol-flow)
- [Threat model](#threat-model)
- [Running locally](#running-locally)
- [Running the demos](#running-the-demos)
- [Docker](#docker)
- [Web viewer](#web-viewer)
- [Deploying on Dokploy](#deploying-on-dokploy)
- [Tests](#tests)

## Layout

```
src/smp/
  rsa.py        Miller-Rabin, 2048-bit keygen, modular inverse, PKCS#1 v1.5 encrypt/decrypt, sign/verify over SHA-256
  dh.py         RFC 3526 group 14 (2048-bit MODP), keypairs, shared secret, SHA-256 session key derivation
  protocol.py   signed handshake, JSON data messages, verification, protocol exceptions
  channel.py    length-prefixed TCP framing on localhost
  attacker.py   man-in-the-middle proxy: passive, tamper, replay
  cli.py        smp keygen | bob | alice | attacker
  logtee.py     copies demo output to stdout and to a JSONL file for the viewer
  viewer.py     read-only web page that shows the latest demo run (plus viewer_static/)
tests/          pytest suite (unit, integration, and CLI subprocess tests)
docker/         container entrypoint scripts for the scripted demo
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

**Known limitations (deliberately out of scope)**

- **The hash is not a secret.** It only catches naive tampering. Integrity actually comes from the RSA signature. A real design would use an AEAD such as AES-GCM or ChaCha20-Poly1305, with a MAC keyed by the session key.
- **The signatures give non-repudiation.** Bob can prove to a third party that Alice sent a message, and many messaging designs avoid that on purpose.
- **No key management.** DH keys are ephemeral, so recorded sessions stay safe if RSA keys leak later. But there are no certificates, no revocation, and no rekeying within a long session.
- **No constant-time arithmetic.** Python big-int `pow` leaks timing. `rsa.decrypt` uses PKCS#1 v1.5 padding, which is open to Bleichenbacher-style padding oracles if its errors are exposed. The protocol itself never uses RSA encryption.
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

### CLI reference

```
smp keygen   --name NAME [--bits 2048] [--keys-dir keys]
smp bob      [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name bob] [--peer alice] [--once]
smp alice    [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name alice] [--peer bob] -m TEXT [-m TEXT ...]
smp attacker --mode {passive,tamper,replay} [--host 127.0.0.1] [--listen-port 9001]
             [--target-host HOST] [--target-port 9000] [--recompute-hash] [--once]
```

## Docker

`docker-compose.yml` runs the demo as four services on an **internal-only** Docker network, plus a read-only web viewer:

| Service | What it does | Network | Keys it can see |
|---|---|---|---|
| `keygen` | Generates fresh RSA-2048 keys for Alice and Bob, then exits | none | writes both volumes |
| `bob` | `smp bob` on port 9000, serving connections in a loop | `smp-internal` | Bob's private key, Alice's public key |
| `attacker` | Four proxies in front of `bob:9000`: passive on 9101, tamper on 9102, tamper with hash recompute on 9103, replay on 9104 | `smp-internal` | none |
| `alice` | Runs the scripted demo (stages 1 to 4), then idles | `smp-internal` | Alice's private key, Bob's public key |
| `viewer` | Serves the [web viewer](#web-viewer) on port 8080 | `default` only, not `smp-internal` | none (reads the `demo-logs` volume read-only) |

How the containers are locked down:

- No `ports:` anywhere. The viewer only declares `expose: 8080`, so nothing is published until you attach a domain to it (or use the local override below).
- The viewer isn't on `smp-internal`, so it can't reach Bob, Alice or the attacker. It only reads the `demo-logs` volume, mounted read-only.
- `smp-internal` is declared `internal: true`, so the containers have no route to the internet and nothing outside Docker can reach them.
- `keygen` runs with `network_mode: none`.
- Images are based on `python:3.12-slim` and run as a non-root `smp` user (uid 10001).
- Containers run with a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`.
- No keys are baked into the image. Keys are generated at startup into two named volumes (`alice-keys`, `bob-keys`) and regenerated on every deploy.

Run the scripted demo locally:

```bash
docker compose up --build -d
docker compose logs -f alice bob attacker   # Ctrl-C to stop following
docker compose down -v                      # stop and remove the key and log volumes
```

To open the viewer locally as well, add the override file, which publishes it on `127.0.0.1:8080` only:

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up --build -d
open http://127.0.0.1:8080
```

The demo runs once in this order:

1. Normal exchange
2. Passive eavesdropper
3. Tamper: (a) flip one ciphertext bit, then (b) flip one bit and recompute the hash
4. Replay

Alice's log announces each stage and the expected result. Bob's log shows the matching `ACCEPTED` / `REJECTED` lines, and every accepted plaintext is labelled with its stage. When it finishes, Alice prints `DEMO COMPLETE` and the containers stay up idle. Redeploy, or run `docker compose up -d --force-recreate`, to run it again with fresh keys.

Expected Bob output for one full run:

```
[bob] ACCEPTED seq=1 from alice: [stage 1 normal] hello bob
[bob] ACCEPTED seq=2 from alice: [stage 1 normal] transfer 10 coins to carol
[bob] ACCEPTED seq=1 from alice: [stage 2 passive] hello bob
[bob] ACCEPTED seq=2 from alice: [stage 2 passive] transfer 10 coins to carol
[bob] REJECTED HashMismatchError: hash mismatch: message was modified in transit
[bob] REJECTED HashMismatchError: hash mismatch: message was modified in transit
[bob] REJECTED BadSignatureError: bad signature: not signed by alice
[bob] REJECTED BadSignatureError: bad signature: not signed by alice
[bob] ACCEPTED seq=1 from alice: [stage 4 replay] hello bob
[bob] REJECTED ReplayError: replay detected: seq 1 already accepted
[bob] ACCEPTED seq=2 from alice: [stage 4 replay] transfer 10 coins to carol
[bob] REJECTED ReplayError: replay detected: seq 2 already accepted
```

Run the test suite inside a container. The image has a separate `test` build stage, and the runtime image doesn't include pytest.

```bash
docker build --target test -t smp-test .
docker run --rm smp-test
```

## Web viewer

`python -m smp.viewer` serves one read-only page showing the most recent demo run:

- a **verdict** (waiting, running, pass, or fail)
- a **scoreboard** with, for each stage, the outcomes Bob should log, the outcomes he did log, and pass or fail
- a **timeline** per stage, with Alice, Bob and the attacker's lines interleaved in order. Delivered messages are green, blocked ones red, and attacker actions are marked.

It refreshes every 2 seconds while the demo runs, then every 15 seconds.

How the data gets there: each container's script pipes its output through `python -m smp.logtee <name> /logs`. That prints every line as normal, so Dokploy's log viewer still works, and also appends it with a timestamp to `/logs/<name>.jsonl` on the `demo-logs` volume. `keygen` clears the old files on every deploy, so the page always shows the latest run.

What the viewer can and can't do:

- It only answers `GET` / `HEAD` for `/`, `/app.js`, `/app.css`, `/api/report` and `/healthz`. Everything else gets `404`, or `405` for other methods.
- It never touches the protocol. It has no keys and no route to Bob.
- Every response, including 404s and 405s, carries the six headers securityheaders.com grades:
  - `Strict-Transport-Security`
  - a strict `Content-Security-Policy` with no `unsafe-inline` or `unsafe-eval`
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - a deny-all `Permissions-Policy`

  It also sends cross-origin isolation headers and no `Server` header. `tests/test_viewer.py` checks all of these on every response.
- Log text is rendered with `textContent`, never as HTML.
- What a visitor sees is exactly what the containers logged: demo plaintexts accepted by Bob, ciphertext prefixes, session ids and DH public values. No private key material is ever logged.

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
- After about 20 seconds, `https://ab2.jmistry.com` shows all five stages as **Pass** and the verdict **pass**.
- The **Logs** tab (`l`) still shows each container's raw output: `alice` for stage banners, `bob` for `ACCEPTED`/`REJECTED`, `attacker` for what the man in the middle did, and `viewer` for HTTP access lines.

### 5. Check that only the viewer is reachable

- **Domains → Preview Compose** should show Traefik labels and `dokploy-network` on `viewer` only. There should be no `ports:` on any service.
- On the server, `docker ps` should show an empty PORTS column for every container.
- `curl -I https://ab2.jmistry.com` should return `200` with the `Content-Security-Policy` header.
- `curl -X POST https://ab2.jmistry.com/` should return `405`.

### Rerun, stop, remove

- **Rerun the demo:** click **Deploy** again. Keys and logs are regenerated, and the page resets and fills in again.
- **Take the page offline but keep the demo:** delete the domain in the **Domains** tab and redeploy.
- **Stop:** use **Stop** on the **General** tab.
- **Delete:** tick the delete-volumes option to also remove the key and log volumes.

### Troubleshooting

- **Certificate not issued, or a browser warning:** the DNS record isn't pointing at the server yet, or Cloudflare is proxying it during issuance. Fix DNS, then redeploy or re-save the domain.
- **404 from Traefik:** the domain is attached to the wrong service or port. It must be `viewer` on port `8080`.
- **Page says "waiting" forever:** open the `alice` and `keygen` logs. `keygen` must have exited with code 0 before the others start.

## Tests

```bash
python -m pytest
```

The suite covers:

- **Unit tests** for RSA (primality, keygen, inverse, padding, sign/verify), DH (the group 14 prime is checked against the RFC formula), the protocol (every rejection path and its order), framing and the attacker.
- **Integration tests** that run Alice, Bob and the attacker over real sockets in every mode.
- **CLI tests** that run `python -m smp` as separate processes.
- **Extra cases:** cross-session replay, impostor handshake, and a connection reset being reported as an error rather than a clean close.
- **Viewer tests:** the report builder (pass, fail, running, plaintext leak), the log tee, the HTTP endpoints and headers, and a real protocol run that is fed through the viewer.

The suite runs with no skipped tests.

## License

MIT. See [LICENSE](LICENSE).
