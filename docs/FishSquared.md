# Blowfish² (Blowfish Squared), protocol version 1

Blowfish² is an authenticated successor to FiSH (Blowfish) for IRC. It was designed so that a client can speak it
next to FiSH 10 without breaking anything: FiSH clients only react to `+OK `, `mcps ` and `DH1080_*`, and
Blowfish² uses none of those.

It uses only widely available primitives: ECDH and ECDSA on NIST P-256, HKDF-SHA256, AES-256-GCM, and
PBKDF2-SHA256.

Despite the name, Blowfish² does not use Blowfish: the name says what it replaces (FiSH's Blowfish), and
Blowfish's 64-bit block is one of the weaknesses it removes. Until 2026-11-25 it was called Fish²; the label
below keeps that name, so the wire format did not change.

The label `L` = UTF-8 `"Fish² v1"` (9 bytes) separates every derivation. Base64 is standard base64 with
padding. All integers are big-endian.

## What it fixes compared with FiSH

| FiSH | Blowfish² |
|---|---|
| No integrity check: messages can be altered, and wrong keys give noise | AES-GCM: any change is detected |
| Messages can be replayed or passed off as another nick's | Counters and the sender nick are authenticated |
| Typed keys used raw, so they can be guessed offline | Channel passphrases go through PBKDF2 (600 000 rounds, salted per channel) |
| No forward secrecy | Queries: a new key for every message; the session is renewed every 24 h or 1000 messages |
| DH1080: unauthenticated, one fixed 1080-bit group | Signed ephemeral ECDH, with identities pinned on first use and safety numbers / emoji to verify |
| Lengths visible to 8 bytes | Padded to 32/64/128/256 bytes, then multiples of 64 |
| `/me` visible as CTCP ACTION | Whether a line is an action is inside the encryption |

## Identities

Each user has a long-term ECDSA P-256 key pair. Public keys travel as the 65-byte uncompressed point
(`0x04 || X || Y`).

Clients pin the identity seen for a nick (per network) on first use. A different identity for that nick must not
be used until the user accepts it.

- **Safety number** for identities `a`, `b`: sort the two keys bytewise (`lo`, `hi`).
  `h1 = SHA-256(L || lo || hi)`, `h2 = SHA-256(h1)`. Show 12 groups of 5 digits: group `i` is
  `uint32(h1||h2 at offset 4i) mod 100000`.
- **Emoji** come only from the live comparison below, never from the identity keys alone. Seven emoji are 42
  bits, and someone in the middle who could compute them in advance could search for keys that give both victims
  the same emoji (about 2^42 attempts). The safety number (about 199 bits) has no such problem.

### Emoji comparison (control messages)

The Matrix/Element way, with a commitment, over the Blowfish² session:

```
A → B  sas1 <id> <commit>        id = 8 random bytes, commit = SHA-256(L || "sas commit" || id || nA)
B → A  sas2 <id> <nB>            nB = 32 random bytes
A → B  sas3 <id> <nA>            nA = 32 random bytes; B checks it against commit
```

- All three are control messages (flag bit 1), base64 fields.
- `h = SHA-256(L || "sas" || lo || hi || id || nA || nB)`, where `lo`/`hi` are the two identity keys of the
  session, sorted bytewise. The first 42 bits of `h` give 7 × 6 bits, and each 6-bit value indexes the 64-entry
  Matrix SAS emoji table.
- A commits to `nA` before it sees `nB`, and B picks `nB` without knowing `nA`. So nobody, a relay included, can
  steer the result: with a man in the middle, the two sides see the same emoji with odds of 1 in 2^42 per try.
- If both start at once, the side that starts handshakes keeps its own comparison; the other one answers it.
- A client that does not know these messages ignores them, so the starter gives up after a timeout (cpIRC:
  90 s) and points to the safety number.
- The users compare the emoji by voice or video, not in the chat itself, then mark the contact as verified.

## Discovery

A client announces support with a CTCP **reply** (in a NOTICE): `\x01FSQ HELLO 1\x01`. cpIRC sends it after a
DH1080 exchange, or on request. A client that receives it replies with its own HELLO once a minute at most.

When neither side has a session, the side whose case-folded nick sorts lower starts the handshake.

## Handshake (NOTICEs)

```
A → B  FSQ_INIT 1 <sid> <ephA> <idA>
B → A  FSQ_RESP 1 <sid> <ephB> <idB> <sigB>
A → B  FSQ_FIN  1 <sid> <sigA>
```

- `sid` is 16 random bytes. `eph*` are ephemeral ECDH P-256 public keys; `id*` are the identity keys.
- `TH = SHA-256(L || "handshake" || sid || ephA || idA || ephB || idB)`
- `sigB = ECDSA-P256-SHA256_B(TH || "resp")`, `sigA = ECDSA_A(TH || "fin")`. Signatures are IEEE P1363
  (64 bytes).
- `ss = ECDH(ephA, ephB)` (raw X coordinate), `prk = HKDF-Extract(salt = TH, ikm = ss)`
- `chainAB = HKDF-Expand(prk, "a->b", 32)`, `chainBA = HKDF-Expand(prk, "b->a", 32)`

A verifies `sigB` before sending FIN, and B verifies `sigA` before using the session. Each side checks the peer
identity against its pin before answering.

### Post-quantum hybrid (ML-KEM-768, optional)

A client whose crypto library has ML-KEM (Windows 11 CNG, OpenSSL 3.5+) may add it. Clients without it ignore
the extra field and the `FSQ_PQ` notices, and the handshake stays classic.

```
A → B  FSQ_PQ   1 <sid> <i>/<n> <piece>              (n notices: A's ML-KEM-768 encapsulation key, base64, ≤380 chars each)
A → B  FSQ_INIT 1 <sid> <ephA> <idA> pq=<n>
B → A  FSQ_PQ   1 <sid> <i>/<m> <piece>              (m notices: the ML-KEM ciphertext for that key)
B → A  FSQ_RESP 1 <sid> <ephB> <idB> <sigB> pq=<m>
A → B  FSQ_FIN  1 <sid> <sigA>
```

- The pieces come before the line that announces them; the receiver joins pieces `1..n` in order and base64-decodes.
- B, if it supports ML-KEM and received all pieces, encapsulates to A's key: `(ct, ssKem)`. Otherwise it answers
  classically (no `FSQ_PQ`, no `pq=`).
- With ML-KEM: `TH = SHA-256(L || "handshake" || sid || ephA || idA || ephB || idB || "pq" || SHA-256(ek) || SHA-256(ct))`
  and `ikm = ss || ssKem`. Both signatures cover `TH`, so changing the key, the ciphertext or the `pq=` field
  makes the signatures fail.
- **Downgrade protection:** an attacker can strip the ML-KEM offer and get a classic handshake. A client therefore
  remembers per contact that a handshake once used ML-KEM and refuses later classic handshakes with that contact
  (both as initiator and responder) until the user explicitly allows it (`/fsq classic <nick>`).
- Sessions made this way are marked post-quantum; message formats do not change.

`FSQ_RESET 1` means "I have no session with you". The notice is not authenticated (the sender has no session
to authenticate it with), so the receiver must not let it weaken anything:

- It **retires** its current session with that nick: it sends nothing more with it, but keeps reading with it
  until a new session is up (the reset may be forged).
- It starts or requests a new handshake, which is signed.

**No silent downgrade:** once a contact's identity is pinned, a client must not fall back to FiSH or plain text
on its own when there is no session (after a reset, a restart, or a handshake that someone blocks). cpIRC keeps
such lines and sends them with Blowfish² as soon as the session is up. If none comes up within about a minute, it
tells the user, who can send them without Blowfish² (`/fsq fallback <nick>`, allowed until Blowfish² is back) or drop
them (`/fsq discard <nick>`). The plain-text prefix still sends one line in plain text on purpose.

## Query messages (PRIVMSG / NOTICE)

```
+FSQ base64( header || ciphertext || tag )
header = 0x01 || 'Q' || sid[0..4] || counter:uint32
```

- **Per-message key:** `mk = HKDF-Expand(chain, "message", 44)`. The key is `mk[0..32]` and the nonce is
  `mk[32..44]`. Then `chain = HKDF-Expand(chain, "chain", 32)`, and the old chain value is wiped.
- **AAD:** `L || header || sid (16) || direction`. The direction is `0` for messages from the initiator and
  `1` for messages from the responder.
- **Plaintext:** `flags:uint8 || length:uint16 || UTF-8 text || zero padding`.
  - flags bit 0 = action, bit 1 = control message.
  - bit 2 = "more follows": the message was split, and this is not its last part. Bits 3–7 = the part number
    (from 0, modulo 32); both are 0 for a line that was not split.
  - Receivers ignore flag bits they do not know, so version-1 clients without bits 2–7 still read these lines.
  - The same plaintext format is used for channel and group lines.
  - Padding goes to 32, 64, 128 or 256 bytes, then to a multiple of 64.
- **Ordering:** the receiver keeps the next expected counter and up to 500 skipped message keys. It accepts
  each counter once. A message that fails authentication changes no state.
- **Missing messages:** IRC keeps the order of one sender's lines, so a skipped counter that is still missing
  after a short while (cpIRC: 30 s) was lost or held back, and the receiver says so. The same goes for a split
  message whose next part does not arrive. In channels with a shared key the counters are clock times, so only
  the part numbers show a loss: a part number that is not the expected one means that a part went missing.
- **Renewal:** a sender renews after 1000 messages or 24 hours by starting a new handshake. The receiver keeps
  the previous session until the first message on the new one arrives.

**Control messages** (flag bit 1) are never shown as chat. Version 1 defines:

- `rekey <#channel> <key>`: a new channel key. The user is asked before it is used.
- `gkey <#channel> <sid> <index> <chain> <signing key>`: the sender's group session for a channel (see Group channels).
- `gkeyreq <#channel> <sid>`: "please send me your group session `sid` for this channel".

## Channel messages

```
+FSQ base64( header || ciphertext || tag )
header = 0x01 || 'C' || counter:uint64 || nonce:12 (random)
```

- **Channel key text:** "fsq:" followed by the key.
  - If the key is 43 base64url characters (32 bytes), those bytes are the input key material.
  - Anything else is a passphrase: `ikm = PBKDF2-SHA256(passphrase, L || "channel passphrase|" || lower(channel), 600000, 32)`.
- **AES key:** `HKDF-Expand(HKDF-Extract(salt = L, ikm), "channel|" || lower(channel), 32)`
- **AAD:** `L || header || lower(channel) || 0x00 || lower(sender nick)`.
- **Counter:** microseconds since 1970, strictly increasing per sender. The receiver rejects a counter that is not
  greater than the last one from that sender. For the first message it sees from a sender, it rejects counters
  more than one hour away from its own clock.
- **Topics:** the sender is the empty string and the counter is 0. Servers repeat topics, so topics have no
  replay check.

A shared channel key means every member can write as any other member. Blowfish² channels protect against the
server and outsiders, not against members. Group channels (next section) close that gap.

## Group channels (Megolm-style), key text `fsq:group`

`fsq:group` is not a key but the switch for this mode: there is no shared key. Every member has an **outbound
group session** per channel and hands it to every other member over their Blowfish² query session (as a control
message), so a session is only as trustworthy as the pinned identity it came through.

- **Session:** `sid` = 8 random bytes, `chain` = 32 random bytes, `index` = 0, and an ECDSA P-256 signing key pair.
- **Sharing:** `gkey <#channel> <sid> <index> <chain> <signing public key>` (base64; the public key as the 65-byte
  point). A member who was in the channel when lines went out without them having the key yet receives the chain
  from the first such line; anyone else receives the current index, so later joiners cannot read earlier lines.
- **Ratchet:** for each line, `mk = HKDF-Expand(chain, "group message", 44)` (key 32, nonce 12), then
  `chain = HKDF-Expand(chain, "group chain", 32)` and the old chain is wiped. Receivers keep up to 200 message keys
  for skipped lines and accept at most 2000 lines ahead.
- **Wire:**
  ```
  +FSQ base64( header || ciphertext || tag || signature )
  header = 0x01 || 'G' || sid:8 || index:uint32
  ```
  - AAD: `L || header || lower(channel) || 0x00 || lower(sender nick)`; plaintext padded as for queries.
  - `signature = ECDSA-P256-SHA256(L || "group" || header || ciphertext || tag)` with the sender's session signing
    key, IEEE P1363 (64 bytes). Receivers check the signature before decrypting, so members cannot write as each
    other.
  - A skipped index that stays missing is reported, as for queries.
- **Missing keys:** a line from an unknown `sid` is kept (up to 30 per session) and `gkeyreq` is sent to the
  sender; when the `gkey` arrives, the kept lines are decrypted and shown.
- **Renewal:** a sender starts a new session after 500 lines, 7 days, or when someone who had the session leaves
  the channel (PART, KICK, QUIT), so former members cannot read on.
- **Restart:** sessions live in memory; after a restart a client asks for keys again (`gkeyreq`) and sends its new
  session to members. Lines sent before the receiver got a session stay unreadable to it (forward secrecy).
- Topics cannot be encrypted in this mode (there is no key everyone holds).

## Other clients

- **AdiIRC:** the Blowfish² plugin (project `adiirc-fish2`, 0.2.0 and later) speaks everything above next to FiSH 10:
  queries with ML-KEM hybrid handshakes, `fsq:` and group channels, emoji comparison, and encrypted DCC file
  transfers (not DCC chats: it answers a chat offer with a note). Its ML-KEM comes from BouncyCastle, so it works
  on any Windows version.

## Known limits / future work

- **Identities** are per client installation. cpIRC's encrypted key backup (FiSH › Back up keys) carries the
  identity to another computer, so contacts' verifications still hold; there is no Element-style cross-signing
  between several devices with different identities.
- **Post-quantum signatures:** the hybrid protects the session keys against a future quantum computer (record
  now, decrypt later). Identities still use ECDSA P-256; an ML-DSA hybrid can follow the same pattern once
  ML-DSA is common.
- **Group channels** on networks where members cannot all reach each other by query (e.g. `+R` users) only reach
  the members who can.
