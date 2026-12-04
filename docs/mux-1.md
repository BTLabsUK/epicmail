# mux/1: one socket, many mailboxes

This document describes mux/1 as epicmail implements it. The protocol is frozen: a wire change needs a new version (mux/2).

mux/1 is an optional extension to the Epicbox 3.0.0 websocket protocol. One socket carries any number of proven mailboxes. The relay pushes each message as soon as it is stored. The client acknowledges messages without signatures. A token lets a client resume a session after a reconnect without signing again.

A client that does not ask for mux/1 sees plain 3.0.0. A relay that does not offer it answers the request with a plain `Ok`, and the client carries on with 3.0.0.

## 1. Conventions

- Frames are JSON text frames, one object per frame, with a `type` field. As in 3.0.0, the relay matches `type` without regard to case. It always sends the exact spelling shown here.
- `mailbox` is the bare 52-character base58check public key. In Attach a client may send a full address (`epicbox://key@domain:port`). The relay keeps only the key, and every reply names the bare key.
- `id` is the relay's message id, the same value as `epicboxmsgid` in 3.0.0. It matches `[A-Za-z0-9_-]{1,64}`; this relay issues 32 alphanumeric characters. A message keeps its `id` for life: across sockets, resumes, holds and relay restarts. Clients deduplicate by it.
- `ref` is optional on every client frame. It is a string of at most 64 characters. The relay copies it into the `Ok`, `Error` or `Attached` that answers that frame. Pushed frames (`Mail`, `Detached`) carry no `ref`.
- Unknown fields are ignored on both sides. Unknown frame types from the client get `Error` with `code: "unknown_type"`. The socket stays open.
- Liveness uses websocket ping frames. The relay pings every 30 s and closes a socket that has sent nothing, pong included, for 90 s (both operator settings). The client may ping too, and the relay answers. The relay sends no periodic `Challenge` to a mux/1 socket.

### Errors

```json
{"type":"Error","kind":"InvalidRequest","code":"too_many_mailboxes","description":"...","ref":"7"}
```

`kind` is one of the 3.0.0 kinds (`UnknownError`, `InvalidRequest`, `InvalidSignature`, `InvalidChallenge`, `TooManySubscriptions`), so an old parser still reads it. `code` is the exact reason, and mux/1 clients should branch on `code`:

| code | kind | when |
|---|---|---|
| `bad_frame` | InvalidRequest | not JSON, no `type`, or a missing or wrong-typed field |
| `unknown_type` | InvalidRequest | frame type not known in this mode |
| `classic_only` | InvalidRequest | `Subscribe`, `Made`, `Unsubscribe` or `Challenge` on a mux/1 socket |
| `bad_address` | InvalidRequest | address does not parse or its key is invalid |
| `bad_signature` | InvalidSignature | signature does not verify over the socket challenge |
| `wrong_host` | InvalidSignature | an Attach entry's `host` is not one of this relay's names (section 9) |
| `too_many_mailboxes` | TooManySubscriptions | over the per-Attach or per-socket cap |
| `token_unknown` | InvalidChallenge | resume token not known, used already, or expired |
| `unknown_id` | InvalidRequest | Hold names an id that is not in flight on this socket |
| `rate_limited` | InvalidRequest | a limit was hit; `retry_after` (seconds) is set |
| `post_refused` | InvalidRequest | PostSlate refused; `description` says why |
| `bad_request` | InvalidRequest | `CancelTx` with a missing or invalid address, `epicboxtxid` or signature field (txcancel/1) |
| `cancel_failed` | UnknownError | store error during `CancelTx`; nothing was recorded and it can be retried (txcancel/1) |
| `push_gateway` | InvalidRequest | `PushSet` names a gateway that is not this relay's (push/1, section 10) |
| `internal` | UnknownError | store error; the frame had no effect and can be retried |

A mux/1 frame type sent on a socket that did not negotiate mux/1 is ignored, as the classic protocol ignores unknown types. A frame larger than the frame limit closes the socket. A socket that sends 8 signatures that do not verify (Attach entries, PostSlate, CancelTx) is closed with code 4003, "Too many failed signatures.". A `wrong_host` entry does not count. An Attach entry for a mailbox the socket already holds, and the socket's first signed frame, are not refused by the per-prefix signature limits.

## 2. Negotiation

The client sends `ClientDetails` as in 3.0.0, with one extra field:

```json
{"type":"ClientDetails","wallet_version":"...","wallet_mode":"listener","protocol_version":"3.0.0","ext":["mux/1"]}
```

A relay that offers mux/1 answers:

```json
{"type":"Ok","ext":["mux/1"],"challenge":"b3JkKQ1y0f5C3cS0nVb1zw","limits":{"attach_per_frame":64,"mailboxes_per_socket":256,"inflight_per_socket":32,"hold_max_s":3600}}
```

- `challenge` is fresh for this socket: 16 random bytes in base64url without padding, so exactly 22 characters of `[A-Za-z0-9_-]`. It is never sent again and never reused. Attach signatures are over this string. It replaces the first `Challenge` frame for signing, so mux/1 signatures cannot be replayed on another socket.
- From this `Ok` on, the socket is in mux/1 mode. The relay sends no `Challenge` or `Slate` frames on it.
- If the relay does not offer mux/1, it answers a plain `{"type":"Ok"}` and the socket stays 3.0.0.
- `ClientDetails` must come before any `Subscribe`. If it comes after one, the relay answers plain `Ok` and the socket stays 3.0.0.
- The relay may already have sent its first `Challenge` when the socket opened. A mux/1 client ignores it. On a mux/1 socket that first `Challenge` is never a signing input: only the 22-character `challenge` from this `Ok` is.
- mux/1 is offered for any `wallet_mode`, not only `listener`.
- `GetVersion` answers `protocol.getversion` (default `3.1.0`), as on a classic socket.

## 3. Client frames

### Attach

```json
{"type":"Attach","ref":"1","mailboxes":[{"address":"<key or full address>","signature":"<DER hex>"}]}
```

Each `signature` is the mailbox key's signature over the socket `challenge` (SHA-256 of the UTF-8 bytes, secp256k1 ECDSA, DER hex). This is the same rule as a 3.0.0 Subscribe. Up to 64 entries per frame and up to 256 mailboxes per socket in total.

The relay checks every entry and answers once:

```json
{"type":"Attached","ref":"1",
 "mailboxes":[{"mailbox":"<key>","ok":true,"waiting":3},
              {"mailbox":"<key>","ok":false,"code":"bad_signature"}],
 "token":"<base64url 32 bytes>","token_expires":1794614400}
```

- `waiting` is the number of messages stored for the mailbox when it was attached. Those messages follow as `Mail`.
- An entry that fails does not fail the frame. When every entry fails, the relay still answers `Attached` with all `ok: false`. The token is then left unchanged and is omitted if none exists yet.
- Attaching a mailbox that is already attached on this socket succeeds and does nothing.
- **Who gets pushes.** A mailbox is pushed to one socket at a time:
  - A mux/1 holder always wins over 3.0.0 sockets. A 3.0.0 `Subscribe` never takes pushes from a mux/1 socket that holds the mailbox, whatever its `wallet_mode`. The 3.0.0 socket still collects mail with its own `Subscribe` (one `Slate` per Subscribe, as in 3.0.0). The mux/1 socket gets no frame about it. Short-lived 3.0.0 drains therefore never disturb a mux/1 session.
  - Between mux/1 sockets the newest `Attach` or `Resume` wins. The older socket gets `Detached` with `reason: "replaced"`, and its in-flight messages for that mailbox are offered again on the new socket.
  - With no mux/1 holder, the newest 3.0.0 `Subscribe` gets pushes. Older 3.0.0 sockets stay open and can still collect. The relay closes the oldest 3.0.0 sockets of an address only beyond a cap (default 4 live sockets per address).
  - A client must not re-attach automatically after `replaced`. Two app instances doing so would take the mailbox from each other in a loop. This is the only case `replaced` is sent.
- A message leased to one socket (in flight, not acked) is not offered on another socket until that socket closes, detaches the mailbox, or the lease (60 s) ends.
- Every `Attached` that has at least one `ok: true` carries a new token. The old token stops working.

### Detach

```json
{"type":"Detach","ref":"2","mailboxes":["<key>"]}
```

Answer: `{"type":"Ok","ref":"2"}`. Messages in flight for that mailbox go back to waiting. Detaching a mailbox that is not attached is not an error. A Detach may name at most `mailboxes_per_socket` mailboxes; a longer list gets `too_many_mailboxes` and changes nothing.

### Resume

```json
{"type":"Resume","ref":"3","token":"<token>"}
```

Sent instead of Attach on a new socket, after negotiation. On success the relay attaches the session's mailbox set again, without signatures, and answers `Attached` with a new token. The set is the one held when the token was issued, as changed since by Attach and Detach. The old token is spent.

On failure the answer is `Error` with `code: "token_unknown"`. The client then attaches with signatures. Tokens:

- 32 random bytes, base64url. Single use. Valid 24 h from issue (`token_expires` is unix seconds).
- The relay holds only a SHA-256 hash of each token, in memory. A relay restart forgets all tokens, so the next Resume gets `token_unknown`.
- One live token per session. A Resume or Attach that issues a new token ends the old one. If two sockets race with the same token, the first wins and the second gets `token_unknown`.
- A resumed mailbox follows the newest-socket-wins rule like an Attach.

### Ack

```json
{"type":"Ack","ref":"4","ids":["<id>","<id>"]}
```

Up to 256 ids. No signature: the socket has already proven the mailboxes. The relay marks each message made and deletes its payload in one commit, then answers `{"type":"Ok","ref":"4"}`. Ids that are unknown, already acked, or belong to a mailbox not attached here are ignored, so Ack can be retried safely. This covers an Ack that arrives after `Detached`: it is ignored, and the message comes again on the socket that now holds the mailbox. The Ok means the acks that applied are stored.

### Waiting

```json
{"type":"Waiting","ref":"w1"}
```

An unsigned count for the mailboxes attached on this socket, to check that the push path is alive. Answer:

```json
{"type":"Ok","ref":"w1","waiting":{"<key>":0,"<key>":2},"inflight":0,"held":0}
```

- `waiting[k]` counts messages of mailbox `k` that could be offered now: not acked, not held, not in flight on any socket.
- `inflight` and `held` count this socket's messages in flight and on hold.
- A client that sees `waiting[k] > 0` with `inflight` and `held` at 0 on two checks in a row may reconnect. Ask rarely: on foreground or every few minutes. More than 60 `Waiting` frames a minute on one socket get `rate_limited`.

### Hold

```json
{"type":"Hold","ref":"5","id":"<id>","seconds":120}
```

The client cannot handle this message yet. The relay stops offering it for `seconds` (1 to 3600; larger values are clamped) and goes on with the mailbox's next message. After the hold it is offered again. Answer: `Ok`. The message keeps its 7-day expiry.

### PostSlate

The 3.0.0 `PostSlate` frame, unchanged, with an optional `ref`:

```json
{"type":"PostSlate","ref":"6","from":"...","to":"...","str":"...","signature":"..."}
```

The relay answers `{"type":"Ok","ref":"6"}` after the message is committed, or after it is committed to the forward queue for another domain. A refused post gets `Error` with `code: "post_refused"` or `rate_limited`. The 3.1.0 cancel fields are not part of mux/1 itself; the optional extension `txcancel/1` (section 8) adds them.

### Not allowed on a mux/1 socket

`Subscribe`, `Made`, `Unsubscribe` and `Challenge` get `Error` with `code: "classic_only"`. `GetVersion` and `ClientDetails` are answered as on a classic socket.

## 4. Relay frames

### Mail

```json
{"type":"Mail","mailbox":"<key>","id":"<id>","from":"<sender address>","str":"<slate json string>","signature":"<sender sig over str>","created":1794528000}
```

`from`, `str` and `signature` are exactly what the sender posted, the same fields as in a 3.0.0 `Slate`. The client checks the sender signature as it does today.

Delivery rules:

- A message is pushed right after it is committed, or when its mailbox is attached or resumed.
- At most 32 messages are in flight (pushed, not acked or held) per socket. A slot opens when the client acks or holds one.
- Within one mailbox, messages are offered oldest first. A held message steps aside.
- A message in flight is not pushed again on the same socket. It is offered again when the socket closes, the mailbox is detached or moved to another socket, or its hold ends.
- So a message can arrive more than once across sockets. Clients deduplicate by `id`, as they do today.
- Mail that has expired (7 days after it was stored) is never pushed.
- On one socket, `Attached` for a mailbox always comes before any `Mail` for it, and `Detached` comes after the last `Mail` for it.
- Frame sizes: an inbound frame (any client frame, PostSlate included) is at most 1 MiB, and its `str` at most 128 KiB (operator settings `limits.max_frame_bytes` and `limits.max_str_bytes`). An outbound `Mail` is at most `str` plus 16 KiB, so at most 144 KiB with the defaults. Clients sized at max message + 64 KiB are safe.

### Detached

```json
{"type":"Detached","mailbox":"<key>","reason":"replaced"}
```

The relay stopped delivering this mailbox on this socket. Reasons: `replaced` (attached or resumed on another mux/1 socket) and `shutdown` (relay draining). After `shutdown` the client reconnects and resumes. After `replaced` it must not re-attach on its own (section 3).

### Shutdown

On SIGTERM the relay sends `Detached` with `reason: "shutdown"` for every attached mailbox, then closes the socket with code 1001. Clients reconnect, to another instance if there is one, and Resume. Tokens do not survive a restart.

## 5. Limits

The info document (`/.well-known/epicbox.json`, `features.mux/1`) publishes the per-socket and per-frame limits below. The per-IP-prefix limits (Attach frames, failed signatures, mux/1 sockets) are enforced but not published. The `Ok` carries four of them: `attach_per_frame`, `mailboxes_per_socket`, `inflight_per_socket` and `hold_max_s`.

| limit | default |
|---|---|
| mailboxes per Attach | 64 |
| mailboxes per socket | 256 |
| in-flight Mail per socket | 32 |
| ids per Ack | 256 |
| hold | 1 to 3600 s |
| Attach and Resume frames per socket | 30 per minute |
| Attach and Resume frames per IP prefix | 8 × the per-socket limit (240 per minute) |
| Waiting frames per socket | 60 per minute, then `rate_limited` |
| failed signatures per IP prefix | 120 per minute, then `rate_limited` |
| mux/1 sockets per IP prefix | 64 |

All but "ids per Ack", "hold" and "Waiting frames" are operator settings in `[limits]`; the per-prefix Attach budget follows the per-socket one and is not published separately.

IP prefixes are /24 for IPv4 and /48 for IPv6. Every user of one Tor exit, and every client of an onion service (all arrive from loopback), shares one prefix. Operators list such sources in `limits.shared_sources` (CIDRs); per-prefix limits are multiplied by `limits.shared_multiplier` (default 16) for them. Per-address and per-socket limits are unchanged.

## 6. Privacy

- The relay operator sees which mailboxes share a socket, and so belong to one wallet. With 3.0.0 the same can be seen from timing and IP, but less directly. Clients that care can split mailboxes over several sockets, for example one per mailbox group when Tor is on.
- A stolen token lets its holder receive and ack the session's mail for at most 24 h from the session's last signed Attach (a token issued on Resume keeps the expiry of the token it replaced), or until the owner attaches those mailboxes with signatures again, which takes them out of every other live token. Payloads stay encrypted to the recipient key. The token travels only inside TLS.
- The relay keeps no token, session or mailbox set on disk. Logs carry no mailbox keys, tokens or payloads.
- Push timing tells an observer of the socket when mail arrives. This is no different from a 3.0.0 listener.

## 7. Example

```
C: {"type":"ClientDetails","wallet_version":"5.0.0","wallet_mode":"listener","protocol_version":"3.0.0","ext":["mux/1"]}
R: {"type":"Ok","ext":["mux/1"],"challenge":"Zx3...","limits":{...}}
C: {"type":"Attach","ref":"a1","mailboxes":[{"address":"es5d...","signature":"3044..."},{"address":"eQ2k...","signature":"3045..."}]}
R: {"type":"Attached","ref":"a1","mailboxes":[{"mailbox":"es5d...","ok":true,"waiting":1},{"mailbox":"eQ2k...","ok":true,"waiting":0}],"token":"q9...","token_expires":1794614400}
R: {"type":"Mail","mailbox":"es5d...","id":"m-17","from":"eQ2k...@epicbox.example","str":"{...}","signature":"3044...","created":1794527000}
C: {"type":"Ack","ref":"k1","ids":["m-17"]}
R: {"type":"Ok","ref":"k1"}
   ... socket drops ...
C: {"type":"ClientDetails",...,"ext":["mux/1"]}
R: {"type":"Ok","ext":["mux/1"],"challenge":"P0a...",...}
C: {"type":"Resume","ref":"r1","token":"q9..."}
R: {"type":"Attached","ref":"r1","mailboxes":[...],"token":"Hk...","token_expires":...}
```


## 8. Extension txcancel/1: transaction cancel

`txcancel/1` carries the 3.1.0 transaction cancel over mux/1. It is additive: a session that does not ask for it behaves exactly as described above, and mux/1 stays frozen.

### Negotiation

```json
{"type":"ClientDetails","protocol_version":"3.1.0","ext":["mux/1","txcancel/1"]}
{"type":"Ok","ext":["mux/1","txcancel/1"],"challenge":"...","limits":{...}}
```

The relay lists `txcancel/1` in `ext` only when the client asked for it, the socket became mux/1, and the relay runs the 3.1.0 cancel (`protocol.cancel`). The info document lists it as `features.txcancel/1` (an empty object) on such a relay. Otherwise `ext` is `["mux/1"]` and none of the frames below apply. On a mux/1 session without `txcancel/1`:

- `epicboxtxid` and `epicboxtxidsig` in `PostSlate` are ignored (unknown fields are ignored, as everywhere in mux/1), the `Ok` carries no txid and `Mail` carries none.
- `CancelTx` and `CancelAck` get `Error` with `code: "unknown_type"`.
- The relay sends no `Cancelled`.

### PostSlate with a transaction id

```json
{"type":"PostSlate","ref":"6","from":"...","to":"...","str":"...","signature":"...","epicboxtxid":"<32 chars>","epicboxtxidsig":"<DER hex>"}
{"type":"Ok","ref":"6","epicboxtxid":"<32 chars>"}
```

`epicboxtxid` (32 characters of `[A-Za-z0-9_-]`) and `epicboxtxidsig` come together or not at all. The signature is the `from` key's over the bare txid, the same check as a 3.1.0 classic `PostSlate`. One of the two alone, a bad signature, or a stranger posting under a txid that already has other participants gets `post_refused`. Posting to a cancelled transaction gets `post_refused` (a mux/1 post never answers `TransactionCancelled`). The relay stores the txid with the message exactly as the classic path does, so a transaction posted here can be cancelled from a classic socket and the other way round.

`Mail` carries `"epicboxtxid":"..."` when the stored message has one.

### CancelTx

```json
{"type":"CancelTx","ref":"7","address":"<key or address>","epicboxtxid":"<32 chars>","signature":"<DER hex over the txid>"}
```

The signature is by the key in `address` over the bare txid, or over `epicbox-cancel/1:<txid>`. A client that wants the second form lists `epicbox-cancel/1` in `ClientDetails.ext`; the relay's `Ok` repeats it when the relay verifies it (it is offered whenever `txcancel/1` is). See [cancel-signature.md](cancel-signature.md). A mux/1 socket has no Subscribe, so the signature itself proves the key, as for a classic socket that never subscribed (the relay forwards cancels the same way). The relay runs the classic cancel: it writes the tombstone for 7 days, deletes the waiting messages of the transaction and forwards the cancel to the other relays involved with the same `cancelrequestid` loop guard.

| answer | when |
|---|---|
| `{"type":"TransactionCancelled","ref":"7","epicboxtxid":"..."}` | the requester is a participant, or the transaction is already cancelled and the requester was a participant |
| `{"type":"Ok","ref":"7"}` | the transaction is unknown here or the requester is not a participant (the two are indistinguishable, as on classic sockets) |
| `Error` `bad_signature` | the signature verifies for neither form |
| `Error` `bad_request` | missing or invalid `address`, `epicboxtxid` or `signature` |
| `Error` `rate_limited` | failed-signature or signature-check budget used; `retry_after` is set |
| `Error` `cancel_failed` | store error; retry |

### Cancelled

```json
{"type":"Cancelled","mailbox":"<key>","epicboxtxid":"<32 chars>"}
```

Pushed to the receiver's mailbox (the participant who did not ask) when it is attached on a `txcancel/1` session:

- live, when the cancel is recorded, whatever socket it came from (mux, classic or another relay);
- on Attach and Resume, for every tombstone the mailbox has not acknowledged, after `Attached` and before any `Mail`.

The relay sends it once per mailbox and txid on a socket until the mailbox is detached. It repeats on the next Attach or Resume until acknowledged. A message of the cancelled transaction that was in flight can still be acknowledged with `Ack`; the cancel removes the waiting ones.

### CancelAck

```json
{"type":"CancelAck","ref":"8","mailbox":"<key>","epicboxtxid":"<32 chars>"}
{"type":"Ok","ref":"8"}
```

The client confirms it handled the cancel. The relay marks the tombstone acknowledged for that mailbox, which is what a classic 3.1.0 re-Subscribe does, so neither kind of socket hears about it again. It is idempotent. A mailbox not attached on this socket, or an unknown txid, is ignored and still answered `Ok`. A txid that is not 32 characters, or a missing mailbox, gets `bad_frame`.

## 9. Extension epicbox-attach/1: attach bound to the relay's name

A bare-challenge Attach signature proves the key to whichever relay issued the challenge. A relay
that passes another relay's challenge to a wallet could attach the wallet's mailbox there. With
this extension the signature also names the relay the wallet meant to reach.

- The client lists `epicbox-attach/1` in `ClientDetails.ext`. A relay that has it repeats it in
  the mux/1 `Ok`. It is never sent to a client that did not ask, and the relay also lists it as a
  feature in `/.well-known/epicbox.json` with `signed_text` and `bare_accepted`.
- On a socket where it was echoed, each Attach entry carries `host`, the name the wallet dialled
  (lower case, no port, no trailing dot), and `signature` is over
  `epicbox-attach/1:<host>:<challenge>`, with `host` exactly as sent:

```json
{"type":"Attach","ref":"1","mailboxes":[{"address":"<key>","host":"relay.example.org","signature":"<DER hex>"}]}
```

- The relay checks `host` against its names: `server.domain` and the host part of each
  `server.aliases` entry, compared without case and trailing dot. Any other host gets
  `wrong_host`; a host that is one of its names but a signature that does not verify over the
  text gets `bad_signature`, which counts as a failed signature. `wrong_host` does not count: it
  is as often a name missing from `server.aliases` as a relayed signature, and the client's bare
  retry must not be rate-limited. The relay logs the first `wrong_host` of a socket at `info`
  with the host, and counts it in `epicbox_attach_wrong_host_total`.
- An entry without `host` is the bare form: the signature is over the challenge alone. The relay
  takes it while `protocol.accept_bare_attach` is on (the default), so released clients keep
  working. A relay from before the extension reads only `address` and `signature`.
- Client fallback: without the echo, sign the bare challenge and send no `host`. On `wrong_host`
  (for example a wallet that dialled an onion name the relay does not list) the client may sign
  the bare challenge for those mailboxes once.
- Before `accept_bare_attach` is turned off, every name wallets dial (onion included) must be in
  `server.aliases`.

## 10. Extension push/1: wake a phone through a push gateway

A phone cannot hold a socket open. With `push/1` a wallet's service registers an opaque `push_id` for its mailboxes. When mail arrives for one of them and nobody collects it, the relay tells the operator's push gateway, and the gateway wakes the phone. The notice carries the `push_id` and nothing else: no mailbox, sender or payload. The phone then connects and collects as usual. `push/1` is additive: a session that does not ask for it behaves exactly as described above, and mux/1 stays frozen.

### Negotiation

```json
{"type":"ClientDetails","protocol_version":"3.0.0","ext":["mux/1","push/1"]}
{"type":"Ok","ext":["mux/1","push/1"],"challenge":"...","limits":{...}}
```

The relay lists `push/1` in `ext` only when the client asked for it, the socket became mux/1, and the relay has push turned on (a build with the `push` feature and a `[push]` section). The info document lists it as `features.push/1` with the gateway host:

```json
"push/1": {"gateway": "push.example.org"}
```

A client sends the gateway it got from the wallet's own push registration; the relay accepts the frames below only for its own gateway. Without `push/1` in the `Ok`, `PushSet` and `PushClear` get `Error` with `code: "unknown_type"`.

### PushSet

```json
{"type":"PushSet","ref":"p1","gateway":"push.example.org","push_id":"<43 chars>","mailboxes":["<key>", "..."]}
{"type":"Ok","ref":"p1","push":["<key>"]}
```

- `gateway` is the host (with the port if it is not the default) from the info document, compared without case. Another value gets `push_gateway`.
- `push_id` is 43 characters of `[A-Za-z0-9_-]`, the unpadded base64url of 32 random bytes the gateway issued. Anything else gets `bad_frame`.
- `mailboxes` is a list of 1 to `mailboxes_per_socket` bare keys. A missing, empty or longer list, or a non-string entry, gets `bad_frame`.
- The relay sets the `push_id` for those keys that are attached on this socket and skips the others. `push` in the `Ok` lists the keys it set, in the order sent. A key that is not attached is not an error and is not named in the answer.
- A new `PushSet` for a key replaces its `push_id`. Each `PushSet` also refreshes the subscription's age: the relay deletes a subscription that has not been refreshed for `push.expire_days` (default 30), so a client repeats it at least that often, for example each time it attaches.
- The `Ok` is sent after the rows are committed. A store error gets `internal`; nothing was changed and it can be retried.

### PushClear

```json
{"type":"PushClear","ref":"p2","mailboxes":["<key>", "..."]}
{"type":"Ok","ref":"p2"}
```

Deletes the subscription of each listed key that is attached on this socket. Keys that are not attached, or have no subscription, are ignored. `mailboxes` follows the same rule as in `PushSet`. The `Ok` is sent after the commit.

A subscription is a row in the relay's own push database, keyed by mailbox. It survives a relay restart and is not tied to the socket or the resume token: closing the socket leaves it in place, and that is the point. The gateway can also end it: when the gateway answers a notify with 410 (the `push_id` is unknown), the relay deletes the row.

### When the relay notifies

For mail it has just stored for a mailbox with a subscription, the relay waits a random time between `push.delay_min_s` and `push.delay_max_s` (default 3 to 10 s), so an awake wallet collects first. Then:

- if the mailbox no longer has unacknowledged mail, nothing is sent;
- if a socket holds the mailbox, the relay waits until `push.holder_check_s` (default 30 s) after the mail arrived and looks again; a holder that has acknowledged the mail ends it;
- otherwise it posts `{"push_id":"...","trace":"<8 hex>","stored_at":<unix ms>}` to `<gateway>/v1/notify`. `trace` is drawn per call and `stored_at` is when the mail was stored; the gateway passes both to the phone so one push can be followed in the relay log, the gateway log and the app. Both are optional for the gateway. A 202 is success.

Mail that arrives while a check is waiting adds no check of its own, and a mailbox is notified at most once per `push.min_interval_s` (default 60 s): a notify that falls inside the interval waits for it and then looks again. The relay does not retry a failed call; the next mail tries again. Slow or failing gateways never delay a post: the call runs after the post has been answered, with a 10 s timeout, and at most 16 calls at a time.

### Limits and privacy

- At most 30 `PushSet` and `PushClear` frames per socket per minute, then `rate_limited` with `retry_after`.
- The relay keeps the `push_id` and the mailbox key in its push database, and the time of the last `PushSet`. Logs carry neither the `push_id` nor a full key.
- The gateway learns that some mailbox of that `push_id` has mail, and when. It sees no key, sender or content. The relay operator already knows the timing; the gateway's operator is the same party in the default setup, and a different one only if the relay's operator points `push.gateway` elsewhere.
