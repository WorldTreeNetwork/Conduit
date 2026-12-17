# IdentiKey integration & sidecars

**Spec reference:** none — homeserver-specific
**Default:** off (each sidecar is an opt-in AS)
**Depends on:** [`app-services`](app-services.md), external IdentiKey crates
(`identikey-storage-auth`, `recrypt-core`)

## What this is

[IdentiKey](https://identikey.io) is a user-owned-key identity system: each
human, collective, or autonomous agent holds a keypair (Ed25519 today,
ML-DSA-87 multi-sig planned) and is addressed by HDprint — typo-tolerant
human-readable strings like `duke-honey-marsh-fern`.

Conduit integrates IdentiKey in two ways:

1. **As the auth root** — replaces password login. Server issues a nonce,
   the user's wallet (Papyrus) signs it with their identikey, server mints
   an `access_token`. Cross-signing master key lives in the wallet, not in
   server-side secret storage. Tracked separately under
   [`auth-and-state`](auth-and-state.md).
2. **As the trust anchor for sidecar services** — each sidecar is a normal
   Application Service whose `as_token` is bound to an operator-controlled
   identikey. The AS niche becomes "things that legitimately need to own a
   chunk of the MXID namespace or puppet many users."

This doc covers (2): namespaces and the planned sidecars.

## How AS namespaces work, with HDprint

An AS registration declares regex namespaces for users, aliases, and rooms.
For each pattern:

- `exclusive: true` — only this AS can hand out matching IDs. The server
  rejects normal `/register` and alias-claim calls that fall inside the
  namespace.
- `exclusive: false` — the AS may use them; so can others.

Auth is still per-key (each agent signs its own requests with its own
identikey). Namespaces just reserve the *name-shape* — they stop
name-squatting, they don't replace signatures.

HDprint identifiers are hyphenated word groups. A namespace claiming the
`vm-` prefix for mjolnir VMs looks like:

```yaml
namespaces:
  users:
    - exclusive: true
      regex: '@vm-[a-z]+(-[a-z]+){3}:example\.org'
  aliases:
    - exclusive: true
      regex: '#vm-[a-z]+(-[a-z]+){3}:example\.org'
```

Recommended prefix ownership:

| Prefix    | Owner                                     |
|-----------|-------------------------------------------|
| `vm-`     | `mjolnir-host` — one MXID per microVM.    |
| `media-`  | `recrypt-media` — service identity(ies).  |
| `bridge-` | Legacy-IdP bridges (Google/GitHub/etc.).  |
| `bot-`    | Reserved for future generic agent bridge. |

Unprefixed HDprints belong to humans and self-hosted agents — those
register normally with their own keys, no AS in the path.

## Sidecar candidates

### `recrypt-media` — revocable end-to-end media

Wraps Conduit's media repo with [recrypt]'s lattice proxy recryption. The
AS receives `m.room.message` events with media attachments, re-encrypts
the blob for the room's current member set, and stores ciphertext + a
recryption key in S3. Membership changes trigger recryption key rotation;
leavers lose access without re-uploading.

**Why an AS:** the media path is the obvious place to bolt on PRE without
touching Conduit's core. It needs to read room state (to know members) and
write events (to publish ciphertext URIs); both fall out of AS auth.

**Namespace:** single identity `@media-recrypt:example.org`, no exclusive
ranges.

**Trade-off vs vanilla Matrix media:** Matrix already has per-message
Megolm encryption for media. recrypt-media's win is *revocation* — pulling
access after the fact. If you don't need revocation, vanilla is simpler.

[recrypt]: https://github.com/IdentiKey/recrypt

### `mjolnir-host` — VM lifecycle as Matrix events

[mjolnir] spawns checkpointable microVMs over Iroh. Every lifecycle event
— spawn, checkpoint, resume, destroy, exec — is emitted as a Matrix event
in a control room, sent *as the VM itself* (each VM owns its own
identikey). The room is the audit log.

**Why an AS:** mjolnir hands out fresh VM identities at runtime. AS
namespace reservation locks down the `@vm-*` prefix so VM names can't be
squatted, while each VM authenticates with its own key for its own events.

**Namespace:** `@vm-<hdprint>:example.org`, exclusive.

**Concrete use cases:**

- One control room per project; operators see VM activity inline with
  conversation.
- DMs to a VM resolve to a `mjolnir exec` against it — the VM is a peer,
  not a black box.
- Checkpoint/restore events become point-in-time references for
  reproducible builds.

[mjolnir]: https://github.com/IdentiKey/mjolnir

### `legacy-idp` — bridge to OAuth identity providers

For users who still need Google / GitHub / Apple sign-in (auditors,
external collaborators), an AS bridges those identities into Matrix.
Bridged users get localparts like `@bridge-google-alice:example.org` and
are puppeted by the bridge.

**Why an AS:** the classic AS use case. Identikey-native users get
first-class accounts; legacy-IdP users get bridged.

**Namespace:** `@bridge-<provider>-<localpart>:example.org`, exclusive.

**Note:** this is the only sidecar where AS is genuinely doing identity
*puppeting* — the bridged user can't sign their own identikey requests.

## Implementation order

`mjolnir-host` and `recrypt-media` are the two interesting ones.

1. **mjolnir-host first.** Smallest surface: events are JSON, no crypto
   changes. Validates the AS-namespace-by-prefix pattern. Lets HDprint UX
   in MXIDs get real-world exercise before any user-facing wallet flow.
2. **recrypt-media second.** Needs `recrypt-core` past phase 2.
   Significant new infrastructure (S3 + recryption proxy server).
3. **legacy-idp last, if at all.** Only needed once non-identikey users
   show up.

PQ signatures are out of scope for now. The auth integration uses Ed25519
until the wallet flow is stable; ML-DSA-87 lands later under a feature
flag.

## Gotchas

- HDprint regexes must be tight. A loose `@vm-.*:example\.org` lets any
  string masquerade as a VM. Validate localparts against the canonical
  HDprint grammar before granting namespace membership.
- VM-as-user means each VM appears in every operator's contact lists.
  Expect to need a `hidden` profile flag (or equivalent suppression) for
  service accounts.
- AS `as_token` rotation is a manual process today. If a sidecar holds
  the keys to a large user namespace, plan for rotation early — a leaked
  recrypt-media token is full media-repo compromise.
- mjolnir's Iroh transport and Conduit's own Iroh transport
  ([`iroh-transport`](iroh-transport.md)) are independent. Don't conflate
  the node addresses.
