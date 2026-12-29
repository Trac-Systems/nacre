# 09 Cryptography, keys and the wallet keystore

Status: v8 (conditional exam profile inactive)

## 1. Algorithms and authority

Every keyed consensus or value authorization includes a valid hybrid witness. Both components must verify
on the same message. HybridSlh changes only the post-quantum component. A transport signature, block
puzzle or peer key grants no account authority. A passkey is supplementary.

| Use | Algorithm | Standard | Public and signature or ciphertext bytes |
|---|---|---|---|
| Hybrid | ML-DSA-65 pure + Ed25519 | FIPS 204, RFC 8032 | 1952+32, 3309+64 |
| HybridSlh (including cold keys) | SLH-DSA-SHAKE-128s pure + Ed25519 | FIPS 205, RFC 8032 | 32+32, 7856+64 |
| Passkey | ES256 via WebAuthn | FIPS 186-5, WebAuthn L3 | 33, 64 plus assertion fields |
| Private traffic | X25519 + ML-KEM-768 | RFC 7748, FIPS 203 | 32+1184, 32+1088 |
| AEAD | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha | key 32, nonce 24, tag 16 |
| H | BLAKE3 derive-key | 00 | digest 32 |
| Keystore | Argon2id | RFC 9106 | output 32 |

08 §§3–5 own PublicKey and Witness. Validate the matching enum, lengths, canonical encodings and
public keys at enrollment and use. A 06 `Key` or `Sig` is one NBE bytes field containing exactly
one nested tag 0 or 1 PublicKey or corresponding Witness. No inner version. Absent is legal only
as a Threshold slot. Passkey weight alone must never suffice. A passkey session has an enrolled
hybrid co-key and takes [co-key witness, passkey witness] over the same M. Apply these rules to
08 Authority too, including a nonspending delegation's two distinct messages.

## 2. Signing message and exhaustive v1 registry

`M = NBE([u8;5] "NACRE", 1:u8, network_id:u32, fork_id:u32, purpose:string<32>, object_hash:Hash)`.
This embedded tuple has no outer v. Magic and Hash are raw, integers LE, purpose is a counted
1–32 byte ASCII string. Use 00 Net as resolved by 06, including 10 split and ancestor rules. Require
agreement with the signed object's domain. Use the exact case-sensitive purpose below. Reject
any other purpose and any role or digest substitution, even if a primitive accepts the message.
H takes exactly the indicated NBE fields. A core retains its v and ends before proof fields.

Select versions from authenticated history under 10. Let t be the
trial's u16 version for training and delegation. Use the settling
rules for Tx and SignedTx and the mined header's own version for
attestation. Both transaction purposes cover the same complete Tx
in the active domain. Preserve original bytes, versions and signing
domains for historical evidence, including service evidence inside
a new tag 53. Never infer the profile from a supplied version hint.

| Policy | Commitment, Reveal and t | BlockHeader | Tx and SignedTx | Draw |
|---|---:|---:|---:|---:|
| 0 | 6 | 6 | 1 | 1 |
| 1 active | 7 | 7 | 2 | 2 |
| 2 founding | 8 | 8 | 3 | 3 |

| Purpose in M | object_hash | Signer and owner of fields |
|---|---|---|
| `tx` | `H("tx", NBE(Tx))` | 08 sender |
| `tx-sponsor` | `H("tx", NBE(Tx))` | 08 payer primary |
| `commit-sign` | `H("commit-core", NBE(Commitment core))` | 06 author, through stamp including bounty and expected |
| `commit-pay` | `H("commit-core", NBE(Commitment core))` | 06 distinct payer primary |
| `safety-pledge` | `H("commit-core", NBE(Commitment core))` | Policy 2 only, independent author Master risk_auth |
| `reveal-sign` | `H("reveal-core", NBE(Reveal core))` | 06 author, through signals |
| `training-delegate` | `H("training-delegation", NBE(t:u16, Net, anchor:Hash, start:u64, trial:u64, author:Hash, delegate:Key))` | 08 initial Single(Hybrid) primary |
| `score-attest` | `H("score-core", NBE(BlockHeader prefix through bond, grant:Hash))` | 08 §6.7 mining-only Hybrid key |
| `provider-announce` | `H("provider-quote", NBE(AnnouncementCore))` | 14 provider epoch key |
| `provider-response` | `H("provider-response", NBE(ReceiptCore))` | 14 provider epoch key |
| `tab-total` | `H("tab-total", NBE(TabTotal))` | 14 tab total key |
| `kem-announce` | `H("kem-announce", NBE(v, Net, account:Hash, epoch:u64, kem:[u8;1216], valid_until:u64))` | 11 account primary at resolved anchor |

Here v is 1:u16. The quote ID is the unsigned quote hash.
For active policy 1 Reveal.draw binds Plan through Draw 2.
Keep the same signing envelope M across profiles. Never reuse
a signature after a change of signed bytes. Sign the 06 salted binding
and expected option, including the one raw predicted manifest hash
when present, under commit-sign and any commit-pay. A trial delegation
names only that trial and author with the chosen delegate. The delegate
signs the exact core. In Reveal bind the full signed child commitment
ID and derived Draw ID including seed and View at offset 122, followed
by salt and payload ID. Verify commit-hide against the author and trial
under 06. Complete IDs include proofs.

For policy 2 apply [16 Pledge and authorization](16-safety.md#pledge-and-authorization)
and [16 Blocks and signatures](16-safety.md#blocks-and-signatures).
Use the complete Commitment 8 core through stamp, including deposit
and repair_only. Verify commit-sign, commit-pay exactly when payer
differs and a separate safety-pledge over that same digest in the
same Net. Require the author's matching initial or installed Master
rule under 08 §3.2, even for a Master commit-sign, work-only,
delegated, sponsored or repair submission. No session, sponsor,
delegate or mining key substitutes. Keep reveal-sign on the Reveal 8
core. Use 8:u16 in commit-hide, registration-order and
training-delegation. A delegation grants no pledge authority.

Only a positive 06 bond uses score-attest. Hash exactly 606 bytes,
the first 574 bytes of the selected header through bond followed by
the raw 32-byte MiningProof.grant,
including all payout, body and availability commitments in the prefix.
Exclude the option byte, signature and nonce. Use the same proof across
nonce attempts only. Independently compute RandomX and the block ID on
the complete 3997-byte header. Rowless and bounded zero-bond headers
are 591 bytes with no score signature. Work commits to all bytes and
conveys no authority over the named payout account. No separate vote or exam signature. Tx proofs cover the
seal and opening actions. Independently verify any evidence embedded in a transaction.

Use `ctx = ASCII("nacre/v1/") || ASCII(purpose)` without a length for both pure PQ algorithms.
Sign with fresh hedging randomness. Verify the FIPS message and context exactly. Ed25519 signs
M directly (plain RFC 8032). Require decodable points A and R re-encoding identically, neither
small order, canonical scalar `0 <= S < L` and the strict uncofactored verification equation.
Reject malformed PQ encodings even if the Ed25519 half verifies. Never retry a weaker algorithm.

### WebAuthn

Require a valid compressed SEC1 P-256 point and fixed raw `r || s` (32 bytes each, big-endian),
both in [1,n−1], s at most floor(n/2). DER conversion and low-s normalization belong at the wallet.
Require 37–512 bytes authenticator_data with UP (bit 0 of byte 32) set. Decode client_data_json
(≤1024 bytes) as strict UTF-8 JSON, one object, no BOM, duplicate decoded keys at any depth,
invalid escapes, unpaired surrogates or trailing non-whitespace. Validate the full grammar even
for ignored members. Require string type equal to `webauthn.get` and string challenge equal to
canonical unpadded base64url of `H("webauthn-challenge", M)`. Compare decoded strings exactly.
Verify ES256 over the **original** `authenticator_data || SHA-256(client_data_json)`.
At enrollment the wallet pins RP ID hash and permitted origin per credential. Check both against
the assertion, display the operation and obtain approval before hybrid co-signing. These local
checks are separate from consensus. Presence and a correct challenge do not establish consent.

### Conformance

For network `0x04030201`, fork `0x08070605`, tx and digest 32 copies of a5, M in hex is
`4e41435245010102030405060708027478` followed by those 32 bytes. Context hex is
`6e616372652f76312f7478`. Require the exact tagged round trips in nacre-crypto. For both
schemes use the test seed tuples (32 copies of 01, 32 of 02) and (48 copies of 03, 32 of 04)
respectively on (1,0,tx,a5 repeated 32). Pin test signatures with all-zero FIPS additional
randomness (32 bytes ML, 16 SLH), never a production signing option. Require acceptance of
both originals and rejection on changing network, fork, purpose, digest, one low bit at any
signature byte, missing half, out-of-range S, noncanonical point or small-order A/R.
For score-attest with network `0x04030201` and fork `0x08070605` the prefix of M through purpose is
`4e414352450101020304050607080c73636f72652d617474657374`. Test a changed parent, payout, item
root, body, grant or bond under the old proof. Changing only nonce preserves that proof and changes
the block ID. Recompute work. Test an actual mined template with State
committing BlockPay, cut, tips, author split and the gross exposure lock.
Changing any of those postings requires a fresh core and signature. Test anchor, start, structural list and rebase flag substitutions in the training proofs.
Check the 06 230-byte Reveal core, draw substitution with identical
rows, View and seed separately, fresh approval, old v3 through v5 rejection
and no future draw input in Commitment. Test both 08 option lengths,
changing the expected model or hidden field under old author and payer
proofs. Under policy 2 also reject a missing risk_auth, substitution
of commit-sign for safety-pledge or a changed deposit or repair_only
under the original signatures. Change salt or payload and check
opening against registration.
Substituting another proof of the child's core changes its signed ID.
An equal P.model from another submission still matches.
Reject a Master or session proof in MiningProof,
a mining proof as tx or commit-sign, wrong epoch, and a proof at zero.
Keep the same purposes. The changed core versions separate these authorizations.
Require independent byte fixtures and matching decisions on both implementations before enabling
chain validation, including a cross-wallet assertion and negative RP, origin, JSON and high-s cases.

### Mining-only custody

Mining runs unattended. The work-covered header fixes where the miner
is paid, so no template needs a per-template confirmation and no
mining path uses the wallet Master automatically. Rowless and bounded
fully checked work uses no key. Only sampled scoring needs the
separately funded 08 §6.7 grant, whose non-replenishing limit the
account owner sets once. Its key signs backed blocks paying that owner
only and can never send coins. Show the exposure, locked amounts and
losses continuously.

Generate a separate fresh Hybrid key solely for one grant. Never
derive it from the wallet seed, reuse an account or service key, enroll
it in any account rule or session, or regrant a compromised key. This
separation of underlying secrets is an operator requirement. Consensus
verifies the role, domain and grant. It cannot detect all reuse.
Keep the secret in a dedicated local signer or protected device with
unattended restart and only the 13 mining operation. Pin domain,
owner payout, key and grant. No generic signing, key export, remote
signing endpoint, Tx, wallet unlock, Master fallback or secret in a
pool job. Store the identity encrypted. The host unlocks it once at
startup (08 §11.5): by its password on the private terminal, or, after
a one-time opt-in at key creation, from the host's OS-protected store
(the login Keychain, a systemd credential or the user's protected
storage) under a name bound to the data directory and the key. The
store never prompts; a locked store leaves the start keyless. A lost key needs
Master revocation and eventual close, never reconstruction from the
wallet. Revocation does not erase old-branch exposures. Keep the checked grant and loss history in
13 even after closing. A replacement can restore exposure through the
last reversible tip. Distinguish remaining principal from a bond
usable now.

Key creation (13 `mining key-create`) excludes a running miner and
every other creator. On Unix it takes the exclusive lock on the mining
host directory that the running miner's publisher holds. On Windows it
takes that publisher's `miner-owner` lease in the mining host
directory. While a miner or another key creation holds the lock or
lease, creation returns busy and writes nothing. On Windows publish
the identity by a durable replace and then flush the data root, the
counterpart of the two Unix directory flushes. Publishing a mining
grant flushes the mining host directory.

On one surviving branch a stolen key can expose **all remaining
principal**, at most the initial limit less collected losses. It can
sign bad templates, but collection still needs mined work, a proven
mismatch and surviving 08 filing. A thief can also be the reporter
and recover the reporter fraction. The owner's loss is the whole
collected amount. Honest locks temporarily reduce free principal.
No debit of storage deposits, rewards or other wallet funds, transfer,
payout substitution on a backed template, renewal or refill is
authorized by that key. Forgone work, lost awards on reversal, service
interruption and external losses are outside that coin bound. Sum
exposures separately across grants or independently surviving splits.

## 3. Recovery and derivation

Use a checksummed 24-word BIP-39 English mnemonic (256 bits of entropy), normalized word spelling
and single spaces. Apply BIP-39 UTF-8 NFKD to mnemonic and optional passphrase. S is the 64-byte
PBKDF2-HMAC-SHA512 output at 2048 iterations with salt `"mnemonic" || normalized_passphrase`.
Every derivation needs S. Use account index i:u32 and slot k:u16 LE, primary 0, auxiliary 1–999,
session 1000–65535. Fail on exhaustion. The slot is independent of 08's key ID.

| BLAKE3 derive-key context | Raw input | XOF output in order |
|---|---|---|
| `nacre/v1/wallet/ml-dsa-65` | S ‖ i ‖ k | xi[32] for ML-DSA.KeyGen_internal |
| `nacre/v1/wallet/ed25519` | S ‖ i ‖ k | RFC 8032 seed[32] |
| `nacre/v1/wallet/slh-dsa-shake-128s` | S ‖ i ‖ k | SK.seed[16], SK.prf[16], PK.seed[16] |
| `nacre/v1/wallet/kem` | S ‖ i | ML-KEM d[32], z[32], X25519 input[32] |

Show the phrase **once** at creation on the human CLI. Re-prompt for an unstored passphrase and
verify a known account before use. The phrase and required passphrase recover derived keys.
Discover default Single(Hybrid) accounts from index zero through the saved high-water mark and
until 20 consecutive unused indices, checking the selected chain. Default creation must leave
fewer than 20 unused indices before a new account. Offer an explicit wider human scan.
An index is used when the ledger at the data root's checked head holds an account record for
its default Single(Hybrid) account. Immature block pay and awards are no record yet, so before
they mature only a backup that lists the account restores it. Discovery runs from index 0
through the saved high-water mark and the requested scan depth. A phrase restore has no saved
mark. Discovery stops after 20 consecutive unused indices, and the saved mark resets that count
as a used index does. The new mark is the larger of the largest used index and the saved mark,
never the scan depth. Account creation counts unused indices downward from the mark and refuses
at 20 with limit-exceeded, leaving the keystore unchanged. Restore and account creation stay on
the human CLI, with no daemon route or MCP tool. Refuse a wallet or backup from another network
as wrong-branch right after the keystore password, before asking for any recovery secret, and a
repeated passphrase that derives a different first account the same way. Write no file in
either case. Restore
other rules, co-owners, rotations, labels, coordinates and watch lists from authenticated encrypted
backups. History may require an archive. External credentials need their own recovery.

## 4. Keystore v1

```text
Keystore = v, m_kib:u32, t:u32, p:u32, salt:[u8;16], nonce:[u8;24], ciphertext:bytes<16777216>
Wallet = v, entropy:option<Hash>, needs_passphrase:bool, high_water:u32,
         accounts:list<Descriptor,4096>
Descriptor = Net, id:Hash, label:string<128>, watch_only:bool, initial:option<AuthRule>,
             rotations:list<AuthRule,256>, keys:list<Coordinate,4096>, credentials:list<Credential,64>
Coordinate = account_index:u32, slot:u16, key:PublicKey, session_id:option<u32>
Credential = key:PublicKey, credential_id:bytes<1024>, rp_id_hash:Hash, origin:string<512>
```

Encrypt the exact NBE Wallet, also for human descriptor backup. Store derived session coordinates
only. Credential keys are passkeys. Check initial ID and every local derived key on restore,
preserve rotation order, reject duplicate (Net,id), and keep watch-only records public with no
signing access. A watch-only wallet omits entropy. Never store the optional passphrase.
Require exactly Argon2id v0x13 with (m_kib,t,p)=(262144,3,1), UTF-8 password bytes as entered,
32-byte output, fresh random salt and nonce per write. Authenticate the 54-byte header through
nonce as AAD. Ciphertext includes the final 16-byte XChaCha20-Poly1305 tag. Bound the **whole
file** to 16777216 bytes including framing. Check length, header and tag space before derivation,
authenticate before parsing Wallet. On Unix write an exclusive sibling temp at 0600, fsync,
rename, fsync the directory. On Windows replace the keystore through its redo journal under the
keystore lease (§7). Use constant-time secret operations and wipe secrets and scratch on release.
Only human CLI can unlock for a bounded duration or make encrypted backups. Never export secrets
through an API or expose them in logs, errors, panic text or tickets.

## 5. Private session boundary

### Public checks before private operations

For 14 provider enrollment and 11 announcements, peer_key is exactly
a raw 32-byte Ed25519 verification key passing §2's point rules for A.
The signing Key must be canonical under §1 with a valid Ed25519 A.
For ML-DSA-65 the 1952-byte component is 32 seed bytes and 1920
packed bytes (six groups of 256 ten-bit unsigned coefficients), and for
SLH the 32 bytes are 16-byte public seed and 16-byte root. No further
public predicate on those fixed-width strings.

For kem require exactly 1216 bytes. Interpret the first 32 as a LE
integer u, require u < 2^255−19 without masking, and reject an all-zero
result of [RFC 7748 X25519](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)
on the fixed **public** scalar input 32 zero bytes (standard clamping)
and u. A library reporting the null result as an error rejects too.
This registration encoding is stricter than accepting arbitrary wire
inputs to the primitive. On the final 1184 bytes apply the public
[FIPS 203 §7.2](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf#page=45)
encapsulation-key check. Each three consecutive bytes of the first
1152 form a LE 24-bit word whose low and high 12-bit halves must
both be <3329. The last 32 seed bytes are unrestricted. Do not
encapsulate or use private inputs in validation. These predicates
certify neither possession nor correct generation.

### Session gate

Keep the primitive encodings X25519 public then ML-KEM ek and ephemeral X25519 then ML-KEM ct.
Validate KEM inputs under the named standards, reject an all-zero X25519 result and use fresh
encapsulation randomness. The existing primitive outputs
`H("hybrid-kem", ss_mlkem || ss_x25519 || ct_mlkem || ct_x25519 || ek_mlkem || pk_x25519)`
on raw components. A one-shot sealed box alone cannot establish a private session.

Private inference and private tab transport are optional endpoint functions. Reserve protocol
selector `nacre-infer/1` in 11 for the first version. Use a distinct `nacre-infer/<version>`
selector for each later wire version. Never reassign a selector. At genesis enable none. An
endpoint MUST reject negotiation of every unsupported or disabled version. It MUST NOT send or
accept any private frame outside a permitted session.

Before offering, negotiating or accepting a version, the implementing software MUST pin an
immutable, separately published definition for that selector and have independent review and
independent interoperability evidence in both endpoint roles for those exact bytes. This is the
phase 4 gate. A tag 53 verdict or successful fixture alone cannot enable transport. Define
negotiation, encodings, limits, validation, transcript, key schedule, frames, failure handling
and conformance vectors in that document. Keep it and its evidence outside the founding inputs,
Formats, RuleSet and staged objects. Validation, replay, redemption and adjudication MUST be
possible without that document or the evidence of interoperability. Peers MAY select a mutually
supported qualified version without activation, signaling or a vote.

Every private transport version MUST establish its session keys with the hybrid X25519 +
ML-KEM-768 encapsulation registered for private traffic in §1, under the encodings and checks
above. It MUST authenticate each endpoint with a hybrid signature registered in §1, Hybrid or
HybridSlh, with both components verifying on the transcript. It MUST derive every traffic key
and nonce base only from the `hybrid-kem` shared secret above, with the transcript as context.
It MUST protect every private frame with an AEAD under a 256-bit key, such as the §1
XChaCha20-Poly1305. A version MUST NOT offer, negotiate, accept or fall back to a classical-only
key exchange, a KEM or parameter set weaker than ML-KEM-768, a key derived from only one
component secret, an endpoint without hybrid authentication, a traffic key shorter than 256 bits
or encryption without authentication. A definition that weakens any of these requirements is not
permitted by this gate, whatever its review or interoperability evidence.

Bind Net, negotiated version, authenticated provider, epoch, advertised peer, signing and KEM
keys, both encapsulation components, unique session and request identities and roles in the
transcript and key schedule. Use distinct traffic keys and nonce bases in each direction.
Authenticate the transcript, frame type, stream ID, consecutive checked sequence and final flag
on every frame. Require unique nonces and authenticated completion. Encapsulate afresh after
restart, rotation or sequence exhaustion. Reject stale, ambiguous, replayed, truncated or invalid
streams. Release no unauthenticated data. Carry the exact quote, request, response and serialized
tab obligations through the session. Confine private plaintext and keys to Rust endpoints. Only
ciphertext may pass through a sidecar or relay. Forbid plaintext fallback, private gossip and
logging of private data. Public evidence requires separate disclosure approval. Resolve provider
keys under 14 and require the §2 account proof for other announcements.

Transport versions MUST preserve the public predicates above, the 00 hash registry, §2 purposes
and all 08 and 14 bytes and semantics. Keep transport-only labels separate from these
registries. No session fact or lack of transport support may affect authority, transaction or
block validity, state, fees, work, evidence, settlement or historical rights.

## 6. Retention and agility

06 and 12 control retention. Preserve full headers including any score authority, bodies,
witnesses, proof inputs and original signed lengths through all dependent trials, disputes,
rollback and replay. Archives retain them indefinitely. Every work header commits directly
to transaction, witness, receipt, item and state roots. A root cannot reconstruct a billed Tx.

Only a 10 upgrade may add or retire tags. Publish treatment of unmigrated accounts and allow
at least 52560 blocks of accepted rotation under old rules after notice. Never infer a one-half
fallback. Users who miss rotation can lose access.

## 7. Node-held keys

These keys are local node secrets, never wallet entropy, an account grant or a 13
§4 key export. Each lives as an owner-only file (0600) in a private directory
(0700). No operation returns, lists or exports its secret, and no log, error or
job list contains it.

The wallet custody directory is the data root's private `keys/` entry (12 §2). A
custody directory without its keystore file `wallet.nbe` owns no accounts. That absence is not
an I/O failure.

Beside the keystore the custody directory holds the public account index
and watch lists, which carry no secret and use one format and slot rule on
both platforms. Serialize index and watch-list writers apart from keystore
replay. On Unix keep the exclusive lock on the custody directory. On
Windows use the lease `.nacre-custody-lease`, separate from the keystore
writer lease `.nacre-wallet-lease` that a custody reader takes to replay a
pending keystore intent. Neither lease name is a valid keystore target.
Keystore creation writes the account index on Windows as on Unix. Before
each replacement of `wallet.nbe`, the Unix rename or the Windows journaled
replacement, publish the index of the next ciphertext into the free slot,
the one not holding the current keystore's index, so the current index
stays valid until the replacement makes the new ciphertext current. Stage
each encrypted export as an owner-only file and rename it to a vacant
name, never overwriting an existing file. A backup file to restore must be
owner-only.

**Session keys.** For an approved 08 §11.1 session grant,
`sessions/key-<account>-<key_id>.seed` in the approved data directory holds the
32-byte ML-DSA-65 seed followed by the 32-byte Ed25519 seed. Its public key must
equal the installed session key. `wallet session-key-new` draws both seeds from
the operating system, publishes the file owner-only under a name that is not yet
taken and prints only the public key for `wallet session-key-add`. Co-key sessions are unsupported. The node signs
with it only for a principal whose own approval names that account and key ID, and
reads no other principal's approval or key file.

**Tab keys.** `serve/tab-key-create` gives the calling principal a fresh Hybrid
ML-DSA-65 and Ed25519 key for the `total_key` of a 14 §2 TabOpen. It is a local
row without money effect, and only `serve/tab-total` reads the secret. Draw both
32-byte seeds from system randomness and store them unchanged, ML-DSA seed first,
as `service/tab-keys/<digest>.nbe`, where digest is plain BLAKE3 of the public
key's NBE bytes, the value the tab-open review shows. Store the public key also as
`service/tab-key-owners/<BLAKE3(principal)>/<digest>.nbe`, the creating
principal's index. Write the secret before the index entry, so an interrupted
creation leaves at most a key no result named. The result holds only the public
key and its digest. A key is unused while no live tab at the checked head names
it. With 16 unused keys, or 1024 index entries, creation returns limit-exceeded
and writes nothing. A key whose tab was redeemed or closed is unused again and may
serve another tab, because every total signs its own tab ID. Other principals'
keys never count toward the caller's cap or appear in its results. A created key
authorizes nothing alone. A signed TabOpen binds it to one tab, and signing a
total still needs the calling principal's host tab grant under 14.

**Agent credentials.** `nacre agent contributor` and `nacre agent teacher` read
their role key only from `nacre-agent-private/credentials` in the account home. On
Unix that is the home of the config folder: HOME when the real and effective users
match, else the password entry, resolved once without links. On Windows it is the
profile folder. Both folders must already exist and be private, owned by the
effective user with mode 0700 on Unix and owner-only on Windows. Nothing creates
them, and a link in their place is refused. `nacre-agent-private` lies outside
every approved root (data, import, export and backup) and the config folder, and
none of these lies inside it. Any failure refuses the job as an unavailable
credential before a request is sent.

## Parameters

| Name | Value | Range | Unit |
|---|---:|---|---|
| PurposeBytes | 32 | fixed | bytes |
| AuthenticatorBytes | 512 | fixed | bytes |
| ClientDataBytes | 1024 | fixed | bytes |

Algorithm widths and tags are format constants. 06 owns KeyBytes, SigBytes and AuthorityBytes.
Discovery, keystore and local backup limits are wallet format and policy, outside ParameterTable.

## Open

- Phase 3 must publish the independent signature, mixed-authority, restore and cross-wallet bytes
  and run both verification paths. Existing derivation checks in `crates/nacre-crypto/tests/vectors.rs`
  are a starting point. Check aws-lc-rs, RustCrypto and strict Ed25519 outcomes across targets.
- Each private session version must pass the §5 phase 4 gate before it transports private data.
