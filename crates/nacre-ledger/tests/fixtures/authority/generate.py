"""Independent public authority fixtures from the Python reference.

Run from the checkout root with the reference virtualenv. Seeds and signing
coins are disposable test data; only public keys and signed bytes are output.
"""
from base64 import urlsafe_b64encode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from reference.py.nacre_ref.admission import Reveal, hide_payload
from reference.py.nacre_ref.consensus import NET as DISCOVERY_NET
from reference.py.nacre_ref.crypto import (
    PURPOSES, SAFETY_POLICY, TRAINING_AND_BLOCK_PURPOSES, TestKey, fixture_signing_input,
    message as digest_message, signing_input, verify,
)
from reference.py.nacre_ref.grants import Backing, Grant, MiningProof, check_backing
from reference.py.nacre_ref.market import MarketAction
from reference.py.nacre_ref.nbe import H, NONE, SOME, V1, V2, Z, Reader, blob, seq, u8, u16, u32, u64, u128
from reference.py.nacre_ref.transactions import ExamSeal, Participant, ScoreDispute, Tx, debit_slot, witness_bundle
from reference.py.nacre_ref.verification import ItemResult
from reference.py.tests.test_admission import context, declaration, record
from reference.py.tests.test_authority import DOMAIN
from reference.py.tests.test_grants import score_header

OUT = Path(__file__).resolve().parent


def put(name, data):
    (OUT / (name + ".bin")).write_bytes(data)


def threshold(keys, required=None):
    return u8(1) + u16(len(keys) if required is None else required) + seq(key + u16(1) for key in sorted(keys))


def initial_authority(rule, proof):
    return V1 + u8(0) + SOME + rule + seq(proof)


def refused(check):
    try:
        check()
    except ValueError:
        return True
    return False



def archival_score_core(producer):
    # Height 9, one comparison and a zero lock. Other fields stand in for
    # externally checked template inputs.
    return (V2 + DOMAIN + bytes(32) + u64(9) + bytes(48) + producer
            + bytes(292) + u32(1544) + bytes(32) + u64(17180) * 2
            + u64(1) + bytes(48))


size_slh = threshold([u8(1) + bytes([i]) * 64 for i in range(3)])
size_ml = threshold([u8(0) + bytes([i]) * 1984 for i in range(3)])
size_rule = u8(2) + size_slh + size_ml + u32(1)
size_sig = u8(1) + bytes(7856 + 64)
size_content = initial_authority(size_rule, [size_sig] * 3)
size_header = archival_score_core(bytes(32)) + SOME + blob(size_content) + bytes(16)
assert tuple(map(len, (size_slh, size_ml, size_rule, size_content, size_header))) == (205, 5965, 6175, 29943, 30493)
for name, data in (("size-slh-rule", size_slh), ("size-ml-rule", size_ml),
                   ("size-recovery-rule", size_rule), ("size-authority", blob(size_content)),
                   ("size-header", size_header)):
    put(name, data)

# TransactionVectors.test_transfer, test_witness_bundle and test_installed_master.
a, b, c = [TestKey(bytes([i]) * 32, bytes([i + 1]) * 32) for i in (1, 3, 5)]
slh = TestKey(bytes([3]) * 48, bytes([4]) * 32)
for name, key in (("a", a), ("b", b), ("c", c), ("slh", slh)):
    put(name + "-key", key.public)
    put(name + "-account", key.account)
tx = Tx(DOMAIN, Participant(a.account), ((b.account, 100),), 400000, 11, 101)
sponsored = replace(tx, sponsor=Participant(c.account))
for name, obj, payer in (("tx", tx, None), ("sponsored", sponsored, c)):
    core = obj.encode()
    signed = obj.signed(a, payer)
    proof = seq([a.witness(DOMAIN, "tx", core)])
    pay = seq([payer.witness(DOMAIN, "tx-sponsor", core)]) if payer else b""
    put(name + "-core", core)
    put(name + "-proof", proof)
    put(name + "-signed", signed)
    assert witness_bundle(signed) == V1 + proof + (SOME + pay if payer else u8(0))
    if payer:
        put(name + "-payer-proof", pay)

# Archived Master bytes serve as rejection vectors for the current role.
old_score = archival_score_core(a.account)
put("score-core", old_score)
put("score-first", a.authority(DOMAIN, "score-attest", old_score))
put("score-installed", b.authority(DOMAIN, "score-attest", old_score, initial=False))

# A v6 positive-bond template has a separate mining grant and a 606-byte input.
mining_header = score_header(9, a.account, bond=1_000_000)
mining_grant = Grant(a.account, bytes([36]) * 32, 0, b.public, 1_000_000, 1_000_000)
mining_core = mining_header.prefix + mining_grant.id
mining_proof = MiningProof(mining_grant.id, b.witness(DOMAIN, "score-attest", mining_core))
assert mining_core == mining_header.signed_core(mining_proof)
check_backing(mining_header, mining_proof, 1_000_000, Backing(mining_grant, 0))
put("mining-score-core", mining_core)
put("mining-score-proof", mining_proof.encode())
put("mining-score-hash", H("score-core", mining_core))
for nonce in (0, 1):
    wire = mining_header.prefix + SOME + mining_proof.encode() + u128(nonce)
    assert len(wire) == 3997
    put(f"mining-score-block-{nonce}", H("block-header", wire))

# Training Master first-use and installed vectors have the current purpose.
training = replace(record(context(7), a.account, bytes([34]) * 32), fee=0)
put("master-commit-core", training.core)
put("master-commit-first", a.authority(DOMAIN, "commit-sign", training.core))
put("master-commit-installed", b.authority(DOMAIN, "commit-sign", training.core, initial=False))
tab_core = V1 + DOMAIN + bytes(80)
put("tab-core", tab_core)
put("tab-sig", blob(slh.witness(DOMAIN, "tab-total", tab_core)))

# Mixed Threshold fixtures use the Python hybrid signer and cryptography's
# ES256 implementation over the spec 09 assertion bytes.
passkey = ec.derive_private_key(int.from_bytes(bytes([7]) * 32, "big"), ec.SECP256R1())
passkey_public = u8(2) + passkey.public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
put("passkey", passkey_public)
rule = threshold([a.public, slh.public, passkey_public], 2)
account = H("account", rule)
put("mixed-rule", rule)
put("mixed-account", account)
core = replace(tx, sender=Participant(account, initial=rule)).encode()
put("mixed-core", core)
ml_witness = a.witness(DOMAIN, "tx", core)
slh_witness = slh.witness(DOMAIN, "tx", core)
assert verify(a.public, ml_witness, DOMAIN, "tx", core)
assert verify(slh.public, slh_witness, DOMAIN, "tx", core)
message, _ = signing_input(DOMAIN, "tx", core)
challenge = urlsafe_b64encode(H("webauthn-challenge", message)).rstrip(b"=")
rp = sha256(b"wallet.example").digest()
put("rp", rp)
order = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


def assertion(name, rp_hash, origin_field, signing_key=passkey):
    authenticator = rp_hash + b"\x01" + bytes(4)
    client = b'{"type":"webauthn.get","challenge":"' + challenge + b'"' + origin_field + b'}'
    signed = authenticator + sha256(client).digest()
    der = signing_key.sign(signed, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    signing_key.public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    s = min(s, order - s)
    witness = u8(2) + blob(authenticator) + blob(client) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
    put(name, witness)
    return witness


valid = assertion("assertion", rp, b',"origin":"https://wallet.example"')
assertion("assertion-escaped-origin", rp, b',"origin":"https:\\/\\/wallet.example"')
assertion("assertion-wrong-origin", rp, b',"origin":"https://other.example"')
assertion("assertion-wrong-rp", sha256(b"other.example").digest(), b',"origin":"https://wallet.example"')
assertion("assertion-missing-origin", rp, b'')
assertion("assertion-number-origin", rp, b',"origin":42')
assertion("assertion-nested-origin", rp, b',"extra":{"origin":"https://wallet.example"}')
assertion("assertion-duplicate-origin", rp, b',"origin":"https://wallet.example","origi\\u006e":"https://wallet.example"')
put("assertion-high-s", valid[:-32] + (order - int.from_bytes(valid[-32:], "big")).to_bytes(32, "big"))
other_passkey = ec.derive_private_key(int.from_bytes(bytes([8]) * 32, "big"), ec.SECP256R1())
put("other-passkey", u8(2) + other_passkey.public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))
assertion("assertion-other-wallet", rp, b',"origin":"https://wallet.example"', other_passkey)
put("mixed-proof", seq([ml_witness, slh_witness, valid]))

# A passkey session's signed Tx includes the Session selector and no initial.
session_core = tx.encode()
assert session_core[52] == 0
session_core = session_core[:52] + u8(1) + u32(9) + session_core[53:]
put("session-core", session_core)
message, _ = signing_input(DOMAIN, "tx", session_core)
challenge = urlsafe_b64encode(H("webauthn-challenge", message)).rstrip(b"=")
session_assertion = assertion("session-assertion", rp, b',"origin":"https://wallet.example"')
session_ml = a.witness(DOMAIN, "tx", session_core)
put("session-proof", seq([session_ml, session_assertion]))
put("session-hybrid-proof", seq([session_ml]))

# StartRecovery is a sole action, with the recovery child as signer.
recovery_rule = u8(2) + a.rule + b.rule + u32(1)
recovery_account = H("account", recovery_rule)
recovery_core = (V1 + DOMAIN + recovery_account + u16(0) + u64(0) + u8(2) + NONE
                 + u128(1) + u128(11) + u64(400000) + u64(101) + NONE
                 + seq([u8(5) + a.rule]) + blob(b""))
put("recovery-rule", recovery_rule)
put("recovery-account", recovery_account)
put("recovery-core", recovery_core)
put("recovery-proof", seq([b.witness(DOMAIN, "tx", recovery_core)]))

# Current v6 training owners encode both options and bind the actual signed
# Commitment ID and draw in the Reveal. The primary grants to HybridSlh.
payload_hash, salt, draw = (bytes([value]) * 32 for value in (34, 35, 36))
declared = declaration(6)
training = replace(record(context(7), a.account, payload_hash, declared),
                   anchor=bytes([31]) * 32, trial=3, rules=bytes([32]) * 32,
                   pool=bytes([33]) * 32, fee=0)
training = replace(training, hidden=hide_payload(DOMAIN, training.anchor, 7, 3,
                                                a.account, salt, payload_hash))
grant_core = training.domain + a.account + blob(slh.public)
grant = a.witness(DOMAIN, "training-delegate", grant_core)
assert verify(a.public, grant, DOMAIN, "training-delegate", grant_core)
put("grant-core", grant_core)
put("grant-sig", blob(grant))
signer = u8(3) + blob(slh.public) + blob(grant)
author_prefix = V1 + signer + SOME + a.rule
training = replace(training, auth=author_prefix + seq([slh.witness(DOMAIN, "commit-sign", training.core)]))
put("delegate-commit-core", training.core)
put("delegate-commit-authority", blob(training.auth))
put("delegate-commit-id", training.id)
reveal = Reveal(DOMAIN, training.anchor, 7, 3, training.id, a.account, draw,
                salt, payload_hash, 10, 0, b"")
for name, obj in (("bound-delegate-reveal", reveal),
                  ("delegate-reveal", replace(reveal, commit=training.core_id))):
    witness = slh.witness(DOMAIN, "reveal-sign", obj.core)
    assert verify(slh.public, witness, DOMAIN, "reveal-sign", obj.core)
    put(name + "-core", obj.core)
    put(name + "-authority", blob(author_prefix + seq([witness])))

session_commit = b.witness(DOMAIN, "commit-sign", training.core)
put("session-commit-authority", blob(V1 + u8(1) + u32(9) + NONE + seq([session_commit])))

# The same work-only delegation under the record version of a later trial:
# Commitment 7 and Reveal 7 with a version 7 grant on a policy 1 network,
# and Commitment 8 with the author's Master pledge and a version 8 grant on
# a founding network. Each set also has the primary's grant over the other
# version's core, which that network refuses.
for version, policy, other_version, other_policy in ((7, 1, 8, SAFETY_POLICY), (8, SAFETY_POLICY, 7, 1)):
    name = "delegate-%d-" % version
    later = replace(training, policy=policy, auth=b"",
                    deposit=4000000 if policy == SAFETY_POLICY else 0,
                    hidden=hide_payload(DOMAIN, training.anchor, 7, 3, a.account, salt, payload_hash,
                                        policy=policy))
    # The version 6 tuple with only the record version substituted.
    later_core = later.domain + a.account + blob(slh.public)
    assert later_core == u16(version) + grant_core[2:]
    other_core = u16(other_version) + grant_core[2:]
    later_grant = a.witness(DOMAIN, "training-delegate", later_core, policy=policy)
    other = a.witness(DOMAIN, "training-delegate", other_core, policy=other_policy)
    assert verify(a.public, later_grant, DOMAIN, "training-delegate", later_core, policy=policy)
    assert refused(lambda: verify(a.public, other, DOMAIN, "training-delegate", later_core, policy=policy))
    assert refused(lambda: verify(a.public, later_grant, DOMAIN, "training-delegate", later_core,
                                  policy=other_policy))
    prefix = V1 + u8(3) + blob(slh.public) + blob(later_grant) + SOME + a.rule
    later = replace(later, auth=prefix + seq([slh.witness(DOMAIN, "commit-sign", later.core, policy=policy)]))
    if policy == SAFETY_POLICY:
        risk = a.authority(DOMAIN, "safety-pledge", later.core)
        later = replace(later, risk_auth=Reader(risk).blob(32768))
        put(name + "commit-risk", risk)
    put(name + "grant-core", later_core)
    put(name + "grant-sig", blob(later_grant))
    put(name + "other-grant-sig", blob(other))
    put(name + "commit-core", later.core)
    put(name + "commit-authority", blob(later.auth))
    put(name + "commit-id", later.id)
    opening = Reveal(DOMAIN, later.anchor, 7, 3, later.id, a.account, draw, salt, payload_hash, 10, 0, b"",
                     policy)
    witness = slh.witness(DOMAIN, "reveal-sign", opening.core, policy=policy)
    assert verify(slh.public, witness, DOMAIN, "reveal-sign", opening.core, policy=policy)
    put(name + "reveal-core", opening.core)
    put(name + "reveal-authority", blob(prefix + seq([witness])))

# A complete first-use Recovery proof at the training AuthorityBytes boundary.
slh_keys = sorted([slh, TestKey(bytes([7]) * 48, bytes([8]) * 32),
                   TestKey(bytes([9]) * 48, bytes([10]) * 32)], key=lambda key: key.public)
large_rule = u8(2) + threshold([key.public for key in slh_keys]) + threshold([a.public, b.public, c.public]) + u32(1)
large_account = H("account", large_rule)
large = replace(training, author=large_account, payer=c.account, fee=1100)
large_proof = [key.witness(DOMAIN, "commit-sign", large.core) for key in slh_keys]
large_content = initial_authority(large_rule, large_proof)
assert (len(large_rule), len(large_content)) == (6175, 29943)
put("large-commit-core", large.core)
put("large-commit-authority", blob(large_content))
put("large-commit-sponsor", c.authority(DOMAIN, "commit-pay", large.core))

# First-use funding of the same 6175-byte Recovery rule with the
# ML child primary. All three ML slots sign the exact initial Tx core.
reverse_rule = u8(2) + threshold([a.public, b.public, c.public]) + threshold([key.public for key in slh_keys]) + u32(1)
reverse_account = H("account", reverse_rule)
reverse_core = replace(tx, sender=Participant(reverse_account, initial=reverse_rule)).encode()
reverse_proof = seq([k.witness(DOMAIN, "tx", reverse_core) for k in sorted([a, b, c], key=lambda k: k.public)])
# The deposit rate at B = 1 is max(1, ceil(64 x 1 / 1000000)) = 1 unit per byte.
RATE = 1
assert len(reverse_rule) == 6175 and (len(reverse_rule) - 1986) * RATE == 4189
put("funded-recovery-rule", reverse_rule)
put("funded-recovery-core", reverse_core)
put("funded-recovery-proof", reverse_proof)

# Independent space-3 NBE and funding vector. The grant's single NACRE
# allowance has a 144-entry, uncounted ring; the list of rings is counted.
session_grant = (b.public + NONE + u64(300) + seq([Z + u128(1000000)])
                 + SOME + seq([c.account]) + u64((1 << 0) | (1 << 48) | (1 << 49))
                 + u16(3) + seq([]))
ring = ((0, 0),) * 144
enc_ring = lambda slots: b"".join(u64(h) + u128(amount) for h, amount in slots)
entry_body = u64(0) + session_grant + seq([enc_ring(ring)])
deposit = RATE * (32 + len(V1 + a.account + u128(RATE) + u128(0) + entry_body))
put("session-grant", session_grant)
put("session-entry", V1 + a.account + u128(RATE) + u128(deposit) + entry_body)
ring = debit_slot(debit_slot(ring, 144, 7, 9), 144, 2, 9)
put("session-ring", enc_ring(ring))

# Checked signing-message pins for every registry row and the standalone
# training-delegation tuple used by the crypto adapter tests.

crypto_out = OUT.parents[3] / "nacre-crypto" / "tests" / "fixtures"
digest = bytes([0xa5]) * 32
lines = []
for purpose in PURPOSES:
    raw, ctx = digest_message(u32(0x04030201) + u32(0x08070605), purpose, digest)
    synthetic, _ = fixture_signing_input(DOMAIN, purpose, V1 + digest)
    version = u16(6) if purpose in TRAINING_AND_BLOCK_PURPOSES else V1
    checked, _ = signing_input(DOMAIN, purpose, version + DOMAIN + digest)
    lines.append(" ".join((purpose, raw.hex(), ctx.hex(), synthetic.hex(), checked.hex())))
(crypto_out / "signing-domains.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

tuple_core = u16(6) + DOMAIN + bytes([0x12]) * 32 + u64(101) + u64(7) + a.account + blob(b.public)
(crypto_out / "training-delegation-core.bin").write_bytes(tuple_core)
(crypto_out / "training-delegation-message.bin").write_bytes(signing_input(DOMAIN, "training-delegate", tuple_core)[0])
# The founding tuple `training-delegate (8:u16,Net,anchor,start,trial,author,delegate:Key)`.
founding_core = u16(8) + tuple_core[2:]
(crypto_out / "training-delegation-core-8.bin").write_bytes(founding_core)
(crypto_out / "training-delegation-message-8.bin").write_bytes(
    signing_input(DOMAIN, "training-delegate", founding_core, policy=SAFETY_POLICY)[0])
assert refused(lambda: signing_input(DOMAIN, "training-delegate", founding_core, policy=1))

# Kind 59 conformance uses the same bytes across both checked-tip readers.

kem_a = u8(9) + bytes(31 + 1152) + u8(17) * 32
kem_b = kem_a[:-1] + u8(18)
for name, epoch, kem, expiry, signer, initial in (
    ("primary", 7, kem_a, 505, a, False),
    ("conflict", 7, kem_b, 504, a, False),
    ("expired", 7, kem_b, 503, a, False),
    ("first-use", 7, kem_a, 504, a, True),
    ("new-rule", 7, kem_b, 505, b, False),
    ("new-epoch", 8, kem_b, 505, b, False),
):
    core = V1 + DISCOVERY_NET + a.account + u64(epoch) + kem + u64(expiry)
    assert len(core) == 1274
    put("kem-" + name, core + signer.authority(DISCOVERY_NET, "kem-announce", core, initial=initial))

# Sibling framing deliberately uses zero-filled witness encodings. It checks
# declared widths and routes while the ordinary inclusion path verifies proof slots.

sender = Participant(a.account)
transfer = Tx(DOMAIN, sender, ((b.account, 1),), 400_000, 0, 5)
item = ItemResult(1, 0, 0, 0, (0, ()), (0, ()))
dispute = ScoreDispute(V2 + Z + item.encode() + V1 + u64(0) + u64(1) + seq([]))
slh_witness = u8(1) + bytes(7920)
for name, obj, witnesses in (
    ("score-dispute", replace(transfer, transfers=(dispute,), limit=2_000_000), [slh_witness] * 9),
    ("low-unit", replace(transfer, limit=1), []),
    ("recovery-transfer", replace(transfer, sender=replace(sender, recovery=True)), []),
    ("same-sponsor", replace(transfer, sponsor=sender), []),
    ("seal-session", replace(transfer, sender=replace(sender, session=0),
                             transfers=(ExamSeal(Z, 0, Z, 1),)), []),
    ("tab-slh", replace(transfer, transfers=(MarketAction(38, V1 + DOMAIN + bytes(56) + blob(slh_witness)),)), []),
):
    wire = V1 + obj.encode() + seq(witnesses) + (NONE if obj.sponsor is None else SOME + seq([]))
    put("sibling-" + name, wire)
