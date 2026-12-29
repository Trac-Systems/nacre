"""00, 08 and 09 signing domains, authority verification and fixture signing."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_65
from blake3 import blake3
from . import slh
from .nbe import H, Reader, V1, V2, blob, checked_net, option, require, seq, string, u8, varint

PURPOSES = {
    "tx": "tx", "tx-sponsor": "tx", "commit-sign": "commit-core", "commit-pay": "commit-core",
    "reveal-sign": "reveal-core", "training-delegate": "training-delegation",
    "score-attest": "score-core",
    "provider-announce": "provider-quote", "provider-response": "provider-response",
    "tab-total": "tab-total", "kem-announce": "kem-announce",
}
SAFETY_PURPOSES = {"safety-pledge": "commit-core"}
TRAINING_AND_BLOCK_PURPOSES = {"commit-sign", "commit-pay", "reveal-sign", "training-delegate", "score-attest",
                               "safety-pledge"}
TRANSACTION_PURPOSES = {"tx", "tx-sponsor"}
MASTER_AUTHORITY_PURPOSES = {"commit-sign", "commit-pay", "reveal-sign", "kem-announce", "safety-pledge"}
KEY_WIDTHS = (1985, 65, 34)
WITNESS_WIDTHS = (3374, 7921, 1605)
V6, V7 = b"\x06\x00", b"\x07\x00"
SAFETY_POLICY = 2
V8 = b"\x08\x00"
V3 = b"\x03\x00"


def training_version(policy):
    require(policy in (0, 1, SAFETY_POLICY), "signing policy")
    return (V6, V7, V8)[policy]


def transaction_version(policy):
    require(policy in (0, 1, SAFETY_POLICY), "signing policy")
    return (V1, V2, V3)[policy]


def safety_claim_digest(reporter, salt, proof):
    require(len(reporter) == len(salt) == 32 and len(proof) <= 2560, "claim preimage")
    return blake3(V1 + reporter + salt + proof, derive_key_context="nacre/v1/safety-claim").digest()


def _purpose_tag(purpose):
    tag = PURPOSES.get(purpose) or SAFETY_PURPOSES.get(purpose)
    require(tag is not None, "purpose")
    return tag


def message(net, purpose, digest):
    _purpose_tag(purpose)
    require(len(digest) == 32, "signing domain")
    return b"NACRE" + u8(1) + checked_net(net) + string(purpose, 32) + digest, b"nacre/v1/" + purpose.encode("ascii")


def fixture_signing_input(net, purpose, core):
    return message(net, purpose, H(_purpose_tag(purpose), core))


def core_digest(net, purpose, core, *, policy=0):
    """Hash a signing preimage under the policy selected by checked history."""
    tag = _purpose_tag(purpose)
    require(policy in (0, 1, SAFETY_POLICY), "signing policy")
    require(purpose != "safety-pledge" or policy == SAFETY_POLICY, "pledge signing policy")
    version = V1
    if purpose in TRAINING_AND_BLOCK_PURPOSES:
        version = training_version(policy)
    elif purpose in TRANSACTION_PURPOSES:
        version = transaction_version(policy)
    r = Reader(core)
    r.version(version)
    require(r.take(8) == checked_net(net), "signing core domain")
    return H(tag, core)


def signing_input(net, purpose, core, *, policy=0):
    return message(net, purpose, core_digest(net, purpose, core, policy=policy))


class TestKey:
    """INSECURE fixture seeds. Never use these keys or signing coins for real funds."""
    def __init__(self, pq_seed, ed_seed):
        require(len(pq_seed) in (32, 48) and len(ed_seed) == 32)
        self.tag = int(len(pq_seed) == 48)
        if self.tag:
            pk, self.pq = slh.public_key(pq_seed), pq_seed
        else:
            pk, self.pq = ML_DSA_65.key_derive(pq_seed)
        self.ed = Ed25519PrivateKey.from_private_bytes(ed_seed)
        self.public = u8(self.tag) + pk + self.ed.public_key().public_bytes_raw()
        self.rule = u8(0) + self.public
        self.account = H("account", self.rule)

    def witness(self, net, purpose, core, *, policy=None):
        digest = H(_purpose_tag(purpose), core) if policy is None else core_digest(net, purpose, core, policy=policy)
        return self.sign_digest(net, purpose, digest)

    def sign_digest(self, net, purpose, digest):
        m, ctx = message(net, purpose, digest)
        if self.tag:
            sig = slh.sign(self.pq, self.public[1:-32], m, ctx)
        else:
            sig = ML_DSA_65.sign(self.pq, m, ctx=ctx, deterministic=True)
        return u8(self.tag) + sig + self.ed.sign(m)

    def authority(self, net, purpose, core, *, initial=True):
        w = self.witness(net, purpose, core)
        return blob(V1 + u8(0) + option(self.rule if initial else None) + seq([w]), 32768)


def _ed_point(data):
    # Recover x from canonical y, then reject points killed by three doublings.
    p = 2**255 - 19
    y = int.from_bytes(data, "little")
    sign, y = divmod(y, 2**255)
    require(y < p, "Ed25519 y")
    d = -121665 * pow(121666, -1, p) % p
    xx = (y * y - 1) * pow((1 + d * y * y) % p, -1, p) % p
    x = pow(xx, (p + 3) // 8, p)
    if x * x % p != xx:
        x = x * pow(2, (p - 1) // 4, p) % p
    require(x * x % p == xx and (x or not sign), "Ed25519 point")
    for _ in range(3):
        t = d * x * x * y * y % p
        x, y = 2 * x * y * pow(1 + t, -1, p) % p, (x * x + y * y) * pow(1 - t, -1, p) % p
    require((x, y) != (0, 1), "small order")


def verify(public, witness, net, purpose, core, *, policy=0):
    return verify_digest(public, witness, net, purpose, core_digest(net, purpose, core, policy=policy))


def verify_digest(public, witness, net, purpose, digest):
    require(public and witness and public[0] == witness[0] and public[0] in (0, 1), "hybrid")
    require((len(public), len(witness)) == ((1985, 3374), (65, 7921))[public[0]], "hybrid size")
    m, ctx = message(net, purpose, digest)
    _ed_point(public[-32:])
    _ed_point(witness[-64:-32])
    require(int.from_bytes(witness[-32:], "little") < 2**252 + 27742317777372353535851937790883648493)
    try:
        Ed25519PublicKey.from_public_bytes(public[-32:]).verify(witness[-64:], m)
    except InvalidSignature as e:
        raise ValueError("Ed25519 signature") from e
    if public[0]:
        require(slh.verify(public[1:-32], witness[1:-64], m, ctx), "SLH-DSA signature")
    else:
        require(ML_DSA_65.verify(public[1:-32], m, witness[1:-64], ctx=ctx), "ML-DSA signature")
    return True


def read_key(r, *, hybrid_only=False):
    tag = r.tag((0, 1) if hybrid_only else (0, 1, 2))
    return u8(tag)+r.take(KEY_WIDTHS[tag]-1)


def read_rule(r, child=False):
    start = r.pos
    tag = r.tag((0, 1) if child else (0, 1, 2))
    if tag == 0:
        read_key(r)
    elif tag == 1:
        r.take(2)
        keys = [ (read_key(r), r.uint(2)) for _ in range(r.count(3)) ]
        require([k for k, _ in keys] == sorted(set(k for k, _ in keys)), "key order")
    else:
        read_rule(r, True)
        read_rule(r, True)
        r.take(4)
    return r.range_bytes(start, r.pos)


def read_proof(r):
    def witness():
        start = r.pos
        tag = r.tag(range(4))
        if tag < 2:
            r.take((3373, 7920)[tag])
        elif tag == 2:
            r.blob(512)
            r.blob(1024)
            r.take(64)
        return r.range_bytes(start, r.pos)
    return tuple(r.items(witness, 16))


def _rule_paths(rule):
    r = Reader(rule)
    def path(tag):
        if tag == 0:
            key = read_key(r)
            require(key[0] < 2, "Single hybrid")
            return 1, [(key, 1)]
        threshold = r.uint(2)
        keys = [(read_key(r), r.uint(2)) for _ in range(r.count(3))]
        require(all(w > 0 for _, w in keys) and [k for k, _ in keys] == sorted({k for k, _ in keys}))
        require(sum(w for k, w in keys if k[0] == 2) < threshold <= sum(w for _, w in keys), "threshold")
        return threshold, keys
    tag = r.tag((0, 1, 2))
    if tag == 2:
        paths = [path(r.tag((0, 1))) for _ in range(2)]
        require(1 <= r.uint(4) <= 52560, "recovery delay")
    else:
        paths = [path(tag)]
    r.finish()
    return paths


def _p256(key):
    from cryptography.hazmat.primitives.asymmetric import ec
    require(key[1] in (2, 3))
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key[1:])


def _validate_rule_keys(paths):
    for _, keys in paths:
        for key, _ in keys:
            if key[0] == 2:
                _p256(key)
            else:
                _ed_point(key[-32:])


def validate_rule(rule, settings=None, *, authority_bytes=32768, reveal_bytes=65536, signed_tx_bytes=65536,
                  commit_bytes=9 << 20, commit_overhead=244 + 40 + 1):
    if settings is not None:
        authority_bytes = settings[6, "AuthorityBytes"][0]
        reveal_bytes = settings[6, "RevealBytes"][0]
        commit_bytes = settings[6, "CommitBytes"][0]
        signed_tx_bytes = settings[8, "SignedTxBytes"][0]
    paths = _rule_paths(rule)
    _validate_rule_keys(paths)
    for _, keys in paths:
        proof = 1+sum(WITNESS_WIDTHS[k[0]] for k, _ in keys)
        size = 4+len(rule)+proof
        counted = len(varint(size)) + size
        tx = 105 + 1 + 1986 + len(rule) + 2 + proof + 1
        require(size <= authority_bytes and 230 + counted <= reveal_bytes
                and commit_overhead + counted <= commit_bytes and tx <= signed_tx_bytes,
                "authority sizes")


def rule_components(rule):
    for _, keys in _rule_paths(rule):
        for key, _ in keys:
            if key[0] == 2:
                yield key[1:]
            else:
                yield key[1:-32]
                yield key[-32:]


def _passkey(key, witness, message):
    import base64
    import json
    from hashlib import sha256
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    r = Reader(witness)
    r.tag((2,))
    auth, raw = r.blob(512), r.blob(1024)
    a, b = int.from_bytes(r.take(32), "big"), int.from_bytes(r.take(32), "big")
    r.finish()
    order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    require(0 < a < order and 0 < b <= order//2 and len(auth) >= 37 and auth[32] & 1)

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    def check_strings(value):
        if isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, (dict, list)):
            for item in value:
                check_strings(item)
                if isinstance(value, dict):
                    check_strings(value[item])
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: require(False))
        check_strings(data)
    except RecursionError as exc:
        raise ValueError("assertion depth") from exc
    challenge = base64.urlsafe_b64encode(H("webauthn-challenge", message)).rstrip(b"=").decode()
    require(isinstance(data, dict) and data.get("type") == "webauthn.get" and data.get("challenge") == challenge)
    try:
        _p256(key).verify(utils.encode_dss_signature(a, b), auth+sha256(raw).digest(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ValueError("passkey assertion") from exc


def verify_session(session, proof, net, purpose, core, *, policy=0):
    require(purpose != "safety-pledge" or policy == SAFETY_POLICY, "pledge signing policy")
    if policy == 0:
        return session.verify(proof, net, purpose, core)
    digest = core_digest(net, purpose, core, policy=policy)
    require(len(proof) == (2 if session.co_key else 1))
    verify_digest(session.co_key or session.public, proof[0], net, purpose, digest)
    if session.co_key:
        _passkey(session.public, proof[1], message(net, purpose, digest)[0])


def verify_rule(rule, proof, net, purpose, core, *, recovery=False, policy=0):
    require(purpose in MASTER_AUTHORITY_PURPOSES or purpose in TRANSACTION_PURPOSES, "account signing role")
    return _verify_rule_digest(rule, proof, net, purpose, core_digest(net, purpose, core, policy=policy), recovery)


def _verify_rule_digest(rule, proof, net, purpose, digest, recovery=False):
    paths = _rule_paths(rule)
    _validate_rule_keys(paths)
    require(not recovery or len(paths) == 2)
    threshold, keys = paths[int(recovery)]
    require(len(proof) == len(keys), "proof slots")
    total = 0
    for (key, weight), witness in zip(keys, proof):
        if witness == u8(3):
            continue
        if key[0] == 2:
            _passkey(key, witness, message(net, purpose, digest)[0])
        else:
            verify_digest(key, witness, net, purpose, digest)
        total += weight
    require(total >= threshold, "threshold")
    return True


def verify_authority(encoded, account, net, purpose, core, *, installed=None,
                     authority_bytes=32768, policy=0, **sizes):
    require(purpose in MASTER_AUTHORITY_PURPOSES, "Master authority role")
    require(purpose != "kem-announce" or installed is not None, "installed KEM authority")
    rule, proof = _read_master_authority(encoded, account, installed, authority_bytes, **sizes)
    return verify_rule(rule, proof, net, purpose, core, policy=policy)


def _read_master_authority(encoded, account, installed, authority_bytes=32768, **sizes):
    outer = Reader(encoded)
    r = Reader(outer.blob(authority_bytes))
    outer.finish()
    r.version()
    r.tag([0])
    require(r.boolean() == (installed is None), "initial rule presence")
    if installed is None:
        rule = read_rule(r)
        require(H("account", rule) == account, "initial rule")
        validate_rule(rule, authority_bytes=authority_bytes, **sizes)
    else:
        rule = installed
    proof = read_proof(r)
    r.finish()
    return rule, proof


ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
HRPS = ("nacre", "tnacre", "dnacre", "pnacre")


def network_hrp(network):
    """00 private addresses share an HRP. Only Net binds the exact network and fork."""
    require(type(network) is int and 1 <= network < 2**32, "network ID")
    return HRPS[min(network, 4) - 1]


def _checksum(hrp, digits):
    c = 1
    for v in [ord(i) >> 5 for i in hrp] + [0] + [ord(i) & 31 for i in hrp] + digits:
        top, c = c >> 25, (c & 0x1ffffff) << 5 ^ v
        for bit, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> bit) & 1:
                c ^= generator
    return c ^ 0x2bc830a3


def address(account, hrp):
    require(hrp in HRPS and isinstance(account, bytes) and len(account) == 32)
    # 256 MSB-first bits and four zero bits make 52 words, with no witness version.
    n = int.from_bytes(account, "big") << 4
    digits = [(n >> shift) & 31 for shift in range(255, -1, -5)]
    check = _checksum(hrp, digits + [0] * 6)
    return hrp + "1" + "".join(ALPHABET[d] for d in digits + [(check >> k) & 31 for k in range(25, -1, -5)])


def parse_address(s, hrp):
    require(hrp in HRPS and isinstance(s, str) and len(s) == len(hrp) + 59)
    require(s.isascii() and (s == s.lower() or s == s.upper()))
    prefix, sep, part = s.lower().rpartition("1")
    require(sep and prefix == hrp and len(part) == 58)
    digits = [ALPHABET.index(x) for x in part]
    require(_checksum(hrp, digits) == 0 and not digits[-7] & 15, "bech32m")
    return (sum(x << (255 - 5 * i) for i, x in enumerate(digits[:-6])) >> 4).to_bytes(32, "big")
