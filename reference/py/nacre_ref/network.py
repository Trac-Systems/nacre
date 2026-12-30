"""Fixture genesis, format commitments, derived proof records and protocol state."""
from dataclasses import dataclass, field, replace
from hashlib import sha256
from types import MappingProxyType
from . import ledger, parameters, rewards, scorer
from .catalog import (TEXT_POLICY, Catalog, Exams, SafetyCatalog, check_safety_pool, safety_pool_policy,
                      synthetic_tokens)
from .capacity import CapacityRules, Controller, Delivery, HistoricalMaxima
from .consensus import NET, PROFILE_TEST_NET, TIME, check_splits
from .crypto import TestKey, address, network_hrp
from .exam import stage_fixture
from .model import Model, PRODUCTION, TINY, TOKENIZER
from .nbe import H, NONE, V1, V2, Z, checked_net, require, seq, u8, u16, u64, u128
from .outcome import Difficulty, Plan, Registry, policy1_pool
from .records import Records
from .history import History, Release, ReleaseIndex


# 10 §2 file selectors are independent of versions on the encoded objects.
FORMAT_VERSIONS = (8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8)
PREPARED_FORMATS = bytes.fromhex("1789b2a46e44cd0c65f04fa5f12e5dceef564d3559dd4086baa0045d72e25f18")
LEGACY_FORMATS = bytes.fromhex("5dee356ce7d2baf914c59b00d58bdfb37632d5883be0381c2d2a0255e8f86003")
LEGACY_FORMAT_VERSIONS = (7, 3, 5, 5, 7, 7, 7, 7, 7, 7, 8, 7, 7, 7, 5, 7)
FOUNDING_FORMAT_VERSIONS = (10,) * 16
SOURCE_REVISION = "8a3fd8df999432949c122f8cfecd65c3e2affd7099f0900560f588757ee02704"
TINY_GENESIS = "96784fe4936286469716116fed317b7a7cbe8b9c27df564c499570568ff19b4b"


@dataclass(frozen=True)
class ExamApproval:
    prior_pool: bytes
    pool: bytes
    evidence: bytes
    spec: bytes
    prior_parameters: bytes
    parameters: bytes
    registry: Registry

    def definition_row(self):
        return " ".join(x.hex() for x in (self.prior_pool, self.pool, self.evidence, self.spec,
                                          self.prior_parameters, self.parameters)).encode()


@dataclass(frozen=True)
class _TestProfile:
    formats: bytes
    approvals: tuple
    counterparts: frozenset
    family_definitions: frozenset


@dataclass(frozen=True)
class BlockColumn:
    """Grammar and definition commitments selected from checked rule data."""

    version: int
    rules: bytes
    parameters: bytes | None
    pool: bytes
    suites: bytes

    @classmethod
    def from_rules(cls, settings, rules, parameter_id, catalog):
        version = settings[parameters.BLOCK_VERSION][0]
        enabled = settings.get(parameters.OUTCOME_FLAG, (0,))[0]
        registry_enabled = int(getattr(catalog, "registry", None) is not None)
        policy = getattr(catalog, "policy", registry_enabled)
        require((version, enabled, policy) in ((6, 0, 0), (7, 1, 1), (8, 0, 2))
                and enabled == registry_enabled, "block column")
        return cls(version, rules, parameter_id, catalog.id, catalog.suites)

    @property
    def commitments(self):
        return self.rules, self.parameters, self.pool, self.suites

    @property
    def policy(self):
        return self.version - 6


def format_versions(formats, network):
    if formats is not None and formats == getattr(network, "founding_formats", None):
        return FOUNDING_FORMAT_VERSIONS
    test = getattr(network, "_test_profile", None)
    if formats == PREPARED_FORMATS or (test is not None and formats == test.formats):
        return FORMAT_VERSIONS
    if formats == LEGACY_FORMATS:
        return LEGACY_FORMAT_VERSIONS
    from .consensus import Pending
    raise Pending("10 §2.1 unsupported predecessor definitions")


def check_genesis_profile(settings, pool, bridge, model, scoring):
    if settings[parameters.BLOCK_VERSION][0] == 8:
        require(bridge is None and settings[parameters.OUTCOME_FLAG][0] == 0, "founding profile")
        check_safety_pool(pool)
        # Pool 4 policy 3 for the production founding, policy 2 for the tiny and test profiles.
        require(safety_pool_policy(pool) == (TEXT_POLICY if model.profile == PRODUCTION else 2),
                "founding pool policy")
        require(model.profile in (PRODUCTION, TINY) and not model.fields
                and scoring == scorer.scorer_definition(model.profile), "founding zero model")
        money = {key: settings[7, key][0] for key in parameters.MONEY_BOUNDS}
        # Production binds the InitialWork measured at founding; every other row is the reference.
        require(parameters.is_founding_profile(settings, tiny=model.profile == TINY, money=money),
                "founding parameters")
        return
    require((settings[parameters.BLOCK_VERSION][0], settings.get(parameters.OUTCOME_FLAG, (0,))[0],
             pool[:5], bridge) == (6, 0, V2 + bytes(3), None), "prepared genesis profile")
    require(parameters.OUTCOME_FLAG in settings, "prepared genesis parameter schema")
    require((model.profile.tag, model.profile.format, scoring) in
            ((0, V2, scorer.SCORER2), (1, V1, scorer.SCORER)), "genesis scorer profile")


def capacity_rules(settings):
    edit = {key: value[0] for (file, key), value in settings.items() if file == 4}
    block = {key: value[0] for (file, key), value in settings.items() if file == 6}
    return CapacityRules(window=block["DeliveryWindow"], up=block["DeliveryUp"], down=block["DeliveryDown"],
                         finality=block["Finality"], score_unit=block["ScoreUnit"], payload_unit=block["PayloadUnit"],
                         position_unit=block["PositionUnit"], product_unit=block["ProductUnit"],
                         registrations=block["Registrations"], operations=edit["Operations"], uses=edit["Uses"],
                         declaration_bytes=edit["DeclarationBytes"], cells=edit["Cells"], rank=edit["Rank"],
                         structural_cells=edit["StructuralCells"], body_base=block["BodyBase"],
                         registration_bytes=block["RegistrationBytes"], header_bytes=block["HeaderBytes"])


def outcome_measurement_settings(settings):
    # Comparability uses only the exam rows of the parameter table (spec 05,
    # Policy 1 comparability). Staging pins the Formats, tokenizer and scorer
    # across supported successors. The registry separately binds the ordered
    # generator table. Every other
    # row, such as the 06 RevealBytes or ScoreUnit, only prices, admits or
    # settles work, so a change keeps the evidence and prices the next update.
    settings = settings if settings is not None else parameters.defaults()
    return tuple((name, value[0]) for (owner, name), value in sorted(settings.items()) if owner == 5)


@dataclass(frozen=True)
class Parent:
    ids: History
    times: History
    work: History
    model: Model
    state: bytes
    book: ledger.Ledger
    rules: bytes
    net: bytes = NET
    reset: int = 0
    target: int = 17180
    successes: tuple = (0,)
    registrations: tuple = ()
    admission: object = None
    header: object = None
    previous: object = None
    caps: object = None
    splits: tuple = ()
    controller: Controller = Controller()
    delivery: Delivery = Delivery()
    delivery_mode: str = "rowless"
    score_denominator: tuple | None = None
    recovering: bool = False
    last_transition: int = 0
    last_structure: int = 0
    edit_locks: tuple = ()
    service_score_budget: int | None = None
    opened_trial: object = None
    outcome_difficulty: Difficulty | None = None
    outcome_baseline: tuple | None = None
    genesis_net: bytes | None = None
    release_index: ReleaseIndex | None = None
    maxima: HistoricalMaxima | None = None
    landings: tuple = ()
    # (Tx ID, Tx) of each successful 58 at this height, in block order.
    safety_commits: tuple = ()
    _ancestors: tuple = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        for name in ("ids", "times", "work"):
            object.__setattr__(self, name, History.from_values(getattr(self, name)))

        check_splits(self.splits, self.ids, self.net, genesis_net=self.net_at(0))
        links = [] if self.previous is None else [self.previous]
        while links and len(links[-1]._ancestors) >= len(links):
            links.append(links[-1]._ancestors[len(links)-1])
        object.__setattr__(self, "_ancestors", tuple(links))

    def net_at(self, height):
        net = self.genesis_net
        if net is None:
            net = PROFILE_TEST_NET if self.net[:4] == PROFILE_TEST_NET[:4] else NET
        for choice in self.splits:
            if choice.height > height:
                break
            net = net[:4] + choice.digest[:4]
        return net

    @property
    def column(self):
        settings = self.book.settings if self.book.settings is not None else parameters.defaults()
        return BlockColumn.from_rules(settings, self.rules, self.book.parameters, self.book.exams.base)

    def outcome_plan(self):
        registry = getattr(self.book.exams.base, "registry", None)
        if registry is None:
            return None
        if self.outcome_difficulty is None:
            from .consensus import Pending
            raise Pending("missing checked outcome plan")
        plan = self.outcome_difficulty.plan
        plan.validate(registry)
        return plan

    def outcome_successor(self, catalog, height, *, settings=None):
        old = getattr(self.book.exams.base, "registry", None)
        new = getattr(catalog, "registry", None)
        if old is None:
            return Difficulty(Plan.initial(new), height) if new is not None else None
        require(new is not None, "outcome policy downgrade")
        self.outcome_plan()
        history = self.outcome_difficulty
        if old != new:
            return history.successor(old, new, rules_upgrade=True, height=height,
                                     clock=self.controller.rules, origin=self.controller.origin)
        if settings is not None and (outcome_measurement_settings(self.book.settings)
                                     != outcome_measurement_settings(settings)):
            return replace(history, comparable_since=height)
        return history

    @property
    def height(self):
        return len(self.ids) - 1

    @property
    def id(self):
        return self.ids[-1]

    @property
    def chainwork(self):
        return self.work.total

    @property
    def improvements(self):
        return len(self.successes) - 1

    @property
    def leaves(self):
        return self.book.leaves

    @property
    def minimum(self):
        return int.from_bytes(self.state[34:50], "little")

    @property
    def supply(self):
        return int.from_bytes(self.state[50:66], "little")

    @property
    def opening(self):
        return int.from_bytes(self.state[66:82], "little")

    @property
    def tail(self):
        return bool(self.state[82])

    @property
    def base(self):
        return int.from_bytes(self.state[83:99], "little")

    @property
    def retain(self):
        return max(self.book.parameter(6, "Retain"), self.book.parameter(7, "Maturity"),
                   self.book.parameter(6, "TrialBlocks") + self.book.parameter(6, "Finality"),
                   self.book.parameter(6, "Finality") + 1)

    def ancestor(self, height):
        require(0 <= height <= self.height)
        p = self
        while p.height > height:
            if not p._ancestors:
                from .consensus import Pending
                raise Pending("missing checked ancestor")
            distance = p.height - height
            p = p._ancestors[min(distance.bit_length()-1, len(p._ancestors)-1)]
        return p


def state(rec, upgrade, minimum, leaves, supply, base=1, opening=0, tail=False):
    root = leaves.committed_root() if isinstance(leaves, ledger.Ledger) else ledger.root(leaves)
    state = (V2 + root + u128(minimum) + u128(supply) + u128(opening) + u8(tail)
             + u128(base) + upgrade)
    require(len(state) == 131 and tail in (False, True))
    if rec is not None:
        rec.put("State", "state", state, ledger=root, minimum=minimum, supply=supply, epoch_supply=opening,
                tail=int(tail), base_rate=base, upgrade=upgrade)
    return state


def balances(rec, parent, keys):
    proofs = []
    require(parent.state[2:34] == ledger.root(parent.leaves))
    state_id = H("state", parent.state)
    for requested in keys:
        key = ledger.state_key(*requested)
        leaf = ledger.proof(parent.leaves, key)
        proof = V2 + parent.id + parent.state + leaf
        value = ledger.verify_balance(proof, parent.id, state_id, requested)
        require(value == parent.leaves.get(key))
        lid = rec.transport(53, "LedgerProof", leaf, key=key, ledger=parent.state[2:34], membership=value is not None)
        proofs.append(rec.transport(54, "BalanceProof", proof, block=parent.id, state=state_id, leaf=lid))
    return proofs


def record_model(rec, model, old=None):
    fields = []
    for (i, j), raw in sorted(model.fields.items()):
        fields.append(dict(ordinal=i, chunk=j, digest=H("chunk", raw)))
    require(rec.put("Manifest", "manifest", model.manifest, profile=1, zero_other_fields=True,
                    replacements=fields, previous=old.id if old else None) == model.id)
    vector = scorer.Tiny(model).vector([0, 0], 1)
    return rec.put("Vector", "score-vector", vector, model=model.id, ids=[0, 0], first=1)


class Network:
    def __init__(self):
        self._initialize(())

    @classmethod
    def founding(cls, document, definitions, table, profile, *, catalog, net, time_ms, tokenize=None,
                 source_revision=None, test_allocation=None):
        """Assemble a separate founding chain from pinned typed inputs.

        ``test_allocation`` is test-only: an (account, units) pair credited
        to that unrevealed account in the initial state of a disposable test
        genesis. A founding genesis holds no balance (16 Founding catalog),
        so such a genesis is a separate test definition with its own state
        root, supply and ID.
        """
        require(isinstance(catalog, SafetyCatalog), "founding catalog")
        require(profile in (PRODUCTION, TINY) and not any(checked_net(net)[4:]), "founding network")
        definitions = tuple(definitions)
        require(len(definitions) == 16, "founding format count")
        revision = sha256()
        for raw in (document, *definitions):
            require(isinstance(raw, bytes) and 0 < len(raw) <= 1048576, "founding source bytes")
            raw.decode("utf-8")
            revision.update(u64(len(raw)))
            revision.update(raw)
        require(source_revision is None or revision.digest() == source_revision, "founding source revision")
        scoring = scorer.scorer_definition(profile)
        zero = Model(profile)
        settings = parameters.decode(table, founding=True)
        check_genesis_profile(settings, catalog.wire, None, zero, scoring)

        network = cls.__new__(cls)
        network.keys = {}
        network.catalog, network.pool, network.guards = catalog, catalog.id, catalog.suites
        network.source_revision = revision.digest()
        rec = Records()
        objects = {}

        def put(kind, typ, domain, wire):
            digest = rec.put(typ, domain, wire)
            objects[kind, digest] = wire
            return digest

        rows = [u8(i) + u16(10) + put(44, "FormatDefinition", "format-definition", raw)
                for i, raw in enumerate(definitions)]
        formats = put(42, "Formats", "formats", V1 + seq(rows) + NONE + NONE)
        network.founding_formats = formats
        spec = put(43, "UpgradeSpec", "upgrade-spec", document)
        network.params = put(32, "ParameterTable", "parameters", table)
        tokenizer = put(34, "Tokenizer", "tokenizer", TOKENIZER)
        put(37, "Coefficients", "coefficients", scorer.COEFFICIENTS)
        inverse = scorer.INVERSE2 if profile == PRODUCTION else scorer.INVERSE
        put(38, "InverseRoot", "inverse-root", inverse)
        score = put(36, "Scorer", "scorer", scoring)
        require(put(30, "Pool", "exam-pool", catalog.wire) == network.pool, "pool digest")
        require(put(29, "Suites", "exam-suites", catalog.suites_wire) == network.guards, "suite digest")
        reward = put(33, "RewardTable", "reward-table", rewards.table())
        roots = (spec, formats, network.params, tokenizer, score, network.pool, network.guards, reward)
        network.rules = put(41, "RuleSet", "rules", V1 + Z + b"".join(roots) + NONE)
        network.upgrade = rec.put("UpgradeState", "upgrade-state", V1 + network.rules + seq(()))
        require(put(17, "Manifest", "manifest", zero.manifest) == zero.id, "zero manifest")
        accounts = {}
        if test_allocation is not None:
            account, units = test_allocation
            require(len(account) == 32 and 0 < units < 1 << 128, "test allocation")
            accounts[account] = ledger.Account(units)
        leaves = {ledger.state_key(1, account): value.encode() for account, value in accounts.items()}
        initial = state(rec, network.upgrade, zero.size, leaves, sum(a.balance for a in accounts.values()),
                        settings[7, "BaseInitial"][0])
        genesis = V1 + net + u64(time_ms) + b"".join((zero.id, H("state", initial), network.rules,
                    network.params, reward, network.pool, network.guards, tokenizer))
        network.id = rec.put("Genesis", "genesis", genesis)
        terms = rewards.Terms.from_settings(settings, finality=settings[6, "Finality"][0])
        book = ledger.Ledger(accounts, exams=Exams(catalog, tokenize), safety_terms=terms)
        book.settings, book.parameters = MappingProxyType(settings), network.params
        book.active_data = MappingProxyType(objects)
        network.parent = Parent((network.id,), (time_ms,), (0,), zero, initial, book, network.rules, net=net,
                                genesis_net=net, target=settings[6, "InitialTarget"][0],
                                controller=Controller(rules=capacity_rules(settings)),
                                maxima=HistoricalMaxima.genesis(zero),
                                release_index=ReleaseIndex.genesis(Release(net, network.id, 0, zero.id)))
        network.trace = rec.export(source_revision=network.source_revision)
        return network

    @classmethod
    def _for_profile_tests(cls, changes, *, counterparts=(), family_definitions=()):
        """Create a separate tiny genesis with test-only approval pins in definition 10."""
        network = cls.__new__(cls)
        network._initialize(tuple(changes), frozenset(counterparts), frozenset(family_definitions))
        return network

    def _initialize(self, changes, counterparts=frozenset(), family_definitions=frozenset()):
        rec = Records()
        net = PROFILE_TEST_NET if changes else NET
        hrp = network_hrp(int.from_bytes(net[:4], "little"))
        require(hrp == "pnacre", "private fixture network only")
        self.keys = {}
        seeds = []
        for n, role in enumerate(("author-a", "author-b", "producer")):
            ml, ed = bytes([2 * n + 1]) * 32, bytes([2 * n + 2]) * 32
            key = TestKey(ml, ed)
            self.keys[role] = key
            public = rec.embedded("PublicKey", key.public, role=role, ml_test_seed=ml, ed_test_seed=ed)
            rec.put("AuthRule", "account", key.rule, public_key=public)
            seeds.append(dict(role=role, ml=ml, ed=ed, account=key.account, address=address(key.account, hrp)))
        self.catalog = Catalog(rec)
        stage_fixture(self.catalog)
        self.pool, self.guards = self.catalog.id, self.catalog.suites
        spec_raw = (parameters.SPEC / "README.md").read_bytes()
        documents = [parameters.document(i) for i in range(16)]
        approvals = []
        pool = bytes.fromhex(rec.items["Pool", self.pool]["nbe"])
        parameter_bytes = parameters.table(puzzle=parameters.PUZZLE)
        if changes:
            prior_parameters = H("parameters", parameter_bytes)
            active_parameters = H("parameters", parameters.table(puzzle=parameters.PUZZLE, active=True))
            prior_pool, prior_registry = self.pool, Registry.launch()
            for registry, report, spec in changes:
                prior_registry.check_successor(registry, rules_upgrade=True)
                successor = H("exam-pool", policy1_pool(pool, registry))
                evidence = H("upgrade-spec", report)
                require(successor != prior_pool and all(evidence != pin.evidence for pin in approvals),
                        "test registry change")
                approvals.append(ExamApproval(prior_pool, successor, evidence, H("upgrade-spec", spec),
                                              prior_parameters, active_parameters, registry))
                prior_pool, prior_registry = successor, registry
                prior_parameters = active_parameters
            documents[10] += b"\n## Isolated profile test pins\n" + b"\n".join(
                pin.definition_row() for pin in approvals) + b"\n"
            if counterparts:
                require(all(len(pin) == 32 for pin in counterparts), "counterpart pins")
                documents[10] += b"\nStored outcome counterparts\n" + b"\n".join(
                    pin.hex().encode() for pin in sorted(counterparts)) + b"\n"
            if family_definitions:
                require(all(0 <= id_ < 2**64 and 0 < version < 2**16 and kind in (0, 1)
                            for id_, version, kind in family_definitions), "test family definitions")
                documents[10] += b"\nOutcome staging definitions\n" + b"".join(
                    f"{id_} {version} {kind}\n".encode() for id_, version, kind in sorted(family_definitions))
        revision = sha256()
        for raw in [spec_raw, *documents]:
            require(0 < len(raw) <= 1048576)
            raw.decode("utf-8")
            revision.update(u64(len(raw)) + raw)
        if not changes:
            require(revision.hexdigest() == SOURCE_REVISION, "genesis source revision")
        definitions = []
        for i, (version, raw) in enumerate(zip(FORMAT_VERSIONS, documents, strict=True)):
            digest = rec.put("FormatDefinition", "format-definition", raw, file=i, encoding="raw UTF-8")
            definitions.append(u8(i) + u16(version) + digest)
        formats = rec.put("Formats", "formats", V1 + seq(definitions) + NONE + NONE,
                          definitions=[x[3:] for x in definitions], vm=None, retirement=None)
        self._test_profile = (_TestProfile(formats, tuple(approvals), counterparts, family_definitions)
                              if changes else None)
        if not changes:
            require(formats == PREPARED_FORMATS, "genesis Formats pin")
        spec = rec.put("UpgradeSpec", "upgrade-spec", spec_raw,
                       source="spec/README.md", encoding="raw UTF-8")
        self.params = rec.put("ParameterTable", "parameters", parameter_bytes,
                              rows=sum(parameters.COUNTS.values()), files=list(parameters.COUNTS),
                              test_only=parameters.PUZZLE)
        reward = rec.put("RewardTable", "reward-table", rewards.table(), rates=3358, checks=rewards.CHECKS)
        tokenizer = rec.put("Tokenizer", "tokenizer", TOKENIZER, profile=0, file_pins="01 D3")
        coeff = rec.put("Coefficients", "coefficients", scorer.COEFFICIENTS, version=1)
        inverse = rec.put("InverseRoot", "inverse-root", scorer.INVERSE, n=list(scorer.INV))
        score = rec.put("Scorer", "scorer", scorer.SCORER, coefficients=coeff, inverse_root=inverse,
                        arithmetic_version=1, cost_version=1)
        rule_fields = dict(predecessor=Z, spec_hash=spec, formats=formats, parameters=self.params,
                           tokenizer=tokenizer, scorer=score, pool=self.pool, guards=self.guards,
                           reward_table=reward)
        self.rules = rec.put("RuleSet", "rules", V1 + b"".join(rule_fields.values()) + NONE,
                             **rule_fields, bridge=None)
        self.upgrade = rec.put("UpgradeState", "upgrade-state", V1 + self.rules + seq([]),
                               active=self.rules, proposals=[])
        zero = Model()
        settings = parameters.decode(parameter_bytes)
        check_genesis_profile(settings, pool, None, zero, scorer.SCORER)
        target = settings[6, "InitialTarget"][0]
        base_rate = settings[7, "BaseInitial"][0]
        vector = record_model(rec, zero)
        initial = state(rec, self.upgrade, zero.size, {}, 0, base_rate)
        inputs = dict(zero_model=zero.id, initial_state=H("state", initial), rules=self.rules,
                      parameters=self.params, reward_table=reward, pool=self.pool,
                      guards=self.guards, tokenizer=tokenizer)
        genesis = V1 + net + u64(TIME) + b"".join(inputs.values())
        require(len(genesis) == 274)
        self.id = rec.put("Genesis", "genesis", genesis, **inputs, net=net, time_ms=TIME)
        if not changes:
            require(self.id.hex() == TINY_GENESIS, "tiny genesis pin")
        book = ledger.Ledger(exams=Exams(self.catalog, synthetic_tokens))
        book.settings = settings
        book.parameters = self.params
        self.parent = Parent((self.id,), (TIME,), (0,), zero, initial, book, self.rules, net=net,
                             target=target, controller=Controller(rules=capacity_rules(settings)))
        absent = (1, self.keys["author-a"].account)
        self.trace = rec.export(height=0, block=self.id, network=net, profile="T2 disposable nacre-tiny",
                                source_revision=revision.hexdigest(),
                                test_only_keys=seeds, puzzle=parameters.PUZZLE,
                                seed_coins="ML-DSA-65 test-only zero additional randomness",
                                vector=vector, balance_proofs=balances(rec, self.parent, [absent]),
                                ledger=Z, supply=0, spendable_subsidy=0, target=target,
                                chainwork=0, improvements=0, base_rate=base_rate, **inputs)
