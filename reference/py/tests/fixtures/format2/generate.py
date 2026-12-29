"""Reproduce the isolated spec 01–04 interoperability files from the repo root."""
from dataclasses import replace
import json
from math import prod
from pathlib import Path
from types import SimpleNamespace

from reference.py.nacre_ref.catalog import Catalog, SUFFIX, tokens
from reference.py.nacre_ref.edits import (
    ADD_LAYER, ALLOCATE, CLEAR, ENABLE, GROW, RELEASE, WIDEN,
    Capacity, Change, Edit, Op, check_selected_openings, footprint, useful_changes,
)
from reference.py.nacre_ref.exam import Draw
from reference.py.nacre_ref.model import EMBED, HEAD, MAX_U32, NORM, PRODUCTION, TINY, V, Config, Model, Region
from reference.py.nacre_ref.nbe import H, V1, V2, Z, blob, seq, string, u8, u16, u32, u64, varint
from reference.py.nacre_ref.scorer import (
    MODEL_WIDE, SCORER2, Probe, Production, Work, active_nonzero, delivery_score, verify_generation,
)


def packing_profiles():
    yield "start", PRODUCTION
    for label, p, linear, sparse in (
        ("10B", Config(h=2048, n=45, d=6144, f=896), (32, 128), (16, 256, 256, 768, 512, 8, 128)),
        ("320B", Config(h=4096, n=45, d=12288, f=2048, e=288), (64, 128), (64, 256, 256, 1536, 512, 32, 128)),
    ):
        yield label, p.reconfigure(replace(b, attention=sparse if Config.is_sparse(i, p.n) else linear)
                                   for i, b in enumerate(p.configs))


def packing_sizes():
    output = {}
    for label, p in packing_profiles():
        destinations = declared = op_bytes = 0
        for tensor in p.tensors():
            router = ".mlp.gate." in tensor.name
            uses = tensor.shape[0] if router else 1
            volume = prod(tensor.shape) // uses
            size = 10 + 8*len(tensor.shape) + 4*(router or ".mlp.experts." in tensor.name)
            destinations += uses
            declared += uses * (9 + size)
            op_bytes += uses * (1 + size + len(varint(volume)) + 4*volume)
        w = Work(Model(p))
        output[label] = dict(
            cells=p.bounds[0], tensors=p.bounds[1], fields=p.bounds[2], manifest_bytes=p.bounds[3],
            destinations=destinations, declaration_bytes=12 + len(varint(destinations)) + declared,
            payload_bytes=51 + len(varint(destinations)) + op_bytes,
            packed_bytes=w.packed_bytes, full_panel=sum(w.panel().values()),
            sampled_endpoint=w.check_endpoint(), retrieval_proof_side=w.check_item(24),
        )
    return output


def d21(files, before, net, recipe):
    meta = {}

    def region(profile, name, *coords, slot=None):
        return Region(profile.ordinals[name], tuple((i, i + 1) for i in coords), slot)

    def transition(label, old, edit, height, *, exponent=0, **context):
        name = "d21." + label
        payload = edit.payload(capacity_exponent=exponent)
        declaration = edit.declaration(height, capacity_exponent=exponent)
        decoded = Edit.decode(payload, capacity_exponent=exponent)
        child, charge = decoded.apply(old, height, declaration, capacity_exponent=exponent, **context)
        source = old.release(net, u32(height)*8, height)
        target = child.release(net, u32(height+1)*8, height+1)
        patch, missing = child.patch(old, source, target)
        reverse, reverse_missing = old.patch(child, target, source)
        files.update({
            name + ".payload.nbe": payload, name + ".declaration.nbe": declaration,
            name + ".manifest.nbe": child.manifest, name + ".patch.nbe": patch,
            name + ".reverse.nbe": reverse,
        })
        for digest in missing + reverse_missing:
            fields = child.chunks if digest in child.chunks else old.chunks
            files["d21.field." + digest.hex() + ".nbe"] = V1 + blob(fields[digest])
        meta[label] = {
            "anchor_height": height, "capacity_exponent": exponent, "parent": old.id.hex(),
            "model": child.id.hex(), "payload": H("edit-payload", payload).hex(),
            "declaration": H("edit-declaration", declaration).hex(), "patch": H("patch", patch).hex(),
            "reverse": H("patch", reverse).hex(), "missing": [x.hex() for x in missing],
            "reverse_missing": [x.hex() for x in reverse_missing],
            "charges": {key: value for key, value in charge.items() if key not in ("D", "R")},
        }
        return child, declaration

    p = before.profile
    prep = Edit(2, (
        Op(0, region(p, HEAD, 0, 0), (0x3f000000,)),
        Op(0, region(p, "layers.0.self_attn.q_conv1d.weight", 65, 0, 3), (0x3f800000,)),
        Op(0, region(p, "mtp.eh_proj.weight", 2, 1023), (0x80000000,)),
        Op(0, region(p, "layers.3.mlp.gate.weight", 6, 100, slot=256), (0x3e000000,)),
    ), recipe)
    live, prep_decl = transition("prepare", before, prep, 41)

    growth = (
        Change(GROW, None, 1024, 0), Change(GROW, 0, 1024, 1),
        Change(GROW, 0, 10, 2), Change(GROW, 0, 128, 3),
        Change(GROW, 3, 5, 4), Change(GROW, 3, 192, 5), Change(GROW, 3, 256, 6),
        Change(GROW, 3, 320, 7), Change(GROW, 3, 192, 8),
        Change(GROW, 3, 5, 9), Change(GROW, 3, 128, 10),
        Change(GROW, -1, 768, 1), Change(GROW, -1, 1024, 1),
        Change(WIDEN, 3, 544), Change(ALLOCATE, 3, 255), Change(ALLOCATE, 3, MAX_U32),
        Change(ADD_LAYER), Change(ADD_LAYER), Change(WIDEN, 17, 528),
    )
    activation = (Change(ENABLE, 3, 255), Change(ENABLE, 3, MAX_U32), Change(CLEAR, 17))
    final = p
    for step in growth + activation:
        final = step.transform(final)
    gain = region(final, NORM, 512)
    batch = Edit(0, (
        Op(0, gain, (0x3f800000,)),
        Op(2, region(final, NORM, 1), src=gain),
    ), recipe, changes=growth + activation)
    grown, _ = transition("batch", live, batch, 42)
    files["d21.batch.layers.nbe"] = b"".join(grown.layer_map_parts())
    exported = {tensor.name: (key, tensor.shape) for key, tensor in grown.export_tensors()}
    meta["batch"]["export_examples"] = {name: exported[name] for name in (
        HEAD, "layers.3.mlp.experts.256.down_proj.weight", "mtp.eh_proj.weight",
    )}
    release = Edit(4, (), recipe, changes=(Change(RELEASE, 3, MAX_U32), Change(RELEASE, 3, 255)))
    transition("release", grown, release, 43)

    def log_digest(raw):
        return H("recipe-input", V1 + blob(raw))

    leaf = V1 + u8(0) + blob(b"fixture run")
    branch = V1 + u8(1) + seq([log_digest(leaf)])
    log_index = V1 + u8(1) + seq([log_digest(branch)])
    files["d21.recipe-log.leaf.nbe"] = leaf
    files["d21.recipe-log.branch.nbe"] = branch
    files["d21.recipe-log.nbe"] = log_index
    indexed_recipe = (V1 + string("log/fixture") + seq([]) + seq([]) + string("none")
                      + blob(log_digest(log_index)) + Z + u8(0) + string("fixture"))
    low = Edit(1, (Op(1, region(p, HEAD, 0, 0), (0x3f000000,) + (0,)*64,
                      rank=65, right=(0x3f000000,) + (0,)*64, scale=0x3f800000),),
               indexed_recipe, rebase=True)
    access, _ = footprint(prep_decl, p, 41)
    rebased, _ = transition("rebase", live, low, 41, exponent=1, anchor=p, intervening=(access,))
    a, b = Production(live), Production(rebased)
    for name, scorer in (("live", a), ("rebase", b)):
        files[f"d21.{name}.loss.nbe"] = scorer.vector([0, 0], 1)
    issued, reason = b.generate([0], 3, Z)
    verify_generation(b, [0], 3, issued, reason, Z)
    files["d21.rebase.generation.nbe"] = b.generation_vector([0], 3, Z)
    work = Work(rebased)
    meta["rebase"]["score_and_check"] = {
        "losses": [a.score([0, 0], 1), b.score([0, 0], 1)],
        "generation": issued, "reason": reason, "packed_bytes": work.packed_bytes,
        "full_panel": sum(work.panel().values()), "sampled_endpoint": work.check_endpoint(),
        "ordinary_guard_proof_side": work.check_item(17), "retrieval_proof_side": work.check_item(24),
        "service": work.service(32767), "service_check": work.check_auxiliary((32767,)),
    }
    strict = replace(low, rebase=False)
    files["d21.strict.payload.nbe"] = strict.payload(capacity_exponent=1)
    files["d21.strict.declaration.nbe"] = strict.declaration(41)
    files["d21.late-structure.payload.nbe"] = V2 + u8(0) + u8(0) + seq([
        prep.operations[0].encode(), Change(GROW, None, 1024, 0).operation(),
    ]) + recipe
    files["d21.guard.input.nbe"] = tokens(SUFFIX) + u8(1) + u8(0) + seq([tokens((0,))])
    ids, reason = a.generate(SUFFIX, 64)
    assert reason == 1 and len(ids) == 64
    files["d21.guard.history.nbe"] = tokens(ids)
    files["d21.guard.forged.nbe"] = tokens(((ids[0] + 1) % V, *ids[1:]))
    tiny_edit = Edit(0, (Op(0, region(TINY, NORM, 0), (0x3f800000,)),), recipe,
                     changes=(Change(WIDEN, 0, 1048592),))
    transition("tiny", Model(), tiny_edit, 0)
    meta["cases"] = {
        "strict": {"parent": "prepare", "anchor": "before", "intervening": ["prepare"], "reject": "stale dependency"},
        "same_trial": {"parent": "prepare", "anchor": "before", "prior": ["prepare"], "reject": "stale dependency"},
        "late_structure": {"reject": "structure first"},
        "rank_before_capacity_increase": {"payload": "rebase", "capacity_exponent": 0, "reject": "rank"},
        "guard": {"model": "prepare", "kind": 17, "index": 0, "seed": Z.hex(), "pool": Z.hex(),
                  "failure": "missing-stop", "forged_reject": "generated ID 0"},
    }
    meta["sizes"] = packing_sizes()
    files["d21.index.json"] = (json.dumps(meta, sort_keys=True, indent=2) + "\n").encode()


def d21b_region(profile, name, *axes, slot=None):
    return Region(profile.ordinals[name], axes, slot)


def d21b_admission(files):
    p = Config(h=4096, f=2048)
    entries = []
    for i, layer in enumerate((3, 4), 1):
        uses = []
        for slot in range(24):
            for name in ("gate", "up", "down"):
                name = f"layers.{layer}.mlp.experts.{slot}.{name}_proj.weight"
                shape = p.layout[p.ordinals[name]].shape
                dst = d21b_region(p, name, *((0, n) for n in shape), slot=slot)
                uses.append(u8(1) + dst.encode() + u64(100))
        declaration = V2 + u8(0) + u64(100) + seq([]) + seq(sorted(uses))
        files[f"d21b.registration-{i}.declaration.nbe"] = declaration
        entries.append(footprint(declaration, p, 100, edit_selector=5))
    alone = check_selected_openings(entries[1:])
    both = check_selected_openings(entries, capacity=Capacity(data=1))
    return {"each": alone, "both_with_data_exponent_1": both, "both_at_one": "selected cells"}


def d21b(files, before, net, recipe):
    def store(label, suffix, raw):
        files[f"d21b.{label}.{suffix}.nbe"] = raw

    def transition(label, edit, parent, height, **context):
        data, declared = edit.payload(), edit.declaration(height)
        digest = edit.payload_id()
        decoded = Edit.decode(data, expected_payload_id=digest, expected_length=len(data), edit_selector=5)
        locks, _ = footprint(declared, context.get("anchor", parent.profile), height, edit_selector=5)
        final, charge = decoded.apply(parent, height, declared, edit_selector=5, **context)
        store(label, "payload", data)
        store(label, "declaration", declared)
        return final, locks, {**{k: v for k, v in charge.items() if k not in ("D", "R")},
                              "payload_id": digest.hex(), "model": final.id.hex()}

    p = before.profile
    router = "layers.3.mlp.gate.weight"
    packed = "layers.0.self_attn.q_proj.weight"
    early = Edit(2, (
        Op(0, d21b_region(p, packed, (63, 66), (0, 1)), (0x3f800000, 0x3f000000, 0x80000000)),
        Op(0, d21b_region(p, router, (6, 7), (100, 101), slot=256), (0x3e000000,)),
    ), recipe)
    m101, early_access, first = transition("height101", early, before, 100)
    late = Edit(2, (Op(0, d21b_region(p, HEAD, (0, 1), (0, 1)), (0x3f000000,)),), recipe)
    parent, late_access, second = transition("height117", late, m101, 100)
    changes = (Change(GROW, None, 768, 0), Change(ADD_LAYER), Change(GROW, 0, 128, 3), Change(ALLOCATE, 3, 255))
    new = p
    for change in changes:
        new = change.transform(new)
    fix = Edit(0, (
        Op(0, d21b_region(new, HEAD, (0, 1), (512, 513)), (0x3f800000,)),
        Op(1, d21b_region(new, packed, (64, 65), (0, 1)), (0x3f000000,), rank=1,
           right=(0x3f000000,), scale=0x3f800000),
        Op(0, d21b_region(new, HEAD, (1, 2), (0, 1)), (0xbf800000,)),
    ), recipe, changes=changes, rebase=True)
    live, locks, landing = transition("neutral", fix, parent, 100, anchor=p, intervening=(early_access, late_access))
    quiet, _, strict = transition("strict", replace(fix, rebase=False), before, 100)
    for label, model, height in (("anchor", before, 100), ("parent", parent, 117), ("neutral", live, 118)):
        store(label, "manifest", model.manifest)
        store(label, "release", model.release(net, u32(height)*8, height))
    source, target = (files[f"d21b.{x}.release.nbe"] for x in ("parent", "neutral"))
    store("neutral", "patch", live.patch(parent, source, target)[0])
    store("neutral", "reverse", parent.patch(live, target, source)[0])
    for label, model in (("parent", parent), ("neutral", live), ("quiet", quiet)):
        store(label, "loss", Production(model).vector([0, 0], 1))

    for label, dst in (
        ("moved-overlap", d21b_region(new, packed, (128, 129), (0, 1))),
        ("stale-ordinal", d21b_region(p, NORM, (0, 1))),
        ("stale-slot", d21b_region(new, router, (6, 7), (100, 101), slot=256)),
    ):
        bad = replace(fix, operations=(fix.operations[0], Op(0, dst, (0x3f800000,))))
        store(label, "payload", bad.payload())
        store(label, "declaration", bad.declaration(100))

    # Unsigned 06 v4 cores carry the exact same 04 ID when the draw changes.
    catalog = Catalog(SimpleNamespace(put=lambda _, tag, raw, **__: H(tag, raw)))
    for label, seed in (("assigned", bytes([5])*32), ("other", bytes([6])*32)):
        draw = Draw(seed, catalog)
        payload = files["d21b.neutral.payload.nbe"]
        core = (u16(4) + net + bytes([1])*32 + u64(101) + u64(1) + bytes([2])*32 + bytes([3])*32
                + draw.id + fix.payload_id() + u64(len(payload)) + u32(0))
        assert len(core) == 198
        store(label, "reveal-core", core)

    def data_observation(base, final, openings):
        result = useful_changes(base, final, openings)
        return dict(words=result.words, bytes=result.data_bytes, positions=result.positions,
                    addresses=sorted(result.addresses), entries=result.registrations,
                    productive_destinations=result.productive_destinations)

    low = Edit(2, (Op(0, d21b_region(p, HEAD, (1, 2), (0, 1)), (0x3c800000,)),), recipe)
    high = Edit(2, (Op(0, d21b_region(p, HEAD, (1, 2), (1, 2)), (0x41800000,)),), recipe)
    base = Model(p)
    middle, low_lock, low_charge = transition("first-scale", low, base, 100)
    final, high_lock, high_charge = transition("second-scale", high, middle, 100, prior=(low_lock,))
    pad_op = Op(1, d21b_region(p, EMBED, (1, 2), (0, 64)), (0x3f800000,), rank=1, right=(0x3f800000,)*64)
    padded = replace(high, operations=high.operations + (pad_op,))
    padded_final, pad_lock, pad_charge = transition("padded", padded, middle, 100, prior=(low_lock,))
    scaled = ((1, low, low_lock), (1, high, high_lock))
    padded_openings = ((1, low, low_lock), (1, padded, pad_lock))
    dormant = Edit(2, (
        Op(0, d21b_region(new, router, (6, 7), (100, 101), slot=255), (0x3f800000,)),
        Op(0, d21b_region(new, "layers.16.input_layernorm.weight", (0, 1)), (0x3f800000,)),
    ), recipe)
    dormant_model, dormant_lock, _ = transition("dormant", dormant, live, 100)
    activate = Edit(0, (), recipe, changes=(Change(ENABLE, 3, 255), Change(CLEAR, 16)))
    active_model, active_lock, _ = transition("activate", activate, dormant_model, 100)
    work = Work(Model(dict(packing_profiles())["320B"]))
    panel, service = sum(work.panel().values()), work.service(32767)
    meta = {
        "selectors": {"shape": 3, "manifest": 5, "scorer": 5, "edits": 5},
        "height101": first, "height117": second, "neutral": landing, "strict": strict,
        "neutral_observation": data_observation(parent, live, ((1, fix, locks),)),
        "neutral_counts": [active_nonzero(m) for m in (parent, live)],
        "first_scale": low_charge, "second_scale": high_charge, "padded": pad_charge,
        "before_second_scale": data_observation(base, middle, scaled[:1]),
        "after_second_scale": data_observation(base, final, scaled),
        "padding_observation": data_observation(base, padded_final, padded_openings),
        "dormant_observation": data_observation(live, dormant_model, ((1, dormant, dormant_lock),)),
        "activation_observation": data_observation(dormant_model, active_model, ((1, activate, active_lock),)),
        "flag_counts": [active_nonzero(m) for m in (live, dormant_model, active_model)],
        "scoring_observation": delivery_score((base, middle, final), (1, 1), loss_lengths=(160,), graded_lengths=(8,)),
        "measurement_fields": {"timing": "elapsed_ns", "memory": "peak_python_bytes"},
        "admission": d21b_admission(files),
        "320B": dict(panel=panel, service=service, forward=2*panel + (1 << 30) + service,
                     full_replace_work=2*panel + (1 << 30)*4894921,
                     full_replace_minimum_exponents={"data": 9, "positions": 8, "registration": 0}),
    }
    files["d21b.index.json"] = (json.dumps(meta, sort_keys=True, indent=2) + "\n").encode()


def build():
    profile = Config(e=8)
    blocks = list(profile.configs)
    blocks[3] = replace(blocks[3], slots=tuple((slot, True) for slot in (0, 1, 2, 3, 4, 5, 256, 288)))
    before = Model.three_unit(profile.reconfigure(blocks))
    net = u32(4) + u32(0)
    source = before.release(net, Z, 0)
    recipe = (V1 + string("format2-vector") + seq([]) + seq([]) + string("none")
              + blob(b"") + Z + u8(0) + string("fz-mr-fixture"))
    files = {"before.manifest.nbe": before.manifest}
    meta = {"scorer": H("scorer", SCORER2).hex(), "before": {"manifest": before.id.hex()}}
    models = [before]
    for height, label, name, change, coord, word in (
        (0, "grow", "grown", Change(GROW, None, 768, 0), 512, 0x3f800000),
        (1, "allocate", "changed", Change(ALLOCATE, 3, 255), 0, 0x3e000000),
    ):
        profile = change.transform(before.profile)
        region = Region(profile.ordinals[NORM], ((coord, coord + 1),))
        edit = Edit(0, (Op(0, region, (word,)),), recipe, change, version=V1)
        payload, declaration = edit.payload(), edit.declaration(height)
        after, charge = Edit.decode(payload).apply(before, height, declaration)
        target = after.release(net, bytes([height + 1]) * 32, height + 1)
        patch, missing = after.patch(before, source, target)
        digest, = missing
        files.update({
            f"{name}.manifest.nbe": after.manifest,
            f"{label}.payload.nbe": payload,
            f"{label}.declaration.nbe": declaration,
            f"{label}.patch.nbe": patch,
            f"{label}.chunk.nbe": V1 + blob(after.chunks[digest]),
        })
        meta[label] = {
            "manifest": after.id.hex(), "patch": H("patch", patch).hex(),
            "payload": H("edit-payload", payload).hex(),
            "declaration": H("edit-declaration", declaration).hex(),
            "missing": digest.hex(), "positions": charge["positions"],
            "raw_bytes": charge["raw_bytes"], "structural_cells": charge["structural_cells"],
        }
        before, source = after, target
        models.append(after)
    first, grown, changed = map(Production, models)
    vector_files = {
        "before.loss.nbe": first.vector([0, 0], 1, (
            Probe(0, 0, "attn.mix", (0, 1)), Probe(0, MODEL_WIDE, "logit", (0,)),
            Probe(0, MODEL_WIDE, "sum", ()), Probe(0, MODEL_WIDE, "nll", ()),
        )),
        "grown.choice.nbe": grown.choice_vector([0], [1, 0, 256], (
            Probe(0, MODEL_WIDE, "hidden", (512,)), Probe(0, MODEL_WIDE, "mass", (0,)),
        )),
        "changed.loss.nbe": changed.vector([0, 0, 256], 1, (
            Probe(0, 3, "router.id", (6,)), Probe(0, 3, "router.id", (7,)),
            Probe(0, MODEL_WIDE, "logit", (0,)), Probe(1, MODEL_WIDE, "nll", ()),
        )),
        "changed.generation.nbe": changed.generation_vector([0], 2, Z),
    }
    files.update(vector_files)
    meta["vectors"] = {name: H("score-vector", wire).hex() for name, wire in vector_files.items()}
    files["index.json"] = (json.dumps(meta, sort_keys=True, indent=2) + "\n").encode()
    d21(files, models[0], net, recipe)
    d21b(files, models[0], net, recipe)
    return files


if __name__ == "__main__":
    for name, raw in build().items():
        Path(__file__).with_name(name).write_bytes(raw)
