#!/usr/bin/env python3
"""Independent tokenizer 0 parity fixture for chapter 01, Tokenizer, chat and tool calls.

Run it with a Python environment that has Transformers. This renders the committed
disposable golden cases using the original pinned Jinja template through Transformers
apply_chat_template. It writes the actual rendered bytes and token IDs, even if a
manually specified expectation differs.
"""

import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
PINS = (
    ("tokenizer.json", 20217442, "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d"),
    ("tokenizer_config.json", 761, "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc"),
    ("chat_template.jinja", 10950, "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5"),
)
TOKENIZER_ID = "f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd"  # gitleaks:allow (public tokenizer 0 ID from spec 01)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def ordered(value):
    if isinstance(value, dict):
        return {key: ordered(value[key]) for key in sorted(value, key=lambda k: k.encode("utf-8"))}
    if isinstance(value, list):
        return [ordered(item) for item in value]
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tokenizer-dir", type=Path, default=ROOT / ".local/inputs/tokenizer")
    parser.add_argument("--output", type=Path, default=ROOT / ".local/tokenizer-oracle.json")
    args = parser.parse_args()

    for name, length, digest in PINS:
        raw = (args.tokenizer_dir / name).read_bytes()
        if len(raw) != length or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"Tokenizer artifact pin mismatch: {name}")
    template = (args.tokenizer_dir / "chat_template.jinja").read_bytes().decode("utf-8", errors="strict")

    import jinja2
    import tokenizers
    import transformers
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.tokenizer_dir, local_files_only=True)
    golden = json.loads(Path(__file__).with_name("golden.json").read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    rows = []
    for case in golden:
        if "text" in case:
            rendered = case["text"]
        else:
            # Use a batch containing the one conversation, including the empty
            # conversation, to avoid ambiguity in Transformers' batch detection.
            rendered = tokenizer.apply_chat_template(
                [ordered(case["messages"])],
                tools=ordered(case["tools"]),
                chat_template=template,
                tokenize=False,
                add_generation_prompt=case["add_generation_prompt"],
                reasoning_effort="max",
                clear_thinking=False,
            )[0]
        ids = tokenizer.encode(rendered, add_special_tokens=False, truncation=False, padding=False)
        rows.append({"name": case["name"], "rendered": rendered, "ids": ids})
        if rendered != case["rendered"]:
            print(f"manual render expectation differs: {case['name']}")

    output = {
        "tokenizer_id": TOKENIZER_ID,
        "transformers": transformers.__version__,
        "tokenizers": tokenizers.__version__,
        "jinja2": jinja2.__version__,
        "cases": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(rows)} tokenizer cases to {args.output}")


if __name__ == "__main__":
    main()
