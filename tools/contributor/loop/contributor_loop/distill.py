"""Teacher data by category: prompts and checked answers from the teacher model.

  loop.py distill --config STEER.json --categories CATEGORIES.json --out TEACHER_DIR
                  [--only ID ...] [--until TIME] [--records N]

The person writes CATEGORIES.json. For each category the teacher model
first writes a batch of new prompts for one of the category's topics (a
JSON list), then answers each prompt in a request of its own. Every answer
is checked before it is kept:

  conversation  the answer continues the opening as a JSON list of turns
                that alternate between the assistant and the user and end
                with the assistant;
  rust          the answer holds one ```rust block with #[test] functions
                and an assertion outside comments and strings, which the
                configured rustc type-checks (`--test --emit=metadata`:
                compiled, never run) in a folder inside TEACHER_DIR, without
                file or environment reads at compile time;
  math          each prompt comes with its final answer, kept as written,
                and the worked solution must end with a line "Final answer:
                X" that equals it (as a number, fraction or mixed number
                where both are numbers; an exponent or index is kept);
  none          any nonempty answer.

Prompts and texts are deduplicated within the shard and against earlier
shards in TEACHER_DIR, of every category: the same normalized text, or a
prompt whose word shingles mostly match an earlier one, is dropped. A
prompt or an answer that is not valid Unicode text is dropped too. Every size is bounded:
records per shard, characters per record, bytes per shard and model
requests per shard (all of a plan's teacher shards and its steering share
the recipe's limit of 256 request IDs).

All requests go through the local node (`nacre agent teacher`), which
reads the person's models.json, holds the key and counts each model's
requests in flight across every caller. A shard comes from one teacher
model, the first one models.json lists with the teacher role (and that the
categories file allows). A refusal for capacity waits with backoff and asks
again with the same request, so the node reuses its idempotency key; each
wait is logged, and max_wait_seconds bounds one wait without an answer in
between. Since every category asks the same model, a wait that passes it
ends the run, with its reason. A request whose outcome the node left open
is asked again only as the same request of its run and is never sent again
as a new one. Every request that may have reached the model counts toward
max_requests, and the end time is checked right before each one, also
after a wait for steering.

Each category run writes one shard <TEACHER_DIR>/<source id>/ with
data.jsonl ({"text", "model", "request_ids", "category", "prompt"} per
line) and provenance.json ({"teacher": [{"model", "request_ids"}],
"records", "category", "license", "license_note", "generator", ...}), and
enters it in the registry as pending for the person's decision. A shard the
registry could not take then (another writer held it) is entered at the
start of the next run.
"""

import datetime
import decimal
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from fractions import Fraction

from . import chat, plan as plans, sources as registry, steer, store

VERSION = 1
CHECKS = ("conversation", "rust", "math", "none")
FILE_FIELDS = {"version", "source_prefix", "license", "license_note", "models", "max_requests",
               "request_seconds", "pause_seconds", "max_wait_seconds", "yield_to", "rustc", "categories"}
CATEGORY_FIELDS = {"id", "check", "records", "batch", "topics", "reasoning_effort", "max_tokens", "prompts",
                   "answer", "max_record_chars"}
TEMPLATE_FIELDS = {"system", "user"}
CATEGORY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
PREFIX = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
LICENSE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$")
# Leave room in the recipe's 256 request IDs for the steering requests.
MAX_REQUESTS = plans.MAX_REQUEST_IDS - 6
MAX_RECORDS = 1000
MAX_BATCH = 20
MAX_TOPICS = 500
MAX_TEMPLATE = 16 << 10
MAX_NOTE = 2000
MAX_RECORD_CHARS = 100000
MAX_SHARD_BYTES = 8 << 20
MAX_FILE_BYTES = 1 << 20
MAX_TURNS = 9
MAX_AVOID = 12
SHINGLE_WORDS = 4
NEAR_DUPLICATE = 0.7
MAX_KNOWN_PROMPTS = 20000
RUST_SECONDS = 60
PLACEHOLDERS = {"prompts": ("{count}", "{topic}", "{avoid}"), "answer": ("{prompt}",)}
# Compile-time reads of files or the environment, and modules from files.
RUST_REFUSED = re.compile(r"\b(?:include|include_str|include_bytes|env|option_env)\s*!|#\s*!?\s*\[\s*path\b|"
                          r"\bextern\s+crate\b|^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*;", re.M)
RUST_BLOCK = re.compile(r"```rust[^\n]*\n(.*?)```", re.S)
RUST_RAW = re.compile(r'b?r(#*)"')
RUST_CHAR = re.compile(r"'(?:\\.|[^\\'\n])'")
FINAL = re.compile(r"^\s*\**\s*final answer\s*\**\s*[:=]\s*(.+?)\s*$", re.I | re.M)


class ConfigError(ValueError):
    pass


class Ended(Exception):
    """The category ends here: its records so far are kept."""


class Halted(Ended):
    """Every category ends: a stop, the time limit or a refused configuration."""


# ---- the categories file ---------------------------------------------------

def _positive(value, name, high):
    if type(value) is not int or not 1 <= value <= high:
        raise ConfigError("%s is an integer from 1 to %d" % (name, high))
    return value


def _template(value, name, placeholders):
    if not isinstance(value, dict) or set(value) != TEMPLATE_FIELDS:
        raise ConfigError('%s is {"system": text, "user": text}' % name)
    for field in TEMPLATE_FIELDS:
        text = value[field]
        if not isinstance(text, str) or not text.strip() or len(text.encode()) > MAX_TEMPLATE:
            raise ConfigError("%s.%s is text of 1 to %d bytes" % (name, field, MAX_TEMPLATE))
    for placeholder in placeholders:
        if placeholder not in value["user"]:
            raise ConfigError("%s.user needs the placeholder %s" % (name, placeholder))
    return {field: value[field].strip() for field in TEMPLATE_FIELDS}


def _per_step(value, name, check, default):
    """A value for both steps ("prompts", "answer"), or one for each."""
    if value is None:
        return {"prompts": default, "answer": default}
    if isinstance(value, dict):
        if set(value) - {"prompts", "answer"}:
            raise ConfigError("%s names only prompts and answer" % name)
        return {step: check(value.get(step, default)) if value.get(step, default) is not None else None
                for step in ("prompts", "answer")}
    value = check(value)
    return {"prompts": value, "answer": value}


def _effort(value):
    if not chat.effort_ok(value):
        raise ConfigError("reasoning_effort is one word of 1 to 32 letters, digits, - or _")
    return value


def _tokens(value):
    return _positive(value, "max_tokens", 262144)


def load_categories(path):
    with open(path, "rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError("the categories file is larger than %d bytes" % MAX_FILE_BYTES)
    try:
        value = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise ConfigError("the categories file is not UTF-8 JSON") from None
    config = check_categories(value)
    config["digest"] = hashlib.sha256(raw).hexdigest()
    return config


def check_categories(value):
    if not isinstance(value, dict) or set(value) - FILE_FIELDS:
        raise ConfigError("unknown categories field(s): %s" % ", ".join(sorted(set(value) - FILE_FIELDS))
                          if isinstance(value, dict) else "the categories file is one JSON object")
    if value.get("version") != VERSION:
        raise ConfigError("version is %d" % VERSION)
    prefix = value.get("source_prefix", "teacher")
    if not isinstance(prefix, str) or not PREFIX.fullmatch(prefix):
        raise ConfigError("source_prefix is 1 to 40 lowercase letters, digits or -")
    license_id = value.get("license", "teacher-output")
    if not isinstance(license_id, str) or not LICENSE.fullmatch(license_id):
        raise ConfigError("license is a license identifier")
    note = value.get("license_note", "")
    if not isinstance(note, str) or len(note) > MAX_NOTE:
        raise ConfigError("license_note is text of at most %d characters" % MAX_NOTE)
    models = value.get("models")
    if models is not None and (not isinstance(models, list) or not models
                               or not all(plans.model_id_ok(m) for m in models)):
        raise ConfigError("models lists the teacher model IDs this file allows")
    config = {
        "prefix": prefix, "license": license_id, "license_note": note, "models": models,
        "max_requests": _positive(value.get("max_requests", 80), "max_requests", MAX_REQUESTS),
        "request_seconds": _positive(value.get("request_seconds", 600), "request_seconds", 3600),
        "max_wait_seconds": _positive(value.get("max_wait_seconds", 1800), "max_wait_seconds", 86400),
        "rustc": value.get("rustc"),
        "yield_to": value.get("yield_to"),
    }
    pause = value.get("pause_seconds", 0)
    if isinstance(pause, bool) or not isinstance(pause, (int, float)) or not 0 <= pause <= 3600:
        raise ConfigError("pause_seconds is a number from 0 to 3600")
    config["pause_seconds"] = float(pause)
    if config["yield_to"] is not None and not (isinstance(config["yield_to"], str)
                                               and os.path.isabs(config["yield_to"])):
        raise ConfigError("yield_to is the absolute path of a directory of steering requests")
    rustc = config["rustc"]
    if rustc is not None and (not isinstance(rustc, list) or not rustc
                              or not all(isinstance(part, str) and part for part in rustc)):
        raise ConfigError("rustc is the command list of the Rust compiler, with any extra flags")
    categories = value.get("categories")
    if not isinstance(categories, list) or not 1 <= len(categories) <= 16:
        raise ConfigError("categories lists 1 to 16 categories")
    seen, clean = set(), []
    for index, entry in enumerate(categories):
        at = "categories[%d]" % index
        if not isinstance(entry, dict) or set(entry) - CATEGORY_FIELDS:
            raise ConfigError("%s has unknown fields" % at)
        ident = entry.get("id")
        if not isinstance(ident, str) or not CATEGORY_ID.fullmatch(ident) or ident in seen:
            raise ConfigError("%s.id is a new name of 1 to 24 lowercase letters, digits or -" % at)
        seen.add(ident)
        check = entry.get("check")
        if check not in CHECKS:
            raise ConfigError("%s.check is one of %s" % (at, ", ".join(CHECKS)))
        if check == "rust" and rustc is None:
            raise ConfigError("%s checks Rust: rustc names the compiler command" % at)
        topics = entry.get("topics")
        if (not isinstance(topics, list) or not 1 <= len(topics) <= MAX_TOPICS
                or not all(isinstance(t, str) and 0 < len(t.strip()) <= 300 for t in topics)):
            raise ConfigError("%s.topics lists 1 to %d topics of at most 300 characters" % (at, MAX_TOPICS))
        clean.append({
            "id": ident, "check": check, "topics": [t.strip() for t in topics],
            "records": _positive(entry.get("records", 40), at + ".records", MAX_RECORDS),
            "batch": _positive(entry.get("batch", 6), at + ".batch", MAX_BATCH),
            "max_record_chars": _positive(entry.get("max_record_chars", 24000), at + ".max_record_chars",
                                          MAX_RECORD_CHARS),
            "reasoning_effort": _per_step(entry.get("reasoning_effort"), at + ".reasoning_effort", _effort, None),
            "max_tokens": _per_step(entry.get("max_tokens"), at + ".max_tokens", _tokens, 4096),
            "prompts": _template(entry.get("prompts"), at + ".prompts", PLACEHOLDERS["prompts"]),
            "answer": _template(entry.get("answer"), at + ".answer", PLACEHOLDERS["answer"]),
        })
    config["categories"] = clean
    return config


# ---- text helpers ----------------------------------------------------------

def normalized(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"\s+", " ", text).strip()


def key(text):
    return hashlib.blake2b(normalized(text).encode("utf-8", "surrogatepass"), digest_size=16).hexdigest()


def valid_text(text):
    """True when TEXT is Unicode text that UTF-8 can hold: no lone surrogate."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def shingles(text):
    words = re.findall(r"\w+", normalized(text))
    if len(words) < SHINGLE_WORDS:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + SHINGLE_WORDS]) for i in range(len(words) - SHINGLE_WORDS + 1)}


def similar(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def extract_list(text):
    """The first JSON list in TEXT (code fences allowed), or the list of a
    {"items": [...]} object."""
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    # Decimals are kept exact, so an answer is never rounded to a float.
    decoder = json.JSONDecoder(parse_float=decimal.Decimal)
    for index, char in enumerate(text):
        if char not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(text, index)
        except ValueError:
            continue
        if isinstance(value, dict) and isinstance(value.get("items"), list):
            value = value["items"]
        if isinstance(value, list):
            return value
    raise ValueError("no JSON list in the reply")


def fill(template, values):
    """TEMPLATE with each {name} placeholder replaced; other braces stay."""
    for name, value in values.items():
        template = template.replace("{%s}" % name, value)
    return template


# ---- checks ----------------------------------------------------------------

class Rejected(ValueError):
    """The answer does not pass the category's check; REASON is one short word."""

    def __init__(self, reason, detail=""):
        super().__init__(detail or reason)
        self.reason = reason


def check_items(items, check, limit):
    """The usable prompt items of a prompt batch."""
    out = []
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        prompt = item.get("prompt")
        if not isinstance(prompt, str) or not 8 <= len(prompt.strip()) <= 4000 or not valid_text(prompt):
            continue
        clean = {"prompt": prompt.strip()}
        if check == "math":
            answer = item.get("answer")
            if isinstance(answer, (int, decimal.Decimal)) and not isinstance(answer, bool):
                answer = str(answer)
            if not isinstance(answer, str) or not 0 < len(answer.strip()) <= 200 or not valid_text(answer):
                continue
            clean["answer"] = answer.strip()
        out.append(clean)
    return out


def conversation(prompt, content, limit):
    """The text of a checked conversation: the opening and the turns that follow."""
    try:
        turns = extract_list(content)
    except ValueError:
        raise Rejected("format", "the reply is not a JSON list of turns") from None
    if not 1 <= len(turns) <= MAX_TURNS or len(turns) % 2 == 0:
        raise Rejected("format", "the turns must alternate from the assistant and end with the assistant")
    lines = ["User: %s" % prompt]
    seen = {key(prompt)}
    for index, turn in enumerate(turns):
        expected = "assistant" if index % 2 == 0 else "user"
        if not isinstance(turn, dict) or set(turn) != {"role", "content"} or turn["role"] != expected:
            raise Rejected("format", "turn %d must be {\"role\": \"%s\", \"content\": text}" % (index, expected))
        text = turn["content"]
        if not isinstance(text, str) or not text.strip():
            raise Rejected("format", "turn %d is empty" % index)
        if key(text) in seen:
            raise Rejected("repeat", "turn %d repeats an earlier turn" % index)
        seen.add(key(text))
        lines.append("%s: %s" % ("Assistant" if expected == "assistant" else "User", text.strip()))
    text = "\n\n".join(lines)
    if len(text) > limit:
        raise Rejected("size")
    return text


def rust_source(code):
    """CODE with its comments removed and the contents of its string and
    character literals blanked, so text checks see only the code itself."""
    out, index, length = [], 0, len(code)
    while index < length:
        char = code[index]
        if code.startswith("//", index):
            end = code.find("\n", index)
            index = length if end < 0 else end
        elif code.startswith("/*", index):
            depth, index = 1, index + 2
            while index < length and depth:
                if code.startswith("/*", index):
                    depth, index = depth + 1, index + 2
                elif code.startswith("*/", index):
                    depth, index = depth - 1, index + 2
                else:
                    index += 1
            out.append(" ")
        elif char in "br" and RUST_RAW.match(code, index):
            hashes = RUST_RAW.match(code, index)
            end = code.find('"' + hashes.group(1), hashes.end())
            index = length if end < 0 else end + 1 + len(hashes.group(1))
            out.append('""')
        elif char == '"' or code.startswith('b"', index):
            index += 2 if char == "b" else 1
            while index < length and code[index] != '"':
                index += 2 if code[index] == "\\" else 1
            index += 1
            out.append('""')
        elif char == "'" and RUST_CHAR.match(code, index):
            index = RUST_CHAR.match(code, index).end()
            out.append("' '")
        else:
            out.append(char)
            index += 1
    return "".join(out)


def rust_code(content):
    blocks = RUST_BLOCK.findall(content)
    if len(blocks) != 1:
        raise Rejected("format", "the answer needs exactly one ```rust block")
    code = blocks[0]
    source = rust_source(code)
    if (not re.search(r"#\s*\[\s*test\s*\](?:\s*#\s*\[[^\]]*\])*\s*(?:pub\s+)?(?:async\s+)?fn\s", source)
            or not re.search(r"\b(?:debug_)?assert(?:_eq|_ne)?\s*!", source)):
        raise Rejected("tests", "the code has no #[test] function with an assertion")
    if RUST_REFUSED.search(code):
        raise Rejected("refused", "the code reads files or the environment at compile time")
    return code


def rust_ready(rustc):
    """True when the configured compiler command starts and names itself."""
    try:
        done = subprocess.run(list(rustc) + ["--version"], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=RUST_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.startswith(b"rustc ")


RUST_CHECK = ".rust-check-"


def rust_compiles(code, rustc, seconds=RUST_SECONDS, inside=None):
    """True when RUSTC type-checks CODE with its tests. Nothing is run, and
    neither the code nor the compiler's messages are kept. The check runs in
    a folder of its own inside INSIDE (the output folder), where an earlier
    run's leftover is removed when the next run starts."""
    directory = tempfile.mkdtemp(prefix=RUST_CHECK, dir=inside)
    try:
        path = os.path.join(directory, "lib.rs")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(code)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN")
               if k in os.environ}
        env["TMPDIR"] = directory
        command = list(rustc) + ["--edition", "2021", "--crate-type", "lib", "--test", "--emit=metadata",
                                 "--crate-name", "teacher_check", "-o", os.path.join(directory, "check.rmeta"),
                                 path]
        try:
            done = subprocess.run(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=seconds)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return done.returncode == 0
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def number(text):
    """TEXT as an exact number, or None: an integer, a decimal, a/b, a mixed
    number such as 1 1/2, or \\frac{a}{b}."""
    text = text.strip().replace(",", "")
    mixed = re.fullmatch(r"([-+]?)(\d+)\s+(\d+)/(\d+)", text)
    if mixed:
        sign, whole, top, bottom = mixed.groups()
        if int(bottom) == 0:
            return None
        value = int(whole) + Fraction(int(top), int(bottom))
        return -value if sign == "-" else value
    text = text.replace(" ", "")
    match = re.fullmatch(r"\\d?frac\{(-?\d+)\}\{(-?\d+)\}", text)
    if match:
        text = "%s/%s" % match.groups()
    match = re.fullmatch(r"(-?)\\d?frac\{(\d+)\}\{(\d+)\}", text)
    if match:
        text = "%s%s/%s" % match.groups()
    if not re.fullmatch(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:/[-+]?\d+)?", text):
        return None
    try:
        return Fraction(text)
    except (ValueError, ZeroDivisionError):
        return None


def answer_text(text):
    text = text.strip()
    for _ in range(3):
        match = re.fullmatch(r"\\boxed\{(.*)\}|\$+(.*?)\$+|\\\((.*)\\\)|\*\*(.*)\*\*", text, re.S)
        if not match:
            break
        text = next(group for group in match.groups() if group is not None).strip()
    text = text.rstrip(".").strip()
    # A single assignment such as "x = 3" names the value.
    return re.sub(r"^[A-Za-z]\s*=\s*", "", text)


def answer_form(text):
    """TEXT for comparison: normalized, with a run of superscripts or
    subscripts kept as ^n or _n, so an exponent never becomes a digit."""
    out, mark = [], None
    for char in text:
        form = unicodedata.decomposition(char)
        kind = "^" if form.startswith("<super>") else "_" if form.startswith("<sub>") else None
        if kind is not None and kind != mark:
            out.append(kind)
        out.append(unicodedata.normalize("NFKC", char) if kind else char)
        mark = kind
    return re.sub(r"\s+", "", normalized("".join(out)))


def same_answer(given, expected):
    given, expected = answer_text(given), answer_text(expected)
    a, b = number(given), number(expected)
    if a is not None and b is not None:
        return a == b
    return answer_form(given) == answer_form(expected)


def math_solution(content, expected, limit):
    lines = [line for line in content.strip().splitlines() if line.strip()]
    finals = FINAL.findall(lines[-1]) if lines else []
    if not finals:
        raise Rejected("format", "the solution does not end with a line \"Final answer: X\"")
    if not same_answer(finals[-1].strip("* "), expected):
        raise Rejected("answer", "the final answer does not match")
    text = content.strip()
    if len(text) > limit:
        raise Rejected("size")
    return text


def record_text(category, item, content, rustc=None, inside=None):
    """The training text of one checked answer, or Rejected."""
    check, limit = category["check"], category["max_record_chars"]
    if not content.strip():
        raise Rejected("format", "the answer is empty")
    if not valid_text(content):
        raise Rejected("format", "the answer is not valid Unicode text")
    if check == "conversation":
        return conversation(item["prompt"], content, limit)
    if check == "rust":
        code = rust_code(content)
        if not rust_compiles(code, rustc, inside=inside):
            raise Rejected("compile", "the code does not compile with its tests")
        text = "Task: %s\n\n%s" % (item["prompt"], content.strip())
    elif check == "math":
        text = "Problem: %s\n\nSolution:\n%s" % (item["prompt"], math_solution(content, item["answer"], limit))
    else:
        text = "%s\n\n%s" % (item["prompt"], content.strip())
    if len(text) > limit:
        raise Rejected("size")
    return text


# ---- earlier shards --------------------------------------------------------

class Known:
    """The prompts and texts of earlier shards of every category, for
    deduplication. A shard whose files cannot be read is skipped."""

    def __init__(self, root, category=None):
        self.keys = set()
        self.prompts = []
        if not os.path.isdir(root):
            return
        for name in sorted(os.listdir(root)):
            try:
                provenance = store.read_json(os.path.join(root, name, "provenance.json"), None)
            except (OSError, ValueError):
                continue
            path = os.path.join(root, name, "data.jsonl")
            if not isinstance(provenance, dict) or not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as handle:
                    for line in handle:
                        try:
                            record = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(record, dict):
                            continue
                        for field in ("text", "prompt"):
                            if isinstance(record.get(field), str):
                                self.keys.add(key(record[field]))
                        if isinstance(record.get("prompt"), str) and len(self.prompts) < MAX_KNOWN_PROMPTS:
                            self.prompts.append(shingles(record["prompt"]))
            except (OSError, UnicodeDecodeError):
                continue

    def fresh(self, prompt):
        if key(prompt) in self.keys:
            return False
        mine = shingles(prompt)
        return not any(similar(mine, other) >= NEAR_DUPLICATE for other in self.prompts)

    def add(self, prompt, text):
        self.keys.update((key(prompt), key(text)))
        self.prompts.append(shingles(prompt))


# ---- requests --------------------------------------------------------------

def steering_waits(directory, now):
    """True while the steering agent holds a request in DIRECTORY: one that
    waits there, or one it is answering (its marker, until the request's
    deadline)."""
    try:
        names = os.listdir(directory)
    except OSError:
        return False
    for name in names:
        if not name.endswith(".json"):
            continue
        if name.startswith("request-"):
            return True
        if name.startswith(steer.ANSWERING):
            try:
                marker = store.read_json(os.path.join(directory, name), None)
            except (OSError, ValueError):
                marker = None
            deadline = marker.get("deadline") if isinstance(marker, dict) else None
            if type(deadline) is int and deadline > now * 1000:
                return True
    return False


def request_key(messages, max_tokens, effort):
    return hashlib.sha256(json.dumps([messages, max_tokens, effort], sort_keys=True).encode()).hexdigest()


class Session:
    """The requests of one shard to one model, as node runs.

    A run holds one model; STEP counts its completed requests. A request
    refused for capacity is asked again unchanged at the same step, so the
    node keeps its idempotency key, and so is a request whose outcome is
    unknown. Every request that may have reached the model counts toward
    max_requests. When a run cannot continue, the next request opens a new
    run; a request given up with its outcome open is never sent again, in
    any run: OPEN holds those requests across the shards of one command.
    A request refused as too large is not asked again either: its reply, if
    any, came after the request reached the model. When two requests in a
    row get the same refusal, the shard ends rather than paying for the
    same refusal again. WAITED is the current wait for a free place, from
    the first capacity refusal to the next answer."""

    def __init__(self, client, model, shard, config, until=None, clock=time.time, sleep=time.sleep,
                 log=None, rng=None, open_requests=None):
        self.client = client
        self.model = model
        self.shard = shard
        self.config = config
        self.until = until
        self.clock = clock
        self.sleep = sleep
        self.log = log or (lambda text: print(text, file=sys.stderr))
        self.rng = rng or random.Random()
        self.index = 0
        self.step = 0
        self.requests = 0
        self.waited = 0.0
        self.failures = 0
        self.refused = None
        self.broken_runs = 0
        self.open = open_requests if open_requests is not None else set()

    def run(self):
        return chat.run_id("teacher", "%s.%d" % (self.shard, self.index), self.model)

    def new_run(self):
        self.index += 1
        self.step = 0
        self.broken_runs += 1
        if self.broken_runs >= 3:
            raise Ended("three node runs of this shard could not continue")

    def stop_reason(self):
        reason = getattr(self.client, "stop_reason", None)
        return reason() if reason else "the STOP file is present"

    def check_time(self):
        if self.client.stopped():
            raise Halted(self.stop_reason())
        if self.until is not None and self.clock() + self.config["request_seconds"] > self.until:
            raise Halted("no request can finish before the end time")

    def yield_to_steering(self):
        directory = self.config.get("yield_to")
        while directory and steering_waits(directory, self.clock()):
            # Bounded by the end time and the STOP file, not by max_wait_seconds.
            self.check_time()
            self.sleep(5.0)

    def wait(self, seconds, why):
        self.waited += seconds
        if self.waited > self.config["max_wait_seconds"]:
            raise Ended("waited longer than max_wait_seconds (%s)" % why)
        self.sleep(seconds)

    def wait_for_place(self, busy, refusal):
        """Wait before asking again after the BUSY-th capacity refusal in a
        row. The wait counts from the first refusal to the next answer."""
        base = min(120.0, 5.0 * (1 << min(busy, 5)))
        seconds = base + self.rng.uniform(0, base / 2)
        if busy == 0:
            self.log("the node has no free place for %s now (%s); the same request is asked again with backoff, "
                     "for up to max_wait_seconds (%d s) without an answer" % (
                         self.model, refusal, self.config["max_wait_seconds"]))
        if self.waited + seconds > self.config["max_wait_seconds"]:
            raise Halted("the node had no free place for %s for %d s, longer than max_wait_seconds (%d s); every "
                         "category asks this model, so the run ends here; the node said: %s" % (
                             self.model, round(self.waited), self.config["max_wait_seconds"], refusal))
        self.waited += seconds
        self.sleep(seconds)

    def ask(self, messages, max_tokens, effort):
        """The reply to MESSAGES, or None when this request is given up."""
        ident = request_key(messages, max_tokens, effort)
        if ident in self.open:
            self.log("an identical teacher request is still open at the node; it is not sent as a new one")
            return None
        busy = 0
        retried = False
        while True:
            if self.requests >= self.config["max_requests"]:
                raise Ended("the shard reached max_requests")
            self.check_time()
            self.yield_to_steering()
            # Waiting for steering may have used up the time left.
            self.check_time()
            options = {"max_tokens": max_tokens}
            if effort is not None:
                options["reasoning_effort"] = effort
            try:
                reply = self.client.complete("teacher", self.model, self.run(), self.step, messages, **options)
            except chat.Stopped:
                raise Halted(self.stop_reason()) from None
            except chat.Unsendable as error:
                self.log("teacher request not sent: %s" % error)
                return None
            except chat.Invalid:
                # The node completed the step, but its request ID cannot be kept.
                self.step += 1
                self.requests += 1
                return None
            except chat.AccessError as error:
                if chat.capacity(error):
                    self.wait_for_place(busy, str(error)[:300])
                    busy += 1
                    continue
                if chat.policy(error):
                    if self.step == 0 and self.index == 0 and self.requests == 0:
                        raise Halted("the node refused the first teacher job: %s" % str(error)[:300]) from None
                    self.log("teacher run %d cannot continue at step %d; a new run follows" % (self.index,
                                                                                              self.step))
                    if retried:
                        self.open.add(ident)
                    self.new_run()
                    return None
                # It may have reached the model, so it counts as a request.
                self.requests += 1
                self.failures += 1
                refusal = str(error)[:300]
                large = chat.too_large(error)
                if large:
                    self.log("teacher request refused as too large: %s; it may have reached the model, so it "
                             "counts as a request, and it is not asked again" % refusal)
                else:
                    self.log("teacher request failed: %s" % refusal)
                # A request asked again repeats its own refusal; a new request
                # with the same refusal as the one before it ends the shard.
                repeated = not retried and refusal == self.refused
                self.refused = refusal
                if repeated or self.failures >= 3:
                    self.open.add(ident)
                    raise Ended("two requests in a row were refused the same way: %s" % refusal if repeated
                                else "three requests failed") from None
                if retried or large:
                    # Its outcome is open, or it is too large: never asked
                    # again as a new request. Its step may be recorded, so
                    # the next request opens a new run.
                    self.open.add(ident)
                    self.new_run()
                    return None
                retried = True
                self.wait(5.0 * self.failures, "a failed request")
                continue
            self.step += 1
            self.requests += 1
            self.failures = 0
            self.refused = None
            if busy:
                self.log("the teacher model answered after a wait of %d s for a free place" % round(self.waited))
            self.waited = 0.0
            if self.config["pause_seconds"]:
                self.sleep(self.config["pause_seconds"])
            return reply


# ---- one category ----------------------------------------------------------

def avoid_list(prompts):
    if not prompts:
        return "(none yet)"
    return "\n".join("- %s" % p[:160].replace("\n", " ") for p in prompts[-MAX_AVOID:])


def make_shard(session, category, config, known, records_wanted, rng, log):
    """The records of one category, as many as the bounds allow.

    An Ended or Halted raised on the way carries the records so far as
    its `records` and `rejected`."""
    records, rejected = [], {}
    try:
        fill_shard(session, category, config, known, records_wanted, rng, log, records, rejected)
    except Ended as error:
        error.records, error.rejected = records, rejected
        raise
    return records, rejected


def fill_shard(session, category, config, known, records_wanted, rng, log, records, rejected):
    accepted, tried = [], set()
    total_bytes = 0
    topics = list(category["topics"])
    offset = rng.randrange(len(topics))
    batch_number = 0
    prompt_template, answer_template = category["prompts"], category["answer"]

    def reject(reason):
        rejected[reason] = rejected.get(reason, 0) + 1

    stale = 0
    while len(records) < records_wanted:
        if stale >= 3:
            raise Ended("three prompt batches in a row added no record")
        stale += 1
        topic = topics[(offset + batch_number) % len(topics)]
        batch_number += 1
        count = min(category["batch"], records_wanted - len(records))
        messages = [{"role": "system", "content": prompt_template["system"]},
                    {"role": "user", "content": fill(prompt_template["user"], {
                        "count": str(count), "topic": topic, "avoid": avoid_list(accepted)})}]
        reply = session.ask(messages, category["max_tokens"]["prompts"], category["reasoning_effort"]["prompts"])
        if reply is None:
            continue
        try:
            # Usable prompts beyond the count asked for are kept too, up to a batch.
            items = check_items(extract_list(reply["content"]), category["check"], category["batch"])
        except ValueError:
            items = []
        if not items:
            reject("prompts")
            continue
        for item in items:
            if len(records) >= records_wanted:
                break
            if key(item["prompt"]) in tried or not known.fresh(item["prompt"]):
                reject("duplicate")
                continue
            tried.add(key(item["prompt"]))
            answer = [{"role": "system", "content": answer_template["system"]},
                      {"role": "user", "content": fill(answer_template["user"], {"prompt": item["prompt"]})}]
            solved = session.ask(answer, category["max_tokens"]["answer"], category["reasoning_effort"]["answer"])
            if solved is None:
                continue
            try:
                text = record_text(category, item, solved["content"], config.get("rustc"), config.get("check_dir"))
            except Rejected as error:
                reject(error.reason)
                continue
            if key(text) in known.keys:
                reject("duplicate")
                continue
            record = {"text": text, "model": session.model, "category": category["id"],
                      "prompt": item["prompt"], "request_ids": [reply["request_id"], solved["request_id"]]}
            if "answer" in item:
                record["answer"] = item["answer"]
            size = len((json.dumps(record, sort_keys=True) + "\n").encode())
            if total_bytes + size > MAX_SHARD_BYTES:
                log("the shard reached %d bytes" % MAX_SHARD_BYTES)
                return
            total_bytes += size
            known.add(item["prompt"], text)
            accepted.append(item["prompt"])
            records.append(record)
            stale = 0


def shard_id(prefix, category, now):
    stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y%m%dt%H%M%S")
    return "%s-%s-%s" % (prefix, category, stamp)


def write_shard(out, ident, model, category, config, records, rejected, contributor, now):
    shard = os.path.join(out, ident)
    os.makedirs(shard, mode=0o700)
    request_ids = list(dict.fromkeys(i for record in records for i in record["request_ids"]))
    store.write_atomic(os.path.join(shard, "data.jsonl"),
                       "".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
    store.write_json(os.path.join(shard, "provenance.json"), {
        "teacher": [{"model": model, "request_ids": request_ids}], "records": len(records),
        "category": category["id"], "check": category["check"], "license": config["license"],
        "license_note": config["license_note"], "rejected": rejected,
        "created": datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": {"kind": "distill", "version": VERSION, "categories_sha256": config.get("digest"),
                      "prompts_sha256": hashlib.sha256(json.dumps(category["prompts"], sort_keys=True)
                                                       .encode()).hexdigest(),
                      "answer_sha256": hashlib.sha256(json.dumps(category["answer"], sort_keys=True)
                                                      .encode()).hexdigest()},
    })
    try:
        added = registry.add_pending(contributor, [pending_entry(shard, ident, model, category["id"],
                                                                 category["check"], config["license"])])
    except registry.LockBusy:
        # The shard is complete; the next run enters it before anything else.
        added = []
    return {"shard": shard, "source": ident, "category": category["id"], "records": len(records),
            "requests": len(request_ids), "rejected": rejected, "pending": added}


def pending_entry(shard, ident, model, category, check, license_id):
    return {
        "id": ident, "name": "Teacher text %s (%s)" % (ident, category), "url": "local:%s" % ident,
        "revision": None, "license": license_id, "license_evidence_url": None,
        "size_bytes": os.path.getsize(os.path.join(shard, "data.jsonl")), "origin": "added-by-human",
        "provenance_note": "Generated by %s (%s, checked: %s); request IDs in provenance.json." % (
            model, category, check),
    }


def enter_finished(out, contributor, log):
    """Enter as pending every finished shard in OUT the registry does not
    have yet: one whose registration found the registry busy."""
    known = {e["id"] for e in registry.load(contributor)}
    entries = []
    for name in sorted(os.listdir(out)):
        shard = os.path.join(out, name)
        if name in known or not registry.SOURCE_ID.fullmatch(name) or not os.path.isfile(
                os.path.join(shard, "data.jsonl")):
            continue
        try:
            provenance = store.read_json(os.path.join(shard, "provenance.json"), None)
        except (OSError, ValueError):
            continue
        teacher = provenance.get("teacher") if isinstance(provenance, dict) else None
        generator = provenance.get("generator") if isinstance(provenance, dict) else None
        if (not isinstance(generator, dict) or generator.get("kind") != "distill" or not isinstance(teacher, list)
                or len(teacher) != 1 or not isinstance(teacher[0], dict)
                or not plans.model_id_ok(teacher[0].get("model"))
                or not all(isinstance(provenance.get(k), str) for k in ("category", "check", "license"))):
            continue
        entries.append(pending_entry(shard, name, teacher[0]["model"], provenance["category"],
                                     provenance["check"], provenance["license"]))
    if entries:
        try:
            added = registry.add_pending(contributor, entries)
        except registry.LockBusy:
            log("the registry is busy; %d finished shard(s) wait to be entered" % len(entries))
            return
        if added:
            log("entered finished shard(s) as pending: %s" % ", ".join(added))


def teacher_model(selection, config):
    allowed = [m for m in selection.teachers if config["models"] is None or m in config["models"]]
    return allowed[0] if allowed else None


def run(client, contributor, config, out, only=None, until=None, records=None, clock=time.time,
        sleep=time.sleep, log=None, rng=None, ended=None):
    """Every selected category once. Returns the shard summaries; ENDED, a
    list, receives the reason when the run ends before its last category."""
    log = log or (lambda text: print(text, file=sys.stderr))
    rng = rng or random.Random()
    if client.stopped():
        reason = getattr(client, "stop_reason", None)
        raise Halted("%s; no teacher request is sent" % (reason() if reason else "the STOP file is present"))
    try:
        selection = client.selection()
    except chat.AccessError as error:
        raise Halted("the node refused the model list (%s); no teacher request is sent" % error) from None
    if not selection.configured:
        raise Halted("there is no models.json: the built-in model client is off; no teacher request is sent")
    model = teacher_model(selection, config)
    if model is None:
        raise Halted("models.json lists no teacher model that the categories file allows; nothing is sent")
    os.makedirs(out, mode=0o700, exist_ok=True)
    for name in os.listdir(out):
        if name.startswith(RUST_CHECK):
            # A check folder left by a run that was ended during a compile.
            shutil.rmtree(os.path.join(out, name), ignore_errors=True)
    enter_finished(out, contributor, log)
    config = dict(config, check_dir=out)
    summaries = []
    open_requests = set()
    for category in config["categories"]:
        if only and category["id"] not in only:
            continue
        if category["check"] == "rust" and not rust_ready(config["rustc"]):
            log("%s is skipped: the Rust compiler %s does not start" % (category["id"], config["rustc"][0]))
            continue
        now = clock()
        ident = shard_id(config["prefix"], category["id"], now)
        if os.path.exists(os.path.join(out, ident)) or any(
                e["id"] == ident for e in registry.load(contributor)):
            raise Halted("source ID %s already exists" % ident)
        session = Session(client, model, ident, config, until=until, clock=clock, sleep=sleep, log=log, rng=rng,
                          open_requests=open_requests)
        wanted = min(records or category["records"], category["records"])
        known = Known(out)
        halted = None
        try:
            got, rejected = make_shard(session, category, config, known, wanted, rng, log)
        except Halted as error:
            halted = error
            got, rejected = session_records(error)
        except Ended as error:
            log("%s ends: %s" % (category["id"], error))
            got, rejected = session_records(error)
        if got:
            summaries.append(write_shard(out, ident, model, category, config, got, rejected, contributor, now))
        if halted is not None:
            log("distill ends: %s" % halted)
            if ended is not None:
                ended.append(str(halted))
            break
    return summaries


def session_records(error):
    return getattr(error, "records", []), getattr(error, "rejected", {})
