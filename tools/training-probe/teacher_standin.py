#!/usr/bin/env python3
"""A deterministic stand-in teacher endpoint on loopback for the rehearsal.

  teacher_standin.py --ready FILE [--model ID]

Serves one OpenAI-compatible `POST /v1/chat/completions` on 127.0.0.1 at a
free port and writes {"endpoint": URL, "model": ID} to FILE once it listens.
It answers the two steps of the loop's distill categories by the marker the
categories' templates put first in the user message (the convention of the
loop tests' stand-in teacher, tests/test_distill.py `Teacher`):

  PROMPTS:<category> ...  a JSON list of {count} new prompts
  ANSWER:<category> ...   one text for the prompt that follows the marker

Every reply depends only on the request body: the same request gives the
same bytes on every platform. Answers are runs of the symbols `!` to `/`,
the alphabet of the test genesis catalog (t1-symbols-v1, token IDs 0 to 14),
drawn with fixed skewed weights from a counter seeded by the prompt, so a
trained edit has something to gain on. No exam object is read. The request
ID is derived from the body. Requests and replies are counted in FILE.log.
"""
import argparse
import hashlib
import http.server
import json
import os
import re
import sys
import threading

SYMBOLS = "!\"#$%&'()*+,-./"
# Fixed weights: lower IDs are more frequent.
WEIGHTS = [15 - i for i in range(len(SYMBOLS))]
TOTAL = sum(WEIGHTS)
COUNT = re.compile(r"\b(\d{1,3})\b")


def stream(seed):
    counter = 0
    while True:
        block = hashlib.sha256(seed + counter.to_bytes(8, "little")).digest()
        counter += 1
        for byte in block:
            yield byte


def symbols(seed, length):
    out = []
    draws = stream(seed)
    while len(out) < length:
        pick = next(draws) % TOTAL
        for symbol, weight in zip(SYMBOLS, WEIGHTS):
            if pick < weight:
                out.append(symbol)
                break
            pick -= weight
    return "".join(out)


def reply_text(user):
    marker = user.split(None, 1)[0] if user.split() else ""
    seed = hashlib.sha256(user.encode("utf-8", "surrogatepass")).digest()
    if marker.startswith("PROMPTS:"):
        wanted = COUNT.search(user)
        count = max(1, min(20, int(wanted.group(1)) if wanted else 3))
        tag = seed.hex()[:16]
        return json.dumps(["Write symbol practice text %s-%d." % (tag, i) for i in range(count)])
    if marker.startswith("ANSWER:"):
        return symbols(seed, 1800 + seed[0] * 4)
    return symbols(seed, 200)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ready", required=True)
    parser.add_argument("--model", default="standin-teacher")
    args = parser.parse_args()
    lock = threading.Lock()
    counts = {"requests": 0, "replies": 0}
    log_path = args.ready + ".log"

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            with lock:
                counts["requests"] += 1
            try:
                request = json.loads(body)
                messages = request["messages"]
                user = next(m["content"] for m in reversed(messages) if m.get("role") == "user")
                if not isinstance(user, str):
                    raise ValueError
            except (ValueError, KeyError, StopIteration, TypeError):
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            ident = "chatcmpl-" + hashlib.sha256(body).hexdigest()[:32]
            packet = {"id": ident, "object": "chat.completion", "model": request.get("model", args.model),
                      "choices": [{"index": 0, "finish_reason": "stop",
                                   "message": {"role": "assistant", "content": reply_text(user)}}]}
            raw = json.dumps(packet).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            with lock:
                counts["replies"] += 1
                with open(log_path, "w") as log:
                    log.write(json.dumps(counts) + "\n")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    endpoint = "http://127.0.0.1:%d/v1/chat/completions" % server.server_address[1]
    temporary = args.ready + ".tmp"
    with open(temporary, "w") as handle:
        json.dump({"endpoint": endpoint, "model": args.model}, handle)
    os.replace(temporary, args.ready)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
