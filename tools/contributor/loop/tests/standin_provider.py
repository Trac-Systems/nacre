"""A deterministic chat-completions stand-in on loopback HTTP.

Each reply's text is a fixed function of the request's last user message,
so a test can reproduce it. Request IDs count up from one. Nothing leaves
127.0.0.1.
"""

import hashlib
import http.server
import json
import threading

SYLLABLES = ("ka", "lo", "mi", "ne", "ru", "sa", "ti", "vo", "ze", "pa", "do", "gu", "fe", "hi", "jo", "wy")


def text_for(prompt, words=48):
    """Deterministic prose for PROMPT: pseudo-words drawn from a SHA-256 stream."""
    out, counter = [], 0
    while len(out) < words:
        block = hashlib.sha256(prompt.encode() + counter.to_bytes(4, "little")).digest()
        counter += 1
        for index in range(0, len(block) - 1, 2):
            value = int.from_bytes(block[index:index + 2], "little")
            out.append("".join(SYLLABLES[(value >> shift) & 15] for shift in (0, 4, 8)))
    out = out[:words]
    sentences = [" ".join(out[i:i + 8]).capitalize() + "." for i in range(0, len(out), 8)]
    return " ".join(sentences)


class Provider:
    def __init__(self, reply=None):
        self.reply = reply or (lambda messages: text_for(messages[-1]["content"]))
        self.requests = []
        self.lock = threading.Lock()
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length))
                with provider.lock:
                    provider.requests.append(body)
                    ident = "standin-%06d" % len(provider.requests)
                content = provider.reply(body["messages"])
                raw = json.dumps({"id": ident, "object": "chat.completion", "model": body["model"],
                                  "choices": [{"index": 0, "finish_reason": "stop",
                                               "message": {"role": "assistant", "content": content}}],
                                  "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def endpoint(self):
        return "http://127.0.0.1:%d/v1/chat/completions" % self.server.server_address[1]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
