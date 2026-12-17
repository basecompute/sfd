"""Loopback proxy that lets the investigation harness reach an OpenAI-compatible endpoint that
needs a key, with the harness configuration unchanged (one local provider).

usage: model_proxy.py <port> [--log FILE]

It answers GET /health and GET /v1/models itself and forwards POST /v1/chat/completions to
<SFD_UPSTREAM_URL>/chat/completions with an Authorization header read from a file. A 429 or a
5xx answer, or a failed connection, is retried with backoff here, so that a rate limit is not
counted as a failure of the model; the log says how often that happened.

This measures a model, not the product's path to a hosted provider: the daemon sees a loopback
endpoint, so none of its rules for hosted providers (approval, data-class ceilings, egress
classes) apply.

Environment:
  SFD_UPSTREAM_URL          base URL, e.g. https://host/api/v4 (required)
  SFD_UPSTREAM_KEY_FILE     file holding the API key (required; the key is never logged)
  SFD_UPSTREAM_MODEL        model name listed by /v1/models and sent upstream (required)
  SFD_UPSTREAM_EXTRA        JSON object merged into every request body, e.g.
                            '{"thinking": {"type": "disabled"}}'
  SFD_UPSTREAM_REASONING_ROOM  tokens added to max_tokens for a model that reasons before it
                            answers (default 0). The answer itself is still held to the
                            requested limit: a longer one is returned with finish_reason length.
  SFD_UPSTREAM_CONCURRENCY  requests in flight at once (default 4)
  SFD_UPSTREAM_MAX_WAIT     seconds to keep retrying one request (default 150)

Log: one JSON line per forwarded request with the time, seconds, attempts, the count of 429 and
other retried answers, the final status, the token usage, and the request and response bodies.
"""
import http.client
import http.server
import json
import os
import random
import sys
import threading
import time
import urllib.parse

URL = urllib.parse.urlparse(os.environ["SFD_UPSTREAM_URL"].rstrip("/"))
KEY_FILE = os.environ["SFD_UPSTREAM_KEY_FILE"]
MODEL = os.environ["SFD_UPSTREAM_MODEL"]
EXTRA = json.loads(os.environ.get("SFD_UPSTREAM_EXTRA", "{}"))
ROOM = int(os.environ.get("SFD_UPSTREAM_REASONING_ROOM", "0"))
MAX_WAIT = float(os.environ.get("SFD_UPSTREAM_MAX_WAIT", "150"))
GATE = threading.Semaphore(int(os.environ.get("SFD_UPSTREAM_CONCURRENCY", "4")))
LOG = sys.argv[sys.argv.index("--log") + 1] if "--log" in sys.argv else None
LOG_LOCK = threading.Lock()


def key():
    with open(KEY_FILE) as f:
        return f.read().strip()


def post_upstream(body):
    cls = http.client.HTTPSConnection if URL.scheme == "https" else http.client.HTTPConnection
    conn = cls(URL.hostname, URL.port, timeout=300)
    try:
        conn.request("POST", URL.path + "/chat/completions", body=body,
                     headers={"Authorization": "Bearer " + key(), "Content-Type": "application/json"})
        r = conn.getresponse()
        return r.status, r.getheader("Retry-After"), r.read()
    finally:
        conn.close()


def forward(raw):
    request = json.loads(raw)
    request.pop("chat_template_kwargs", None)
    request["model"] = MODEL
    request["stream"] = False
    request.pop("stream_options", None)
    limit = request.get("max_tokens")
    if limit is not None and ROOM:
        request["max_tokens"] = limit + ROOM
    request.update(EXTRA)
    body = json.dumps(request).encode()
    started = time.time()
    attempts = limited = other = 0
    delay = 2.0
    with GATE:
        while True:
            attempts += 1
            try:
                status, retry_after, data = post_upstream(body)
            except (OSError, http.client.HTTPException) as e:
                status, retry_after, data = 599, None, json.dumps({"error": {"message": str(e)}}).encode()
            if status != 429 and status < 500:
                break
            if time.time() - started > MAX_WAIT:
                break
            if status == 429:
                limited += 1
            else:
                other += 1
            try:
                wait = float(retry_after)
            except (TypeError, ValueError):
                wait = delay
            time.sleep(min(wait, 60) + random.random())
            delay = min(delay * 2, 30)
    usage = None
    cut = False
    if status == 200:
        try:
            doc = json.loads(data)
            usage = doc.get("usage")
            reasoning = ((usage or {}).get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
            answer = ((usage or {}).get("completion_tokens") or 0) - reasoning
            if ROOM and limit is not None and answer > limit:
                doc["choices"][0]["finish_reason"] = "length"
                cut = True
                data = json.dumps(doc).encode()
        except (ValueError, KeyError, IndexError, AttributeError):
            pass
    if LOG:
        line = json.dumps({
            "t": started, "seconds": round(time.time() - started, 3), "attempts": attempts,
            "rate_limited": limited, "other_retries": other, "status": status, "usage": usage,
            "cut_by_proxy": cut, "request": request, "response": data.decode("utf-8", "replace"),
        })
        with LOG_LOCK, open(LOG, "a") as f:
            f.write(line + "\n")
    return (502 if status == 599 else status), data


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.reply(200, json.dumps({"object": "list", "data": [{"id": MODEL, "object": "model"}]}).encode())
        else:
            self.reply(404, b'{"error":"not found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/v1/chat/completions":
            self.reply(404, b'{"error":"not found"}')
            return
        try:
            status, data = forward(raw)
        except ValueError:
            status, data = 400, b'{"error":"the request body is not JSON"}'
        self.reply(status, data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
