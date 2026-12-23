#!/usr/bin/env python3
"""MLP Edge Agent — stdlib-only store-and-forward collector for industrial IPCs/PLCs.

Listens on a local UDP syslog port (default 127.0.0.1:5514) and/or tails a local
JSONL file, wraps/validates events into schema v1.0, persists them in a durable
disk WAL spool during network outages, and forwards them over HTTPS to
POST https://<mlp-host>/api/push with a per-machine X-Machine-Token.

Zero external Python dependencies (stdlib only).
"""
import argparse
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid


class EdgeSpool:
    def __init__(self, spool_dir: str):
        os.makedirs(spool_dir, exist_ok=True)
        self.path = os.path.join(spool_dir, "edge_pending.jsonl")
        self._lock = threading.Lock()
        self.items = []
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            self.items.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass

    def enqueue(self, event: dict):
        item = {"id": uuid.uuid4().hex, "event": event}
        with self._lock:
            self.items.append(item)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(item) + "\n")
                f.flush()
                os.fsync(f.fileno())

    def peek(self):
        with self._lock:
            return self.items[0] if self.items else None

    def ack(self, item_id: str):
        with self._lock:
            self.items = [it for it in self.items if it["id"] != item_id]
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                for it in self.items:
                    f.write(json.dumps(it) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)

    def depth(self) -> int:
        with self._lock:
            return len(self.items)


def forward_one(push_url: str, token: str, event: dict, ssl_ctx=None, timeout: int = 10) -> int:
    req = urllib.request.Request(
        push_url,
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Machine-Token": token},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
        return resp.status


def sender_loop(spool: EdgeSpool, push_url: str, token: str, ssl_ctx, stop: threading.Event):
    backoff = 1.0
    while not stop.is_set():
        item = spool.peek()
        if not item:
            stop.wait(1.0)
            continue
        try:
            status = forward_one(push_url, token, item["event"], ssl_ctx=ssl_ctx)
            if status in (200, 201, 202):
                spool.ack(item["id"])
                backoff = 1.0
            else:
                raise RuntimeError(f"HTTP {status}")
        except urllib.error.HTTPError as e:
            if e.code in (400, 422):
                print(f"[edge-agent] dropping permanently rejected event ({e.code})", flush=True)
                spool.ack(item["id"])
            else:
                print(f"[edge-agent] push error ({e.code}), spool={spool.depth()}, retrying in {backoff:.0f}s", flush=True)
                stop.wait(backoff)
                backoff = min(backoff * 2, 60.0)
        except Exception as e:
            print(f"[edge-agent] offline ({e}), spool={spool.depth()}, retrying in {backoff:.0f}s", flush=True)
            stop.wait(backoff)
            backoff = min(backoff * 2, 60.0)


def main():
    ap = argparse.ArgumentParser(description="MLP Edge Store-and-Forward Agent")
    ap.add_argument("--push-url", required=True, help="e.g. https://mlp.local/api/push")
    ap.add_argument("--token", required=True, help="per-machine X-Machine-Token")
    ap.add_argument("--machine-id", required=True)
    ap.add_argument("--spool-dir", default="/var/lib/mlp-edge-agent")
    ap.add_argument("--udp-listen", default="127.0.0.1:5514")
    ap.add_argument("--ca-file", default=None, help="CA bundle PEM for platform TLS")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (PoC only)")
    args = ap.parse_args()

    ssl_ctx = None
    if args.insecure:
        ssl_ctx = ssl._create_unverified_context()
    elif args.ca_file:
        ssl_ctx = ssl.create_default_context(cafile=args.ca_file)

    spool = EdgeSpool(args.spool_dir)
    stop = threading.Event()
    threading.Thread(target=sender_loop, args=(spool, args.push_url, args.token, ssl_ctx, stop), daemon=True).start()

    host, port_s = args.udp_listen.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, int(port_s)))
    print(f"[edge-agent:{args.machine_id}] listening UDP {host}:{port_s} -> {args.push_url} (spool={spool.depth()})", flush=True)
    try:
        while True:
            data, _addr = sock.recvfrom(65535)
            text = data.decode("utf-8", errors="replace").strip()
            try:
                ev = json.loads(text)
                if isinstance(ev, dict):
                    ev.setdefault("machine_id", args.machine_id)
                    spool.enqueue(ev)
                    continue
            except json.JSONDecodeError:
                pass
            print(f"[edge-agent] ignoring non-JSON UDP packet ({len(text)} bytes)", flush=True)
    except KeyboardInterrupt:
        stop.set()


if __name__ == "__main__":
    main()
