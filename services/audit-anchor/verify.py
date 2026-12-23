#!/usr/bin/env python3
"""verify.py — offline/online verification CLI for the audit chain.

Usage:
  python verify.py --data-dir /data --keys-dir /keys
  python verify.py --data-dir /data --loki-url http://localhost:3100
  docker compose exec audit-anchor python /app/verify.py --data-dir /data --keys-dir /keys

Exit code 0 = chain valid (and Loki cross-check clean, if requested), 1 otherwise.
"""
import argparse
import json
import sys
import urllib.parse
import urllib.request

import chain as ch
from common import event_schema as es


def loki_crosscheck(store, loki_url, limit, frm=None, to=None):
    """Compare chain event hashes with the safety-class copies stored in Loki."""
    errors = []
    checked = 0
    query = '{job="mlp/events",classification="safety"}'
    params = {"query": query, "limit": str(limit), "direction": "forward"}
    if frm:
        frm_dt = es.parse_timestamp(frm)
        if frm_dt is None:
            return [f"invalid --from timestamp: {frm!r}"], 0
        params["start"] = str(int(frm_dt.timestamp() * 1e9))
    if to:
        to_dt = es.parse_timestamp(to)
        if to_dt is None:
            return [f"invalid --to timestamp: {to!r}"], 0
        params["end"] = str(int(to_dt.timestamp() * 1e9))
    url = loki_url.rstrip("/") + "/loki/api/v1/query_range?" + urllib.parse.urlencode(params)
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return [f"loki query failed: {e}"], 0
    if data.get("status") != "success":
        return [f"loki query status: {data.get('status')}"], 0
    chain_by_id = {r.get("event_id"): r for r in store.records if isinstance(r, dict)}
    for stream in data.get("data", {}).get("result", []):
        for _ts, line in stream.get("values", []):
            try:
                flat = json.loads(line)
            except json.JSONDecodeError:
                errors.append("loki line is not JSON")
                continue
            if flat.get("_raw") is True:
                payload = es.raw_envelope_of(flat)
            else:
                payload = es.envelope_of(flat)
            if not payload:
                continue
            checked += 1
            eid = payload.get("event_id")
            recomputed = es.event_hash(payload)
            if flat.get("event_sha256") and flat["event_sha256"] != recomputed:
                errors.append(f"loki event {eid}: stored event_sha256 does not match payload (tampered in Loki)")
            rec = chain_by_id.get(eid)
            if rec is None:
                errors.append(f"loki event {eid}: not present in chain store")
            elif rec.get("event_sha256") != recomputed:
                errors.append(f"event {eid}: hash differs between Loki and chain store")
    return errors, checked


def main():
    ap = argparse.ArgumentParser(description="Verify the MLP audit chain")
    ap.add_argument("--data-dir", default="/data")
    ap.add_argument("--keys-dir", default="/keys")
    ap.add_argument("--loki-url", default=None, help="optional Loki base URL for cross-check")
    ap.add_argument("--limit", type=int, default=5000)
    ap.add_argument("--from", dest="frm", default=None)
    ap.add_argument("--to", default=None)
    ap.add_argument("--json", action="store_true", help="print JSON report")
    args = ap.parse_args()

    store = ch.ChainStore(args.data_dir, args.keys_dir, create_keys=False)
    report = store.verify()
    loki_errors, loki_checked = [], 0
    if args.loki_url:
        loki_errors, loki_checked = loki_crosscheck(store, args.loki_url, args.limit, args.frm, args.to)
        report["loki_crosscheck"] = {"errors": loki_errors, "events_checked": loki_checked}
        if loki_errors:
            report["valid"] = False
            report["errors"] = report["errors"] + loki_errors

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"chain records : {report['records']}")
        print(f"anchors       : {report['anchors']}")
        print(f"last seq      : {report['last_seq']}")
        print(f"chain head    : {report['chain_head']}")
        print(f"key id        : {report['key_id']}")
        if args.loki_url:
            print(f"loki checked  : {loki_checked} events")
        if report["valid"]:
            print("RESULT        : VALID — chain continuity, event hashes and anchor signatures all check out")
        else:
            print("RESULT        : INVALID")
            for e in report["errors"][:50]:
                print(f"  - {e}")
    sys.exit(0 if report["valid"] else 1)


if __name__ == "__main__":
    main()
