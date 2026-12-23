"""External anchor witnessing — webhook and RFC 3161 TSA (stdlib only).

Closes threat T3 (full-store rollback by host root) by publishing sealed anchor
hashes to an external witness service and/or obtaining an RFC 3161 cryptographic
timestamp token (TSR) over each anchor's canonical digest.
"""
import base64
import hashlib
import json
import os
import secrets
import urllib.request

from common import event_schema as es

WITNESSES_FILE = "witnesses.jsonl"


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def build_rfc3161_request(digest_bytes: bytes, nonce: int = None) -> bytes:
    """Build a minimal RFC 3161 TimeStampReq (ASN.1 DER) for a 32-byte SHA-256 digest."""
    if len(digest_bytes) != 32:
        raise ValueError("digest_bytes must be 32 bytes (SHA-256)")
    # OID 2.16.840.1.101.3.4.2.1 (id-sha256)
    sha256_oid = _der_tlv(0x06, bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]))
    alg_id = _der_tlv(0x30, sha256_oid + b"\x05\x00")  # AlgorithmIdentifier { sha256, NULL }
    msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest_bytes))
    version = _der_tlv(0x02, b"\x01")  # INTEGER 1
    if nonce is None:
        nonce = secrets.randbits(63)
    nonce_bytes = nonce.to_bytes(max(1, (nonce.bit_length() + 8) // 8), "big")
    nonce_der = _der_tlv(0x02, nonce_bytes)
    cert_req = _der_tlv(0x01, b"\xff")  # BOOLEAN TRUE
    return _der_tlv(0x30, version + msg_imprint + nonce_der + cert_req)


def witness_webhook(anchor: dict, url: str, token: str = "", timeout: int = 10) -> dict:
    """POST the signed anchor to an external webhook receiver."""
    headers = {"Content-Type": "application/json", "User-Agent": "mlp-audit-anchor"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=es.canonicalize(anchor),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {
            "witness_type": "webhook",
            "target": url,
            "anchor_seq": anchor.get("anchor_seq"),
            "chain_head": anchor.get("chain_head"),
            "witnessed_at": es.utc_now_iso(),
            "status": "ok",
            "http_status": resp.status,
        }


def witness_rfc3161(anchor: dict, tsa_url: str, timeout: int = 15) -> dict:
    """Request an RFC 3161 TimeStampResp (TSR) for the canonical anchor SHA-256."""
    digest = hashlib.sha256(es.canonicalize(anchor)).digest()
    tsq = build_rfc3161_request(digest)
    req = urllib.request.Request(
        tsa_url,
        data=tsq,
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": "mlp-audit-anchor",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        tsr = resp.read()
    if not tsr or tsr[0] != 0x30:
        raise ValueError("TSA response is not an ASN.1 SEQUENCE")
    return {
        "witness_type": "rfc3161",
        "target": tsa_url,
        "anchor_seq": anchor.get("anchor_seq"),
        "chain_head": anchor.get("chain_head"),
        "anchor_sha256": digest.hex(),
        "witnessed_at": es.utc_now_iso(),
        "status": "ok",
        "tsr_b64": base64.b64encode(tsr).decode("ascii"),
    }


def append_witness_record(data_dir: str, record: dict) -> None:
    path = os.path.join(data_dir, WITNESSES_FILE)
    with open(path, "ab") as f:
        f.write(es.canonicalize(record) + b"\n")
        f.flush()
        os.fsync(f.fileno())


def read_witness_records(data_dir: str, limit: int = 100) -> list:
    path = os.path.join(data_dir, WITNESSES_FILE)
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out[-limit:] if limit else out
