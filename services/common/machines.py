"""Machine registry: registered machines, per-machine push tokens, heartbeat expectations.

Shared by event-router (hot-reload + token auth + silent-machine detection),
console (machine registry UI), and tests. Requires PyYAML.
"""
import hashlib
import hmac
import os
import re
import secrets
import tempfile

import yaml

MACHINE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{2,64}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    return "mlpm_" + secrets.token_hex(24)


def default_registry() -> dict:
    return {"version": "1.0", "machines": []}


def validate_registry(reg) -> list:
    errors = []
    if not isinstance(reg, dict):
        return ["registry must be a mapping"]
    if not isinstance(reg.get("version"), str):
        errors.append("version must be a string")
    machines = reg.get("machines")
    if not isinstance(machines, list):
        errors.append("machines must be a list")
        return errors
    seen = set()
    for i, m in enumerate(machines):
        if not isinstance(m, dict):
            errors.append(f"machine {i}: must be a mapping")
            continue
        mid = m.get("id")
        if not isinstance(mid, str) or not MACHINE_ID_RE.match(mid):
            errors.append(f"machine {i}: id must match {MACHINE_ID_RE.pattern}")
            continue
        if mid in seen:
            errors.append(f"machine {mid}: duplicate id")
        seen.add(mid)
        hb = m.get("heartbeat_timeout_seconds", 0)
        if not isinstance(hb, int) or hb < 0:
            errors.append(f"machine {mid}: heartbeat_timeout_seconds must be a non-negative integer")
        tok_hash = m.get("token_sha256") or ""
        if tok_hash and (not isinstance(tok_hash, str) or not HEX64_RE.match(tok_hash)):
            errors.append(f"machine {mid}: token_sha256 must be empty or 64 hex chars")
        if "enabled" in m and not isinstance(m["enabled"], bool):
            errors.append(f"machine {mid}: enabled must be a boolean")
    return errors


def load_registry(path: str) -> dict:
    if not path or not os.path.exists(path):
        return default_registry()
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or default_registry()
    errors = validate_registry(data)
    if errors:
        raise ValueError("invalid machine registry: " + "; ".join(errors))
    return data


def save_registry(path: str, reg: dict) -> None:
    errors = validate_registry(reg)
    if errors:
        raise ValueError("invalid machine registry: " + "; ".join(errors))
    pdir = os.path.dirname(os.path.abspath(path))
    os.makedirs(pdir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".machines.", suffix=".tmp", dir=pdir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(reg, f, sort_keys=False, allow_unicode=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def index_by_id(reg: dict) -> dict:
    return {m["id"]: m for m in (reg or {}).get("machines", []) if isinstance(m, dict) and m.get("id")}


def verify_machine_token(reg: dict, machine_id: str, provided_token: str) -> bool:
    """Verify a per-machine API token for a specific enabled machine_id."""
    if not machine_id or not provided_token:
        return False
    m = index_by_id(reg).get(machine_id)
    if not m or not m.get("enabled", True):
        return False
    expected = (m.get("token_sha256") or "").lower()
    if not expected:
        return False
    actual = hash_token(provided_token).lower()
    return hmac.compare_digest(actual, expected)
