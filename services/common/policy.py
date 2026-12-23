"""Classification policy: loading, validation and rule matching.

Shared by event-router (hot-reload + classify), console (editor validation)
and the tests. Requires PyYAML.
"""
import re
import sys

import yaml

VALID_CLASSIFICATIONS = ("safety", "operational")
MATCH_KEYS = {"field", "programname", "hostname", "source_ip", "msg_regex"}
FIELD_OPERATORS = {"equals", "prefix", "in"}
MAX_REGEX_LEN = 256


def load_policy(path) -> dict:
    with open(path, encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    errors = validate_policy(policy)
    if errors:
        raise ValueError("invalid policy: " + "; ".join(errors))
    compile_policy(policy)
    return policy


def compile_policy(policy: dict) -> dict:
    """Precompile msg_regex patterns in-place (under private key) for fast matching."""
    for rule in policy.get("rules", []):
        match = rule.get("match")
        if isinstance(match, dict) and "msg_regex" in match:
            try:
                rule["_compiled_regex"] = re.compile(match["msg_regex"])
            except (re.error, TypeError):
                rule["_compiled_regex"] = None
    return policy


def validate_policy(policy) -> list:
    errors = []
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]
    if not isinstance(policy.get("version"), str):
        errors.append("version must be a string")
    default = policy.get("default_classification", "operational")
    if default not in VALID_CLASSIFICATIONS:
        errors.append("default_classification must be safety|operational")
    rules = policy.get("rules")
    if not isinstance(rules, list):
        errors.append("rules must be a list")
        return errors
    seen = set()
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            errors.append(f"rule {i}: must be a mapping")
            continue
        rid = rule.get("id")
        if not isinstance(rid, str) or not rid:
            errors.append(f"rule {i}: id must be a non-empty string")
            rid = f"#{i}"
        elif rid in seen:
            errors.append(f"rule {rid}: duplicate id")
        else:
            seen.add(rid)
        if rule.get("classification") not in VALID_CLASSIFICATIONS:
            errors.append(f"rule {rid}: classification must be safety|operational")
        match = rule.get("match")
        if not isinstance(match, dict) or not match:
            errors.append(f"rule {rid}: match must be a non-empty mapping")
            continue
        if not (set(match) & MATCH_KEYS):
            errors.append(f"rule {rid}: match must use one of {sorted(MATCH_KEYS)}")
        if "field" in match:
            if not isinstance(match.get("field"), str) or not match["field"]:
                errors.append(f"rule {rid}: field must be a non-empty string")
            if not (set(match) & FIELD_OPERATORS):
                errors.append(f"rule {rid}: field rule needs one of {sorted(FIELD_OPERATORS)}")
            if "prefix" in match and not isinstance(match["prefix"], str):
                errors.append(f"rule {rid}: prefix must be a string")
            if "in" in match and not isinstance(match["in"], list):
                errors.append(f"rule {rid}: in must be a list")
        if "msg_regex" in match:
            pat = match["msg_regex"]
            if not isinstance(pat, str) or len(pat) > MAX_REGEX_LEN:
                errors.append(f"rule {rid}: msg_regex must be a string <= {MAX_REGEX_LEN} chars")
            else:
                try:
                    re.compile(pat)
                except re.error as e:
                    errors.append(f"rule {rid}: bad msg_regex: {e}")
        if "source_ip" in match and not isinstance(match["source_ip"], (str, list)):
            errors.append(f"rule {rid}: source_ip must be a string or list")
    return errors


def _lookup(obj, dotted):
    cur = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _match_rule(rule: dict, record: dict) -> bool:
    match = rule["match"]
    event = record.get("event") or {}
    if "field" in match:
        value = _lookup(event, match["field"])
        if "equals" in match and value != match["equals"]:
            return False
        if "prefix" in match and not (isinstance(value, str) and value.startswith(match["prefix"])):
            return False
        if "in" in match and value not in (match["in"] or []):
            return False
    if "programname" in match and record.get("programname") != match["programname"]:
        return False
    if "hostname" in match and record.get("hostname") != match["hostname"]:
        return False
    if "source_ip" in match:
        ips = match["source_ip"]
        ips = ips if isinstance(ips, list) else [ips]
        if record.get("source_ip") not in ips:
            return False
    if "msg_regex" in match:
        compiled = rule.get("_compiled_regex")
        if compiled is None:
            compiled = re.compile(match["msg_regex"])
            rule["_compiled_regex"] = compiled
        if not compiled.search(record.get("msg") or ""):
            return False
    return True


def classify(policy: dict, record: dict):
    """Return (classification, rule_id) for a record.

    record keys: event (parsed JSON event or None), programname, hostname,
    source_ip, msg (raw message text). First matching rule wins; otherwise
    the policy default with rule id "default".
    """
    for rule in policy.get("rules", []):
        try:
            if _match_rule(rule, record):
                return rule.get("classification", "operational"), rule.get("id", "?")
        except Exception as e:
            print(f"[policy] rule {rule.get('id', '?')} match error: {e}", file=sys.stderr, flush=True)
            continue
    return policy.get("default_classification", "operational"), "default"
