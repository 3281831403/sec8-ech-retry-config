"""Client side handling of ECH retry configurations.

When a server refuses to open an encrypted ClientHello it may advertise a fresh
configuration list in a retry.  The client walks parse, validate, budget,
differ, select and settle: the list must be non empty and short, every entry
must be a known version with a known KEM, a non empty suite list, a bounded
name length and a plain lower case DNS public name, identifiers may not repeat,
the retry budget must not be exhausted, and the chosen configuration must be
one the client has not tried yet, so a server cannot trap it in a retry loop.
"""

from __future__ import annotations

import string

ECH_VERSION = 0xFE0D
KEMS = (0x0020, 0x0010)
ERROR = "invalid retry configuration"
MAX_NAME = 253
MAX_LABEL = 63
_ALPHABET = set(string.ascii_lowercase + string.digits + "-")


def default_policy(max_retries=2, max_configs=8):
    return {"max_retries": int(max_retries), "max_configs": int(max_configs)}


def validate_name(name, cap=MAX_NAME):
    """Accept a plain lower case DNS name, refusing everything else."""
    if not isinstance(name, str):
        raise ValueError(ERROR)
    try:
        raw = name.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(ERROR) from None
    if not 1 <= len(raw) <= cap:
        raise ValueError(ERROR)
    labels = name.split(".")
    if len(labels) < 2:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if not set(label) <= _ALPHABET:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
    return name


def validate_config(config, policy=None):
    """Check one advertised configuration and return a normalised copy."""
    policy = default_policy() if policy is None else policy
    if not isinstance(config, dict):
        raise ValueError(ERROR)
    version = config.get("version")
    if not isinstance(version, int) or version != ECH_VERSION:
        raise ValueError(ERROR)
    config_id = config.get("config_id")
    if not isinstance(config_id, int) or not 1 <= config_id <= 255:
        raise ValueError(ERROR)
    kem = config.get("kem_id")
    if kem not in KEMS:
        raise ValueError(ERROR)
    suites = config.get("cipher_suites")
    if not isinstance(suites, (list, tuple)) or len(suites) == 0:
        raise ValueError(ERROR)
    parsed_suites = []
    for suite in suites:
        if not isinstance(suite, (list, tuple)) or len(suite) != 2:
            raise ValueError(ERROR)
        parsed_suites.append((int(suite[0]), int(suite[1])))
    limit = config.get("maximum_name_length")
    if not isinstance(limit, int) or not 1 <= limit <= 255:
        raise ValueError(ERROR)
    name = validate_name(config.get("public_name"))
    return {
        "version": version,
        "config_id": config_id,
        "kem_id": kem,
        "cipher_suites": parsed_suites,
        "maximum_name_length": limit,
        "public_name": name,
    }


def client_state():
    return {"attempted": [], "retries": 0, "spent": []}


def _usable(configs, attempted, kem_id, kdf_id, aead_id):
    wanted = (int(kdf_id), int(aead_id))
    matches = [
        config
        for config in configs
        if config["kem_id"] == int(kem_id)
        and wanted in [tuple(suite) for suite in config["cipher_suites"]]
    ]
    fresh = [config for config in matches if config["config_id"] not in attempted]
    return matches, fresh


def select_retry(configs, attempted, kem_id, kdf_id, aead_id, policy=None):
    """Pick the first usable configuration the client has not tried yet."""
    fresh = _usable(configs, attempted, kem_id, kdf_id, aead_id)[1]
    if not fresh:
        raise ValueError(ERROR)
    return dict(fresh[0])


def open_retry_session(state, configs, kem_id, kdf_id, aead_id, policy=None):
    """Run the retry stages and only then charge the budget."""
    policy = default_policy() if policy is None else policy
    stages = ["parse", "validate", "budget", "differ", "select", "settle"]
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "config": None,
        "config_id": None,
        "retries": state.get("retries", 0),
        "stages": ["parse"],
    }
    if not isinstance(configs, (list, tuple)):
        result["reason"] = "malformed_list"
        return result
    if len(configs) == 0:
        result["reason"] = "malformed_list"
        return result
    if len(configs) > int(policy["max_configs"]):
        result["reason"] = "list_too_long"
        return result
    result["stage"] = "validate"
    seen = []
    cleaned = []
    for config in configs:
        try:
            parsed = validate_config(config, policy)
        except (ValueError, TypeError, AttributeError):
            result["reason"] = "bad_config"
            result["stages"] = stages[:2]
            return result
        if parsed["config_id"] in seen:
            result["reason"] = "duplicate_config"
            result["stages"] = stages[:2]
            return result
        seen.append(parsed["config_id"])
        cleaned.append(parsed)
    result["stage"] = "budget"
    retries = int(state.get("retries", 0))
    if retries >= int(policy["max_retries"]):
        result["reason"] = "retry_budget"
        result["stages"] = stages[:3]
        return result
    result["stage"] = "differ"
    attempted = list(state.get("attempted", []))
    matches, fresh = _usable(cleaned, attempted, kem_id, kdf_id, aead_id)
    if matches and not fresh:
        result["reason"] = "no_new_config"
        result["stages"] = stages[:4]
        return result
    result["stage"] = "select"
    if not fresh:
        result["reason"] = "no_usable_retry"
        result["stages"] = stages[:5]
        return result
    chosen = fresh[0]
    state["spent"].append(chosen["config_id"])
    attempted.append(chosen["config_id"])
    state["attempted"] = attempted
    state["retries"] = retries + 1
    result["state"] = "retried"
    result["stage"] = "settle"
    result["config"] = dict(chosen)
    result["config_id"] = chosen["config_id"]
    result["retries"] = state["retries"]
    result["stages"] = stages
    return result