"""Public smoke tests for ECH retry handling."""

from __future__ import annotations

import pytest

from echretry import (
    ECH_VERSION,
    client_state,
    default_policy,
    open_retry_session,
    select_retry,
    validate_config,
    validate_name,
)

KEM = 0x0020


def config(config_id, name="outer.example", kem=KEM, suites=((1, 1),), limit=64):
    return {
        "version": ECH_VERSION,
        "config_id": config_id,
        "kem_id": kem,
        "cipher_suites": [tuple(suite) for suite in suites],
        "maximum_name_length": limit,
        "public_name": name,
    }


def test_config_and_name_validation() -> None:
    assert validate_name("edge.outer.example") == "edge.outer.example"
    parsed = validate_config(config(7))
    assert parsed["config_id"] == 7
    assert parsed["cipher_suites"] == [(1, 1)]
    for bad in ("Outer.example", "outer.example.", "localhost", "-x.example", "a_b.example"):
        with pytest.raises(ValueError):
            validate_name(bad)
    with pytest.raises(ValueError):
        validate_name("x" * 250 + ".abc")
    with pytest.raises(ValueError):
        validate_config(config(0))
    with pytest.raises(ValueError):
        validate_config(config(3, suites=()))
    with pytest.raises(ValueError):
        validate_config(config(3, kem=0x0099))
    with pytest.raises(ValueError):
        validate_config(config(3, limit=0))


def test_session_takes_the_first_fresh_configuration() -> None:
    state = client_state()
    result = open_retry_session(state, [config(4), config(5)], KEM, 1, 1)
    assert result["state"] == "retried"
    assert result["stage"] == "settle"
    assert result["config_id"] == 4
    assert result["retries"] == 1
    assert result["stages"] == [
        "parse",
        "validate",
        "budget",
        "differ",
        "select",
        "settle",
    ]
    assert state["attempted"] == [4]
    assert state["spent"] == [4]
    assert open_retry_session(client_state(), [], KEM, 1, 1)["reason"] == "malformed_list"


def test_attempted_configuration_is_never_chosen_again() -> None:
    roomy = default_policy(max_retries=3, max_configs=8)
    state = client_state()
    open_retry_session(state, [config(4), config(5)], KEM, 1, 1, roomy)
    second = open_retry_session(state, [config(4), config(5)], KEM, 1, 1, roomy)
    assert second["config_id"] == 5
    assert state["attempted"] == [4, 5]
    looped = open_retry_session(state, [config(4), config(5)], KEM, 1, 1, roomy)
    assert looped["state"] == "rejected"
    assert looped["stage"] == "differ"
    assert looped["reason"] == "no_new_config"
    assert select_retry([config(6, suites=((1, 1),))], [], KEM, 1, 1)["config_id"] == 6
    with pytest.raises(ValueError):
        select_retry([config(6, suites=((1, 3),))], [], KEM, 2, 1)


def test_retry_budget_is_exhausted_exactly() -> None:
    policy = default_policy(max_retries=2, max_configs=8)
    state = client_state()
    assert open_retry_session(state, [config(4)], KEM, 1, 1, policy)["retries"] == 1
    assert open_retry_session(state, [config(5)], KEM, 1, 1, policy)["retries"] == 2
    refused = open_retry_session(state, [config(6)], KEM, 1, 1, policy)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "budget"
    assert refused["reason"] == "retry_budget"
    assert state["retries"] == 2


def test_list_shape_rules() -> None:
    state = client_state()
    empty = open_retry_session(state, [], KEM, 1, 1)
    assert empty["reason"] == "malformed_list"
    assert state["retries"] == 0
    duplicate = open_retry_session(state, [config(4), config(4)], KEM, 1, 1)
    assert duplicate["reason"] == "duplicate_config"
    assert duplicate["stage"] == "validate"
    assert state["retries"] == 0
    long_list = [config(1 + index) for index in range(10)]
    assert open_retry_session(state, long_list, KEM, 1, 1)["reason"] == "list_too_long"
    bad_version = dict(config(7), version=ECH_VERSION - 1)
    assert open_retry_session(state, [bad_version], KEM, 1, 1)["reason"] == "bad_config"