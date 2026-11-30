"""Public smoke tests for WAF rule handling."""

from __future__ import annotations

from wafrules import (
    evaluate,
    match_rule,
    normalize_headers,
    parse_rule,
)


def _rule(rule_id="r1", priority=10, field="uri", operator="prefix", pattern="/admin", action="block", score=5):
    return {
        "id": rule_id,
        "priority": priority,
        "field": field,
        "operator": operator,
        "pattern": pattern,
        "action": action,
        "score": score,
    }


def _request(uri="/admin/x", method="GET", headers=None):
    return {"uri": uri, "method": method, "headers": headers or {}, "body": ""}


def test_public_priority_zero_is_rejected() -> None:
    assert parse_rule(_rule(priority=0)) is None


def test_public_unknown_action_is_rejected() -> None:
    assert parse_rule(_rule(action="log")) is None


def test_public_prefix_only_matches_the_start() -> None:
    rule = parse_rule(_rule(operator="prefix", pattern="/admin"))
    assert match_rule(rule, _request(uri="/admin/panel")) is True
    assert match_rule(rule, _request(uri="/x/admin")) is False


def test_public_equals_is_case_sensitive() -> None:
    rule = parse_rule(_rule(operator="equals", pattern="Admin"))
    assert match_rule(rule, _request(uri="admin")) is False


def test_public_headers_are_folded_and_deduplicated() -> None:
    headers = normalize_headers({"X-Tenant": " acme ", "x-tenant": "beta"})
    assert headers == {"x-tenant": "beta"}