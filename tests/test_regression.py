"""Regression tests for the 2026.11 WAF rule engine build."""

from __future__ import annotations

import copy

from wafrules import (
    abort,
    advance,
    evaluate,
    match_rule,
    new_eval,
    normalize_headers,
    parse_rule,
    run_waf,
    score_request,
)


def _rule(
    rule_id="r1",
    priority=10,
    field="uri",
    operator="prefix",
    pattern="/admin",
    action="block",
    score=5,
):
    return {
        "id": rule_id,
        "priority": priority,
        "field": field,
        "operator": operator,
        "pattern": pattern,
        "action": action,
        "score": score,
    }


def _request(uri="/admin/x", method="GET", headers=None, body=""):
    return {"uri": uri, "method": method, "headers": headers or {}, "body": body}


# --- parse_rule: validation boundaries -------------------------------------

def test_priority_bounds_are_1_to_1000():
    assert parse_rule(_rule(priority=0)) is None
    assert parse_rule(_rule(priority=1001)) is None
    assert parse_rule(_rule(priority=-1)) is None
    assert parse_rule(_rule(priority=1)) is not None
    assert parse_rule(_rule(priority=1000)) is not None


def test_unknown_action_is_rejected():
    assert parse_rule(_rule(action="log")) is None
    for action in ("allow", "block", "count"):
        assert parse_rule(_rule(action=action)) is not None


def test_id_and_pattern_length_limits():
    assert parse_rule(_rule(rule_id="")) is None
    assert parse_rule(_rule(rule_id="a" * 65)) is None
    assert parse_rule(_rule(rule_id="a" * 64)) is not None
    assert parse_rule(_rule(pattern="")) is None
    assert parse_rule(_rule(pattern="a" * 257)) is None
    assert parse_rule(_rule(pattern="a" * 256)) is not None


def test_header_field_requires_a_name():
    assert parse_rule(_rule(field="header:")) is None
    assert parse_rule(_rule(field="header:x-token")) is not None
    assert parse_rule(_rule(field="cookie")) is None


def test_score_must_be_non_negative_int():
    assert parse_rule(_rule(score=-1)) is None
    assert parse_rule(_rule(score=True)) is None
    assert parse_rule(_rule(score=0)) is not None


# --- header normalization ---------------------------------------------------

def test_headers_folded_stripped_and_last_duplicate_wins():
    headers = normalize_headers({" X-Tenant ": " acme ", "x-tenant": " beta "})
    assert headers == {"x-tenant": "beta"}


def test_header_input_order_does_not_change_result():
    a = normalize_headers({"X-Tenant": "acme", "Accept": "json"})
    b = normalize_headers({"Accept": "json", "X-Tenant": "acme"})
    assert a == b == {"x-tenant": "acme", "accept": "json"}


def test_blank_header_name_after_strip_is_rejected():
    assert normalize_headers({"  ": "v"}) is None


# --- operators --------------------------------------------------------------

def test_prefix_matches_only_at_the_start():
    rule = parse_rule(_rule(operator="prefix", pattern="/admin"))
    assert match_rule(rule, _request(uri="/admin/panel")) is True
    assert match_rule(rule, _request(uri="/x/admin")) is False


def test_equals_is_case_sensitive():
    rule = parse_rule(_rule(operator="equals", pattern="Admin"))
    assert match_rule(rule, _request(uri="Admin")) is True
    assert match_rule(rule, _request(uri="admin")) is False


def test_contains_matches_anywhere():
    rule = parse_rule(_rule(operator="contains", pattern="admin"))
    assert match_rule(rule, _request(uri="/x/admin/y")) is True
    assert match_rule(rule, _request(uri="/x/root/y")) is False


def test_bad_regex_is_a_non_match():
    rule = parse_rule(_rule(operator="regex", pattern="("))
    assert match_rule(rule, _request(uri="/admin")) is False
    good = parse_rule(_rule(operator="regex", pattern=r"^/ad.*n$"))
    assert match_rule(good, _request(uri="/admin")) is True


def test_header_match_uses_folded_name():
    rule = parse_rule(_rule(field="header:X-Token", operator="equals", pattern="abc"))
    assert match_rule(rule, _request(headers={"x-TOKEN": "abc"})) is True
    assert match_rule(rule, _request(headers={"x-token": "ABC"})) is False


# --- evaluation semantics ---------------------------------------------------

def test_no_match_defaults_to_pass():
    rule = parse_rule(_rule(pattern="/admin"))
    result = evaluate([rule], _request(uri="/home"))
    assert result == {"allowed": True, "action": "pass", "rule": None}


def test_count_continues_and_terminates_as_count():
    count_rule = parse_rule(_rule(rule_id="c1", action="count", score=3))
    result = evaluate([count_rule], _request())
    assert result == {"allowed": False, "action": "count", "rule": "c1"}


def test_count_does_not_stop_later_block():
    count_rule = parse_rule(_rule(rule_id="c1", priority=1, action="count"))
    block_rule = parse_rule(_rule(rule_id="b1", priority=2, action="block"))
    result = evaluate([count_rule, block_rule], _request())
    assert result["action"] == "block"
    assert result["rule"] == "b1"


def test_count_does_not_stop_later_allow():
    count_rule = parse_rule(_rule(rule_id="c1", priority=1, action="count"))
    allow_rule = parse_rule(_rule(rule_id="a1", priority=2, action="allow", pattern="/admin"))
    result = evaluate([count_rule, allow_rule], _request())
    assert result["action"] == "allow"
    assert result["allowed"] is True


def test_same_priority_keeps_declaration_order_not_id_order():
    first = parse_rule(_rule(rule_id="zzz", priority=5, action="block"))
    second = parse_rule(_rule(rule_id="aaa", priority=5, action="allow"))
    result = evaluate([first, second], _request())
    assert result["action"] == "block"
    result_reversed = evaluate([second, first], _request())
    assert result_reversed["action"] == "allow"


def test_priority_is_ascending_across_groups():
    low = parse_rule(_rule(rule_id="low", priority=100, action="allow"))
    high = parse_rule(_rule(rule_id="high", priority=1, action="block"))
    result = evaluate([low, high], _request())
    assert result["action"] == "block"
    assert result["rule"] == "high"


def test_repeated_evaluation_is_deterministic():
    rules = [parse_rule(_rule(rule_id=f"r{i}", priority=i + 1, action="count")) for i in range(5)]
    request = _request()
    first = evaluate(rules, request)
    second = evaluate(rules, request)
    assert first == second
    assert score_request(rules, request) == score_request(rules, request)


# --- scoring ----------------------------------------------------------------

def test_score_covers_every_action_that_matches():
    rules = [
        parse_rule(_rule(rule_id="b", action="block", score=7)),
        parse_rule(_rule(rule_id="c", action="count", score=11)),
        parse_rule(_rule(rule_id="a", action="allow", score=13)),
    ]
    # block terminates the verdict first, but scoring is independent of action.
    assert score_request(rules, _request()) == 31


def test_score_ignores_non_matching_rules():
    rules = [
        parse_rule(_rule(rule_id="hit", score=4)),
        parse_rule(_rule(rule_id="miss", pattern="/nope", score=9)),
    ]
    assert score_request(rules, _request()) == 4


# --- request immutability ---------------------------------------------------

def test_matching_does_not_mutate_the_request():
    rule = parse_rule(_rule(field="header:X-Token"))
    request = _request(headers={"X-Token": " abc "})
    snapshot = copy.deepcopy(request)
    match_rule(rule, request)
    evaluate([rule], request)
    score_request([rule], request)
    assert request == snapshot


# --- pipeline ---------------------------------------------------------------

def test_pipeline_rejects_skips_and_repeats():
    ctx = new_eval()
    assert advance(ctx, "matched", []) is False
    assert advance(ctx, "normalized", []) is True
    assert advance(ctx, "normalized", []) is False
    assert advance(ctx, "matched", []) is True


def test_abort_returns_to_the_previous_checkpoint():
    ctx = new_eval()
    advance(ctx, "normalized", [_request()])
    advance(ctx, "matched", [{"allowed": True, "action": "pass", "rule": None}])
    assert ctx["stage"] == "matched"
    abort(ctx, "rollback")
    assert ctx["stage"] == "normalized"
    assert ctx["results"] is None
    assert ctx["requests"] == [_request()]
    assert ctx["audit"][-1] == "abort:rollback"


def test_abort_at_idle_stays_at_idle():
    ctx = new_eval()
    abort(ctx)
    assert ctx["stage"] == "idle"


# --- batch run --------------------------------------------------------------

def test_run_waf_summary_and_scores_end_to_end():
    rules = [
        parse_rule(_rule(rule_id="block", pattern="/admin", action="block", score=2)),
        parse_rule(_rule(rule_id="count", pattern="/admin", action="count", score=5)),
    ]
    report = run_waf(rules, [_request(uri="/admin"), _request(uri="/home")])
    assert report["stage"] == "logged"
    assert report["results"][0]["action"] == "block"
    assert report["results"][1]["action"] == "pass"
    assert report["scores"] == [7, 0]
    assert report["summary"]["blocked"] == 1
    assert report["summary"]["allowed"] == 1
    assert report["summary"]["counted"] == 0
    assert report["summary"]["score"] == 7
