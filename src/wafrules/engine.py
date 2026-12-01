"""WAF rule parsing, matching, scoring and batch evaluation."""

from __future__ import annotations

import copy
import re

STAGES = ("idle", "normalized", "matched", "scored", "logged")
_FIELDS = ("uri", "method", "body")
_OPERATORS = ("equals", "prefix", "contains", "regex")
_ACTIONS = ("allow", "block", "count")
_EVAL_FIELDS = ("requests", "results", "scores", "summary")


def parse_rule(raw):
    """Validate one rule definition."""
    if not isinstance(raw, dict):
        return None
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id or len(rule_id) > 64:
        return None
    priority = raw.get("priority")
    if not isinstance(priority, int) or isinstance(priority, bool):
        return None
    if priority < 1 or priority > 1000:
        return None
    field = raw.get("field")
    if not isinstance(field, str) or not field:
        return None
    if field in _FIELDS:
        pass
    elif field.startswith("header:") and field.split(":", 1)[1].strip():
        pass
    else:
        return None
    operator = raw.get("operator")
    if operator not in _OPERATORS:
        return None
    pattern = raw.get("pattern")
    if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
        return None
    action = raw.get("action")
    if action not in _ACTIONS:
        return None
    score = raw.get("score", 0)
    if not isinstance(score, int) or isinstance(score, bool) or score < 0:
        return None
    return {
        "id": rule_id,
        "priority": priority,
        "field": field,
        "pattern": pattern,
        "operator": operator,
        "action": action,
        "score": score,
    }


def normalize_headers(headers):
    """Fold header names to lowercase, strip values and keep the last duplicate."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        return None
    out = {}
    for raw_key, raw_value in headers.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            return None
        key = raw_key.strip().lower()
        if not key:
            return None
        out[key] = raw_value.strip()
    return out


def match_rule(rule, request):
    """Return True when a request satisfies the rule condition."""
    if not isinstance(rule, dict) or not isinstance(request, dict):
        return False
    field = rule.get("field")
    headers = normalize_headers(request.get("headers") or {})
    if headers is None:
        return False
    if field == "uri":
        value = request.get("uri")
    elif field == "method":
        value = request.get("method")
    elif field == "body":
        value = request.get("body", "")
    elif isinstance(field, str) and field.startswith("header:"):
        name = field.split(":", 1)[1].strip().lower()
        value = headers.get(name)
    else:
        return False
    if not isinstance(value, str):
        return False
    pattern = rule.get("pattern")
    if not isinstance(pattern, str):
        return False
    operator = rule.get("operator")
    if operator == "equals":
        return value == pattern
    if operator == "prefix":
        return value.startswith(pattern)
    if operator == "contains":
        return pattern in value
    if operator == "regex":
        try:
            return re.search(pattern, value) is not None
        except re.error:
            return False
    return False


def evaluate(rules, request):
    """Evaluate rules in priority order and return the terminal outcome."""
    if not isinstance(rules, list):
        return {"allowed": False, "action": "invalid", "rule": None}
    # Stable sort: ascending priority, declaration order kept within a priority.
    ordered = sorted(
        (rule for rule in rules if isinstance(rule, dict)),
        key=lambda rule: rule.get("priority", 0),
    )
    counted = None
    for rule in ordered:
        if not match_rule(rule, request):
            continue
        action = rule.get("action")
        if action == "block":
            return {"allowed": False, "action": "block", "rule": rule.get("id")}
        if action == "allow":
            return {"allowed": True, "action": "allow", "rule": rule.get("id")}
        if action == "count":
            counted = rule
            continue
        return {"allowed": False, "action": "invalid", "rule": rule.get("id")}
    if counted is not None:
        return {"allowed": False, "action": "count", "rule": counted.get("id")}
    return {"allowed": True, "action": "pass", "rule": None}


def score_request(rules, request):
    """Sum scores of every rule that matches the request, regardless of action."""
    if not isinstance(rules, list):
        return None
    total = 0
    for rule in rules:
        if not isinstance(rule, dict):
            return None
        if match_rule(rule, request):
            total += rule.get("score", 0) or 0
    return total


def new_eval():
    """Create a fresh batch evaluation context at the idle stage."""
    return {
        "stage": "idle",
        "requests": None,
        "results": None,
        "scores": None,
        "summary": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(ctx):
    return {
        "stage": ctx["stage"],
        "requests": copy.deepcopy(ctx["requests"]),
        "results": copy.deepcopy(ctx["results"]),
        "scores": copy.deepcopy(ctx["scores"]),
        "summary": copy.deepcopy(ctx["summary"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward along the WAF batch pipeline."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx.get("stage", "idle"))
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + stage)
        return False
    if stage == "normalized":
        if not isinstance(payload, list):
            return False
    elif stage == "matched":
        if not isinstance(payload, list):
            return False
    elif stage == "scored":
        if not isinstance(payload, list):
            return False
    elif stage == "logged":
        if not isinstance(payload, dict):
            return False
    ctx["checkpoint"] = _snapshot(ctx)
    if stage == "normalized":
        ctx["requests"] = copy.deepcopy(payload)
    elif stage == "matched":
        ctx["results"] = copy.deepcopy(payload)
    elif stage == "scored":
        ctx["scores"] = copy.deepcopy(payload)
    elif stage == "logged":
        ctx["summary"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    return True


def abort(ctx, reason="abort"):
    """Restore the checkpoint recorded before the last batch stage."""
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint") or {}
    ctx["stage"] = checkpoint.get("stage", "idle")
    for field in _EVAL_FIELDS:
        ctx[field] = copy.deepcopy(checkpoint.get(field))
    ctx["audit"].append("abort:" + str(reason))
    return ctx


def run_waf(rules, requests):
    """Evaluate a batch of requests and seal an audit summary."""
    ctx = new_eval()
    if not isinstance(requests, list):
        return {"stage": ctx["stage"], "reason": "invalid-requests", "results": [], "scores": [], "audit": []}
    normalized = []
    for request in requests:
        if not isinstance(request, dict):
            return {"stage": ctx["stage"], "reason": "invalid-request", "results": [], "scores": [], "audit": list(ctx["audit"])}
        headers = normalize_headers(request.get("headers") or {})
        if headers is None:
            return {"stage": ctx["stage"], "reason": "invalid-headers", "results": [], "scores": [], "audit": list(ctx["audit"])}
        clone = copy.deepcopy(request)
        clone["headers"] = headers
        normalized.append(clone)
    advance(ctx, "normalized", normalized)
    results = [evaluate(rules, request) for request in normalized]
    advance(ctx, "matched", results)
    scores = [score_request(rules, request) for request in normalized]
    advance(ctx, "scored", scores)
    summary = {
        "requests": len(normalized),
        "blocked": sum(1 for item in results if item["action"] == "block"),
        "allowed": sum(1 for item in results if item["allowed"]),
        "counted": sum(1 for item in results if item["action"] == "count"),
        "score": sum(item for item in scores if isinstance(item, int)),
    }
    advance(ctx, "logged", summary)
    return {"stage": ctx["stage"], "reason": "ok", "results": results, "scores": scores, "summary": summary, "audit": list(ctx["audit"])}
