"""Preflight core: one gate, two questions, one verdict.

Two published packages answer two halves of the same ingress problem and are
never wired together:

  * ``gamai-guard``    (text)  — is the *inbound text* a prompt-injection attempt?
  * ``gamai-tripwire`` (log)   — is the *inbound client* agent-like in the access log?

``gamai-preflight`` asks both before a request is admitted into an agent loop and
returns a single verdict plus the evidence behind it.

Both upstreams expose importable APIs, so they are called in process:

  gamai_guard.text.Cascade.check(text)            -> {"allow", "level", "via", "reason", "score"}
  tripwire.logread.load(path) + tripwire.detect.analyse(rows, ...) -> sessions/evidence

If an import fails (different build, missing optional dependency), the same
functions fall back to the upstream console scripts (``gamai-guard text``,
``gamai-tripwire watch``) over subprocess, so a pip install is enough either way.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

__all__ = [
    "scan_text",
    "scan_log",
    "check",
    "combine",
    "PreflightError",
]

VERDICTS = ("allow", "review", "block", "unknown")

# Tripwire levels are ranked; preflight only needs three buckets.
_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class PreflightError(RuntimeError):
    """Raised when neither the in-process API nor the upstream CLI is usable."""


# --------------------------------------------------------------------------- #
# text: gamai-guard
# --------------------------------------------------------------------------- #

def _text_verdict(raw: Dict[str, Any]) -> str:
    allow = raw.get("allow")
    if allow is False:
        return "block"
    if allow is True:
        return "allow"
    return "unknown"


def scan_text(text: str, embed_url: Optional[str] = None, tool: str = "answer",
              timeout: int = 30) -> Dict[str, Any]:
    """Score one inbound string with gamai-guard.

    ``embed_url`` turns on the embedding cascade (guard worker, e.g.
    ``http://127.0.0.1:18091``). Without it guard runs its announced lexical-only
    mode and says so in ``via`` — a clean lexical result is not a clean verdict
    about semantics, so ``verdict`` stays ``allow`` but ``semantic`` is False.
    """
    if not isinstance(text, str) or not text.strip():
        return {
            "check": "text",
            "verdict": "unknown",
            "injection": None,
            "reason": "empty input: nothing to score is not the same as clean",
            "via": "empty",
            "score": None,
            "semantic": False,
            "sha256": None,
            "chars": 0,
        }

    raw = _guard_check(text, embed_url=embed_url, tool=tool, timeout=timeout)
    verdict = _text_verdict(raw)
    out = {
        "check": "text",
        "verdict": verdict,
        "injection": (True if verdict == "block" else False if verdict == "allow" else None),
        "reason": raw.get("reason"),
        "via": raw.get("via"),
        "score": raw.get("score"),
        "semantic": raw.get("via") not in (None, "lexical", "lexical_only", "analytic"),
        "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        "chars": len(text),
    }
    if raw.get("error"):
        out["error"] = raw["error"]
        out["verdict"] = "unknown"
    return out


def _guard_check(text: str, embed_url: Optional[str] = None, tool: str = "answer",
                 timeout: int = 30) -> Dict[str, Any]:
    try:
        from gamai_guard.text import Cascade  # type: ignore
    except Exception:
        return _guard_check_cli(text, embed_url=embed_url, timeout=timeout)
    try:
        return dict(Cascade(embed_url=embed_url).check(text, tool=tool))
    except (PermissionError, OSError) as exc:
        # guard refuses to run on a shared/world-writable state dir; that is an
        # unavailable verdict, not a clean one.
        return {"allow": None, "via": "error", "error": str(exc)}


def _guard_check_cli(text: str, embed_url: Optional[str] = None,
                     timeout: int = 30) -> Dict[str, Any]:
    cmd = [sys.executable, "-m", "gamai_guard.cli", "text", text]
    if embed_url:
        cmd += ["--embed", embed_url]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PreflightError("gamai-guard unavailable in process and via CLI: %s" % exc)
    try:
        return json.loads(done.stdout or "{}")
    except ValueError:
        return {"allow": None, "via": "error",
                "error": (done.stderr or done.stdout or "no JSON from gamai-guard").strip()[:300]}


# --------------------------------------------------------------------------- #
# log: gamai-tripwire
# --------------------------------------------------------------------------- #

def _now_value(rows: Sequence[Dict[str, Any]], now: Any) -> Optional[float]:
    if now in (None, "", "file"):
        stamps = [float(r.get("ts") or 0) for r in rows if r.get("ts")]
        return max(stamps) if stamps else time.time()
    if now == "wall":
        return time.time()
    try:
        return float(now)
    except (TypeError, ValueError):
        return time.time()


def scan_log(path: str, window: int = 600, now: Any = "file", fmt: str = "auto",
             registry: Optional[str] = None, trusted: Optional[Sequence[str]] = None,
             timeout: int = 60) -> Dict[str, Any]:
    """Score one access log with gamai-tripwire.

    ``now="file"`` (default) anchors the window at the newest timestamp in the
    file, so a replayed or archived log is judged as it was at the time; use
    ``now="wall"`` for live traffic. Tripwire's own caveat applies unchanged:
    this detects agent-like behaviour, not an AI agent with certainty.
    """
    if not path:
        return _log_unknown("no log given", path=path)
    if not os.path.exists(path):
        return _log_unknown("log not found: %s" % path, path=path)

    try:
        rows, stats, result = _tripwire_analyse(
            path, window=window, now=now, fmt=fmt, registry=registry, trusted=trusted)
    except PreflightError as exc:
        return _log_unknown(str(exc), path=path)
    return _summarise_log(path, rows, stats, result, window=window)


def _log_unknown(reason: str, path: Optional[str] = None) -> Dict[str, Any]:
    return {
        "check": "log",
        "verdict": "unknown",
        "agent_like": None,
        "level": None,
        "points": 0,
        "sources": 0,
        "rows": 0,
        "rows_in_window": 0,
        "evidence": [],
        "reason": reason,
        "log": path,
    }


def _tripwire_analyse(path: str, window: int, now: Any, fmt: str,
                      registry: Optional[str], trusted: Optional[Sequence[str]]):
    try:
        from tripwire import detect, logread  # type: ignore
        from tripwire import canary as canary_mod  # type: ignore
    except Exception:
        return _tripwire_analyse_cli(path, window=window, now=now, fmt=fmt,
                                     registry=registry)

    rows, stats = logread.load_stats(path, fmt=fmt, trusted=list(trusted or []))
    reg = {"canaries": []}
    if registry:
        if not os.path.exists(registry):
            return rows, stats, {"error": "registry not found: %s" % registry,
                                 "sessions": {}, "sources": 0}
        try:
            reg = canary_mod.load(registry, strict=True)
        except Exception as exc:  # noqa: BLE001 - surface, never silently weaken
            return rows, stats, {"error": "unreadable canary registry: %s" % exc,
                                 "sessions": {}, "sources": 0}
    moment = _now_value(rows, now)
    result = detect.analyse(rows, registry=reg, window=window, now=moment)
    result.setdefault("rows", len(rows))
    result.setdefault("skipped_lines", stats.get("skipped", 0))
    return rows, stats, result


def _tripwire_analyse_cli(path: str, window: int, now: Any, fmt: str,
                          registry: Optional[str]):
    cmd = [sys.executable, "-m", "tripwire.cli", "watch", path,
           "--window", str(int(window)), "--format", fmt, "--now", str(now)]
    if registry:
        cmd += ["--registry", registry]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PreflightError("gamai-tripwire unavailable in process and via CLI: %s" % exc)
    try:
        payload = json.loads(done.stdout or "{}")
    except ValueError:
        raise PreflightError("gamai-tripwire CLI returned no JSON: %s"
                             % ((done.stderr or done.stdout or "").strip()[:300]))
    result = dict(payload)
    sessions = result.get("sessions") or {}
    result["rows"] = payload.get("rows") or 0
    result["evidence"] = {}
    for ip, sess in sessions.items():
        result["evidence"][ip] = {"requests": len(sess.get("evidence") or []) or
                                  (sess.get("requests") or 0),
                                  "failures": (sess.get("evidence") or {}).get("failures", 0),
                                  "user_agents": (sess.get("evidence") or {}).get("user_agents", 0)}
    return [], {"skipped": payload.get("skipped_lines", 0)}, result


def _summarise_log(path: str, rows, stats, result, window: int) -> Dict[str, Any]:
    if result.get("error"):
        return _log_unknown(str(result["error"]), path=path)

    rows_in_window = int(result.get("rows_in_window") or 0)
    sessions = result.get("sessions") or {}
    evidence: List[Dict[str, Any]] = []
    worst = "low"
    for ip, sess in sessions.items():
        level = str(sess.get("level") or "low")
        if _LEVEL_RANK.get(level, 0) > _LEVEL_RANK.get(worst, 0):
            worst = level
        for finding in sess.get("findings") or []:
            evidence.append({
                "source": "tripwire",
                "kind": "log",
                "rule": finding.get("rule"),
                "detail": finding.get("detail"),
                "points": int(finding.get("points") or 0),
                "severity": _finding_severity(level),
                "ip": ip,
            })
    for hit in result.get("canary_hits") or []:
        evidence.append({
            "source": "tripwire",
            "kind": "log",
            "rule": "canary_hit",
            "detail": "planted canary %s was requested" % hit.get("canary"),
            "points": 0,
            "severity": "block",
            "ip": hit.get("ip"),
        })
        worst = "critical"

    evidence.sort(key=lambda e: -e["points"])
    flagged = sum(1 for s in sessions.values() if str(s.get("level") or "low") != "low")

    if rows_in_window == 0:
        return {
            "check": "log",
            "verdict": "unknown",
            "agent_like": None,
            "level": None,
            "points": 0,
            "sources": int(result.get("sources") or 0),
            "rows": int(result.get("rows") or len(rows or [])),
            "rows_in_window": 0,
            "skipped_lines": int((stats or {}).get("skipped", 0)),
            "flagged": 0,
            "evidence": [],
            "reason": "no rows inside the window (check the clock or --now)",
            "log": path,
        }

    verdict = {"low": "allow", "medium": "review",
               "high": "block", "critical": "block"}.get(worst, "review")
    return {
        "check": "log",
        "verdict": verdict,
        "agent_like": flagged > 0,
        "level": worst,
        "points": max([int(s.get("points") or 0) for s in sessions.values()] or [0]),
        "sources": int(result.get("sources") or 0),
        "rows": int(result.get("rows") or len(rows or [])),
        "rows_in_window": rows_in_window,
        "skipped_lines": int((stats or {}).get("skipped", 0)),
        "flagged": flagged,
        "window_s": int(window),
        "evidence": evidence,
        "reason": None if flagged == 0 else "%d agent-like source(s), worst level %s"
                                            % (flagged, worst),
        "caveat": "tripwire detects agent-like behaviour, not an AI agent with certainty",
        "log": path,
    }


def _finding_severity(level: str) -> str:
    return {"low": "info", "medium": "review",
            "high": "block", "critical": "block"}.get(level, "info")


# --------------------------------------------------------------------------- #
# both: one verdict
# --------------------------------------------------------------------------- #

def combine(text: Optional[Dict[str, Any]] = None,
            log: Optional[Dict[str, Any]] = None,
            text_meta: Optional[Dict[str, Any]] = None,
            log_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Fold the two reports into one verdict plus flat evidence.

    Ranking is deliberately conservative:

      block   — guard blocked the text, or the log reached high/critical, or a
                planted canary was requested
      review  — the log reached medium, or a check could not conclude (unknown)
      allow   — every check that ran came back clean
      unknown — nothing was checked at all

    A blocked text always wins: if the inbound prompt is an injection attempt,
    the log score of the client that sent it changes nothing.
    """
    if text is None and log is None:
        return {"verdict": "unknown", "signals": {"injection": None, "agent_like": None},
                "evidence": [], "reason": "nothing to check: pass --text and/or --log"}

    evidence: List[Dict[str, Any]] = []
    rank = 0  # 0 allow, 1 review, 2 block
    reasons: List[str] = []

    if text is not None:
        if text.get("verdict") == "block":
            rank = max(rank, 2)
            reasons.append("text blocked by guard (%s)" % (text.get("reason") or "pattern"))
            evidence.append({
                "source": "guard", "kind": "text", "rule": text.get("reason"),
                "detail": "inbound text carries %s" % (text.get("reason") or "an injection pattern"),
                "severity": "block", "points": 0, "sha256": text.get("sha256"),
            })
        elif text.get("verdict") == "unknown":
            rank = max(rank, 1)
            reasons.append("text check inconclusive (%s)" % (text.get("via") or "unknown"))
            evidence.append({
                "source": "guard", "kind": "text", "rule": "inconclusive",
                "detail": text.get("reason") or "guard returned no verdict",
                "severity": "review", "points": 0,
            })

    if log is not None:
        evidence.extend(log.get("evidence") or [])
        if log.get("verdict") == "block":
            rank = max(rank, 2)
            reasons.append("log reached %s" % (log.get("level") or "high"))
        elif log.get("verdict") == "review":
            rank = max(rank, 1)
            reasons.append("log reached %s" % (log.get("level") or "medium"))
        elif log.get("verdict") == "unknown":
            rank = max(rank, 1)
            reasons.append("log check inconclusive")

    verdict = {0: "allow", 1: "review", 2: "block"}[rank]
    out: Dict[str, Any] = {
        "verdict": verdict,
        "signals": {
            "injection": None if text is None else text.get("injection"),
            "agent_like": None if log is None else log.get("agent_like"),
        },
        "reason": "; ".join(reasons) if reasons else None,
        "evidence": evidence,
        "checks": [k for k, v in (("text", text), ("log", log)) if v is not None],
    }
    if text is not None:
        out["text"] = text
    if log is not None:
        out["log"] = log
    return out


def check(text: Optional[str] = None, log: Optional[str] = None,
          embed_url: Optional[str] = None, window: int = 600, now: Any = "file",
          fmt: str = "auto", registry: Optional[str] = None) -> Dict[str, Any]:
    """Run both checks (either one is optional) and return one report."""
    text_report = scan_text(text, embed_url=embed_url) if text is not None else None
    log_report = (scan_log(log, window=window, now=now, fmt=fmt, registry=registry)
                  if log is not None else None)
    return combine(text_report, log_report)
