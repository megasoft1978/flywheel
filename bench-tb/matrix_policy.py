"""Deterministic selection gates for the internal Flywheel matrix."""

import math
import statistics


def _qpm(passes, seconds):
    return 60.0 * passes / seconds if seconds else 0.0


def _valid(rows):
    return bool(rows) and all(
        isinstance(row, dict)
        and row.get("status") in {"pass", "fail"}
        and all(
            type(row.get(key)) in (int, float)
            and math.isfinite(row[key])
            and row[key] > 0
            for key in ("agent_seconds", "trial_seconds")
        )
        for row in rows
    )


def wilson(successes, count):
    if count <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / count
    denom = 1 + z * z / count
    centre = (p + z * z / (2 * count)) / denom
    half = z * math.sqrt(p * (1 - p) / count + z * z / (4 * count * count)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def paired(control, candidate):
    keys_match = set(control) == set(candidate)
    rows_valid = keys_match and _valid(list(control.values())) and _valid(list(candidate.values()))
    if not rows_valid:
        return {"valid": False}
    cp = sum(row["status"] == "pass" for row in control.values())
    np = sum(row["status"] == "pass" for row in candidate.values())
    ca = sum(row["agent_seconds"] for row in control.values())
    na = sum(row["agent_seconds"] for row in candidate.values())
    ct = sum(row["trial_seconds"] for row in control.values())
    nt = sum(row["trial_seconds"] for row in candidate.values())
    wins = sum(candidate[k]["status"] == "pass" and control[k]["status"] != "pass" for k in control)
    losses = sum(control[k]["status"] == "pass" and candidate[k]["status"] != "pass" for k in control)
    cq, nq = _qpm(cp, ca), _qpm(np, na)
    ctq, ntq = _qpm(cp, ct), _qpm(np, nt)
    return {
        "valid": True, "delta": wins - losses, "wins": wins, "losses": losses,
        "ratio": nq / cq if cq else None, "candidate_passes": np, "control_passes": cp,
        "candidate_seconds": na, "control_seconds": ca,
        "candidate_qpm": nq, "control_qpm": cq,
        "candidate_trial_qpm": ntq, "control_trial_qpm": ctq,
        "pass_rate_candidate": np / len(candidate), "pass_rate_control": cp / len(control),
        "wilson_candidate": wilson(np, len(candidate)), "wilson_control": wilson(cp, len(control)),
        "median_agent_seconds_candidate": statistics.median(r["agent_seconds"] for r in candidate.values()),
        "p90_agent_seconds_candidate": _percentile([r["agent_seconds"] for r in candidate.values()], .9),
    }


def _percentile(values, fraction):
    ordered = sorted(values)
    return ordered[math.ceil(fraction * len(ordered)) - 1]


def screen_stop(stats, kind):
    if not stats.get("valid"):
        return "invalid provenance, timing, or unresolved infrastructure"
    if stats["delta"] <= -2:
        return "paired pass delta is at most -2"
    if stats["candidate_passes"] == 0 and stats["control_passes"] >= 2:
        return "candidate has zero passes while control has at least two"
    if kind == "looped" and stats["wins"] == 0 and stats["candidate_seconds"] >= 1.25 * stats["control_seconds"]:
        return "looped candidate has no candidate-only pass and uses at least 25% more time"
    ratio = stats["ratio"]
    if ratio is not None and stats["delta"] <= 0 and ratio < .85:
        return "quality is not ahead and QPM is below 85% of control"
    return None


def screen_promotes(stats):
    if not stats.get("valid") or screen_stop(stats, "standard"):
        return False
    if stats["control_passes"] == 0:
        return stats["candidate_passes"] >= 2 and stats["delta"] >= 2
    return (stats["delta"] >= 1 and stats["ratio"] >= 1.0) or (stats["delta"] >= 0 and stats["ratio"] >= 1.15)


def selection_eligible(stats):
    return bool(stats.get("valid") and stats["ratio"] is not None and stats["ratio"] >= 1.10 and stats["delta"] >= -1)


def confirm_promotes(selection_stats, confirm_stats, repeat_stats):
    return bool(
        selection_eligible(selection_stats)
        and confirm_stats.get("valid") and confirm_stats.get("ratio") is not None
        and confirm_stats["ratio"] >= 1.15 and confirm_stats["delta"] >= -2
        and repeat_stats.get("valid") and repeat_stats.get("ratio") is not None
        and repeat_stats["ratio"] > 1.0 and repeat_stats["delta"] >= -1
    )


def rank_finalist(candidates):
    eligible = [(cell, stats) for cell, stats in candidates.items() if selection_eligible(stats)]
    if not eligible:
        return None
    best_qpm = max(stats["candidate_qpm"] for _, stats in eligible)
    near = [(cell, stats) for cell, stats in eligible if stats["candidate_qpm"] >= .9 * best_qpm]
    return min(near, key=lambda item: (-item[1]["delta"], item[1]["candidate_seconds"],
                                      item[1].get("preference", 0), item[0]))[0]
