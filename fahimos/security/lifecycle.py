"""Finding states and who may move a finding between them."""
OPEN, CONFIRMED, ASSIGNED, IN_PROGRESS = "Open", "Confirmed", "Assigned", "In Progress"
PENDING_REVIEW, PENDING_VERIFICATION, RESOLVED = "Pending Review", "Pending Verification", "Resolved"
REOPENED, FALSE_POSITIVE, ACCEPTED_RISK = "Reopened", "False Positive", "Accepted Risk"
STATES = [OPEN, CONFIRMED, ASSIGNED, IN_PROGRESS, PENDING_REVIEW, PENDING_VERIFICATION, RESOLVED, REOPENED, FALSE_POSITIVE, ACCEPTED_RISK]
ACTIVE = {OPEN, CONFIRMED, ASSIGNED, IN_PROGRESS, PENDING_REVIEW, PENDING_VERIFICATION, REOPENED}
CLOSED = {RESOLVED, FALSE_POSITIVE, ACCEPTED_RISK}
SEVERITIES = ["critical", "high", "medium", "low", "info"]

# Manual transitions. Resolved is never manual: only a verification run that no longer sees the
# problem can resolve a finding. Reopened is set by the system when a closed finding reappears,
# by a human, or when an accepted risk expires.
HUMAN = {
    OPEN: {CONFIRMED, ASSIGNED, IN_PROGRESS, FALSE_POSITIVE, ACCEPTED_RISK},
    CONFIRMED: {ASSIGNED, IN_PROGRESS, FALSE_POSITIVE, ACCEPTED_RISK, OPEN},
    ASSIGNED: {IN_PROGRESS, CONFIRMED, OPEN, FALSE_POSITIVE, ACCEPTED_RISK},
    IN_PROGRESS: {PENDING_REVIEW, ASSIGNED, CONFIRMED, FALSE_POSITIVE, ACCEPTED_RISK},
    PENDING_REVIEW: {PENDING_VERIFICATION, IN_PROGRESS},          # approve / send back
    PENDING_VERIFICATION: {IN_PROGRESS},
    REOPENED: {CONFIRMED, ASSIGNED, IN_PROGRESS, FALSE_POSITIVE, ACCEPTED_RISK},
    RESOLVED: {REOPENED},
    FALSE_POSITIVE: {REOPENED},
    ACCEPTED_RISK: {REOPENED},
}
# Agents work findings; they never triage away, approve, accept risk or close.
AGENT = {
    OPEN: {IN_PROGRESS}, CONFIRMED: {IN_PROGRESS}, ASSIGNED: {IN_PROGRESS}, REOPENED: {IN_PROGRESS},
    IN_PROGRESS: {PENDING_REVIEW},
}
NEEDS_REASON = {FALSE_POSITIVE, ACCEPTED_RISK, REOPENED, IN_PROGRESS}


def allowed(kind, current, target):
    table = HUMAN if kind == "human" else AGENT
    return target in table.get(current, set())


def severity_from_cvss(score):
    if score is None:
        return None
    s = float(score)
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "info"


def norm_severity(value, cvss=None):
    v = str(value or "").strip().lower()
    alias = {"crit": "critical", "error": "high", "warning": "medium", "warn": "medium", "moderate": "medium",
             "note": "low", "informational": "info", "information": "info", "unknown": "info", "negligible": "info",
             "fail": "high", "negative": "info", "none": "info"}
    v = alias.get(v, v)
    if v in SEVERITIES:
        return v
    return severity_from_cvss(cvss) or "info"
