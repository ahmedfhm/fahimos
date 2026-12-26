"""Restoration exercise with operator review and bounded local evidence."""
from .store import check_text
FIELDS={"system","backup","environment","steps","target_minutes","actual_minutes","integrity","issues","decision","next_review"}
def record(ws,aid,version,data):
    if set(data)!=FIELDS:raise ValueError("Invalid restoration record fields")
    for k in FIELDS-{"target_minutes","actual_minutes"}:check_text(data[k],300)
    for k in ("target_minutes","actual_minutes"):
        if type(data[k])!=int or not 0<=data[k]<=525600:raise ValueError("Invalid duration")
    from datetime import date
    date.fromisoformat(data["next_review"])
    if data["decision"] not in ("pass","fail","pending"):raise ValueError("Invalid decision")
    if data["decision"]=="pass" and data["actual_minutes"]>data["target_minutes"]:raise ValueError("Recovery target missed")
    import json
    evidence=json.dumps(data,ensure_ascii=False)
    ws.update(aid,"BC-01",version,"operator","Restoration exercise reviewed",{"evidence":evidence,"expires":data["next_review"],"result":data["decision"],"state":"done" if data["decision"]=="pass" else "in_review"})
