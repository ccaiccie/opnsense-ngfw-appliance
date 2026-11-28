"""Fixed-schema journal events; never serialize HTTP or policy objects."""
import json
import re
from datetime import datetime, timezone


RESULTS = {
    "candidate.save": {"draft"},
    "candidate.restore": {"draft"},
    "management.trial.start": {"pending"},
    "management.trial.confirm": {"applied"},
    "management.trial.rollback": {"rolled_back", "rollback_error"},
    "auth.password.rotate": {"changed"},
}


def emit(action, result, actor, revision=None):
    if (result not in RESULTS[action] or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", actor)
            or (action == "auth.password.rotate" and revision is not None)
            or (action != "auth.password.rotate" and (type(revision) is not int or revision < 0))):
        raise ValueError("Invalid audit event.")
    event = {
        "schema": "ngfw-management-audit.v1",
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "actor": actor,
        "revision": revision,
        "action": action,
        "result": result,
    }
    try:
        print(json.dumps(event, separators=(",", ":")), flush=True)
    except OSError:
        # Journal failure cannot turn an already-completed change into a failed response.
        pass
