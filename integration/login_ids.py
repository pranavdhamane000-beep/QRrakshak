"""Keep login identifiers consistent across analysis, persistence and correlation."""

import hashlib
import json
from typing import Any, Mapping

from module_c.utils import is_missing


def with_login_ids(event: Mapping[str, Any], *, stored_id: str | None = None) -> dict[str, Any]:
    """Fill missing IDs without changing the input or replacing supplied identifiers."""
    login_id = event.get("login_id")
    event_id = event.get("event_id")
    if is_missing(login_id):
        login_id = stored_id or event_id
    if is_missing(login_id):
        # Hash the original payload exactly as earlier SQLite writers did.
        encoded = json.dumps(event, sort_keys=True, default=str).encode("utf-8")
        login_id = "LOGIN-AUTO-" + hashlib.sha256(encoded).hexdigest()[:12]
    if is_missing(event_id):
        event_id = login_id
    return {**event, "login_id": str(login_id).strip(), "event_id": str(event_id).strip()}
