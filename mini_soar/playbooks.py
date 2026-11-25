"""Validated, versioned, allowlisted response playbooks."""

from __future__ import annotations

import json
from copy import deepcopy
from importlib import resources
from typing import Any


def _config_text() -> str:
    resource = resources.files("mini_soar").joinpath("data").joinpath("response-playbooks.json")
    return resource.read_text(encoding="utf-8")
REQUIRED_FIELDS = {
    "playbook_id", "version", "trigger", "minimum_severity", "allowed_roles",
    "approval_ttl_minutes", "max_attempts", "actions",
}


def _load_playbooks() -> dict[str, dict[str, Any]]:
    payload = json.loads(_config_text())
    if payload.get("environment") != "synthetic-lab" or payload.get("dry_run_only") is not True:
        raise ValueError("playbook configuration must be synthetic-lab and dry-run-only")

    indexed: dict[str, dict[str, Any]] = {}
    for playbook in payload.get("playbooks", []):
        if not isinstance(playbook, dict) or REQUIRED_FIELDS - set(playbook):
            raise ValueError("playbook configuration is incomplete")
        trigger = playbook["trigger"]
        actions = playbook["actions"]
        if not isinstance(trigger, str) or not trigger or trigger in indexed:
            raise ValueError("playbook trigger must be unique and non-empty")
        if not isinstance(actions, list) or not actions or any(
            not isinstance(action, dict) or set(action) != {"type", "adapter"}
            for action in actions
        ):
            raise ValueError(f"playbook {trigger} has invalid actions")
        indexed[trigger] = deepcopy(playbook)
    if not indexed:
        raise ValueError("at least one playbook is required")
    return indexed


PLAYBOOKS = _load_playbooks()


def match_playbook(kind: str) -> dict[str, Any] | None:
    playbook = PLAYBOOKS.get(kind)
    return deepcopy(playbook) if playbook else None


def get_playbook(playbook_id: str) -> dict[str, Any]:
    for playbook in PLAYBOOKS.values():
        if playbook["playbook_id"] == playbook_id:
            return deepcopy(playbook)
    raise KeyError(f"unknown playbook: {playbook_id}")
