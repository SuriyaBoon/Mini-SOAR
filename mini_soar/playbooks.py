"""Versioned, allowlisted response playbooks."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


PLAYBOOKS: dict[str, dict[str, Any]] = {
    "brute_force": {
        "playbook_id": "PB-BF-001",
        "version": 1,
        "minimum_severity": "high",
        "allowed_roles": ["security_responder", "security_manager"],
        "approval_ttl_minutes": 30,
        "max_attempts": 2,
        "actions": [
            {"type": "disable_account", "adapter": "mock_disable_account"},
            {"type": "create_ticket", "adapter": "mock_create_ticket"},
        ],
    },
    "privilege_escalation": {
        "playbook_id": "PB-PE-001",
        "version": 1,
        "minimum_severity": "high",
        "allowed_roles": ["security_manager"],
        "approval_ttl_minutes": 30,
        "max_attempts": 2,
        "actions": [
            {"type": "create_ticket", "adapter": "mock_create_ticket"},
        ],
    },
    "malware": {
        "playbook_id": "PB-ML-001",
        "version": 1,
        "minimum_severity": "high",
        "allowed_roles": ["security_manager"],
        "approval_ttl_minutes": 30,
        "max_attempts": 2,
        "actions": [
            {"type": "isolate_host", "adapter": "mock_isolate_host"},
            {"type": "create_ticket", "adapter": "mock_create_ticket"},
        ],
    },
}


def match_playbook(kind: str) -> dict[str, Any] | None:
    playbook = PLAYBOOKS.get(kind)
    return deepcopy(playbook) if playbook else None


def get_playbook(playbook_id: str) -> dict[str, Any]:
    for playbook in PLAYBOOKS.values():
        if playbook["playbook_id"] == playbook_id:
            return deepcopy(playbook)
    raise KeyError(f"unknown playbook: {playbook_id}")
