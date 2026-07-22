"""Allowlisted simulation-only response adapters."""

from __future__ import annotations

from typing import Any, Callable

from .store import WorkflowStore


class MockDisableAccount:
    name = "mock_disable_account"
    action_type = "disable_account"

    def execute(self, store: WorkflowStore, context: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        account = context.get("account")
        if not account:
            raise ValueError("disable_account requires an account")
        before = store.mock_account(account)
        after = store.disable_mock_account(account)
        return before, after


class MockIsolateHost:
    name = "mock_isolate_host"
    action_type = "isolate_host"

    def execute(self, store: WorkflowStore, context: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        asset_id = context.get("asset_id")
        if not asset_id:
            raise ValueError("isolate_host requires an asset_id")
        before = store.mock_asset(asset_id)
        after = store.isolate_mock_asset(asset_id)
        return before, after


class MockCreateTicket:
    name = "mock_create_ticket"
    action_type = "create_ticket"

    def execute(self, store: WorkflowStore, context: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        finding_id = context["finding_id"]
        before = {"finding_id": finding_id, "ticket_status": "absent"}
        ticket = store.upsert_ticket(finding_id, context["title"], "open")
        after = {"ticket_id": ticket["ticket_id"], "ticket_status": ticket["status"]}
        return before, after


ADAPTERS: dict[str, Callable[[], Any]] = {
    MockDisableAccount.name: MockDisableAccount,
    MockIsolateHost.name: MockIsolateHost,
    MockCreateTicket.name: MockCreateTicket,
}


def get_adapter(name: str) -> Any:
    adapter = ADAPTERS.get(name)
    if not adapter:
        raise ValueError(f"adapter is not allowlisted: {name}")
    return adapter()
