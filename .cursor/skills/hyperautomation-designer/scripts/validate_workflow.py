#!/usr/bin/env python3
"""Structural check for import-ready Hyperautomation workflow JSON.

Design-time only. A pass means the file matches the local envelope rules.
It does not call a tenant and does not prove the console will accept the import.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TRIGGER_TYPES = {
    "manual_trigger",
    "scheduled_trigger",
    "http_trigger",
    "email_trigger",
    "singularity_response_trigger",
    "snippet_trigger",
}

REQUIRED_ACTION_KEYS = (
    "client_data",
    "connection_id",
    "connection_name",
    "data",
    "description",
    "integration_id",
    "snippet_version_id",
    "snippet_workflow_id",
    "state",
    "tag",
    "type",
    "use_connection_name",
)


def _err(errors: list[str], message: str) -> None:
    errors.append(message)


def validate(doc: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["workflow JSON must be an object"]
    if "data" in doc and "actions" not in doc:
        return ['file is wrapped in "data"; console UI import expects top-level name, description, and actions']
    for key in ("name", "description", "actions"):
        if key not in doc:
            _err(errors, f"missing top-level key: {key}")
    actions = doc.get("actions")
    if not isinstance(actions, list) or not actions:
        _err(errors, "actions must be a non-empty array")
        return errors

    export_ids: list[object] = []
    by_id: dict[object, dict] = {}
    triggers = 0
    positions: list[tuple[object, object]] = []

    for index, item in enumerate(actions):
        if not isinstance(item, dict):
            _err(errors, f"actions[{index}] must be an object")
            continue
        for key in ("action", "export_id", "connected_to", "parent_action"):
            if key not in item:
                _err(errors, f"actions[{index}] missing {key}")
        export_id = item.get("export_id")
        if not isinstance(export_id, int) or isinstance(export_id, bool):
            _err(errors, f"actions[{index}] export_id must be an integer")
        elif export_id in by_id:
            _err(errors, f"duplicate export_id: {export_id}")
        else:
            by_id[export_id] = item
            export_ids.append(export_id)

        action = item.get("action")
        if not isinstance(action, dict):
            _err(errors, f"actions[{index}] action must be an object")
            continue
        for key in REQUIRED_ACTION_KEYS:
            if key not in action:
                _err(errors, f"actions[{index}] action missing {key}")
        action_type = action.get("type")
        data = action.get("data")
        if isinstance(data, dict) and "action_type" in data and data.get("action_type") != action_type:
            _err(errors, f"actions[{index}] type {action_type!r} does not match data.action_type {data.get('action_type')!r}")
        if action.get("state") not in (None, "active"):
            _err(errors, f"actions[{index}] state must be active")
        if action.get("tag") not in (None, "core_action", "integration"):
            _err(errors, f"actions[{index}] tag must be core_action or integration")
        if action_type in TRIGGER_TYPES:
            triggers += 1
            if item.get("parent_action") is not None:
                _err(errors, f"actions[{index}] trigger parent_action must be null")
        client = action.get("client_data")
        if isinstance(client, dict):
            position = client.get("position")
            if isinstance(position, dict):
                positions.append((position.get("x"), position.get("y")))

        connected = item.get("connected_to")
        if connected is not None and not isinstance(connected, list):
            _err(errors, f"actions[{index}] connected_to must be an array")

    if triggers != 1:
        _err(errors, f"workflow must have exactly one trigger, found {triggers}")

    loop_ids = {
        item.get("export_id")
        for item in actions
        if isinstance(item, dict)
        and isinstance(item.get("action"), dict)
        and item["action"].get("type") == "loop"
    }

    for index, item in enumerate(actions):
        if not isinstance(item, dict):
            continue
        parent = item.get("parent_action")
        if parent is not None and parent not in loop_ids:
            _err(errors, f"actions[{index}] parent_action {parent!r} is not a loop export_id")
        connected = item.get("connected_to")
        if not isinstance(connected, list):
            continue
        for edge in connected:
            if not isinstance(edge, dict) or "target" not in edge:
                _err(errors, f"actions[{index}] connected_to entries need a target")
                continue
            if edge["target"] not in by_id:
                _err(errors, f"actions[{index}] connected_to target {edge['target']!r} does not exist")

    if len(actions) > 1 and positions and all(pos == (0, 0) or pos == (0.0, 0.0) for pos in positions):
        _err(errors, "every action position is {x: 0, y: 0}; lay the canvas out before import")

    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate_workflow.py <workflow.json>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read workflow JSON: {exc}", file=sys.stderr)
        return 2
    errors = validate(doc)
    if errors:
        for message in errors:
            print(f"error: {message}")
        return 1
    print(f"ok: {path} matches the local workflow envelope rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
