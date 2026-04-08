# api_client.py

# ============================================================================
# API Client module for handling GET and POST requests to configured endpoints.
# Provides functions to retrieve Oracle requests and update task statuses.
# Authors: Priyaranjan, Aryan Kumar
# ============================================================================

import json
import requests
from config import get_config_op


def get_oracle_request():
    """
    Each request MUST contain DBName in the payload.
    """

    cfg = get_config_op()
    url = (cfg.get("api", {}) or {}).get("get_url", "").strip()
    if not url:
        print("[ERROR] GET URL is empty. Configure config.py api.get_url (KeyVault/env).")
        return []

    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        data = resp.json()
        # normalize to list
        return data if isinstance(data, list) else [data]

    except requests.exceptions.RequestException as e:
        print(f"[ERROR] GET request failed: {e}")
        return []


def update_task(task_number, Status, RITM, role_summary=None):
    """
    Single POST endpoint: posts status back.
    """

    cfg = get_config_op()
    url = (cfg.get("api", {}) or {}).get("post_url").strip()
    payload_data = {
        "task_number": task_number,
        "RITM": RITM,
        "status": Status
    }

    if role_summary:
        payload_data["role_summary"] = role_summary

    if not url:
        print("[ERROR] POST URL is empty. Configure config.py api.post_url (KeyVault/env).")
        return

    try:
        resp = requests.post(
            url,
            headers={"Content-Type": "application/json"},
            data=json.dumps(payload_data),
            timeout=30
        )

        resp.raise_for_status()
        print("[INFO] POST request successful.")

    except requests.exceptions.RequestException as e:
        print(f"[ERROR] POST request failed: {e}")
