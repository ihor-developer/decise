"""Exercise the installed plugin through Hermes' registry, auxiliary router and gate."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import pytest


HOST_CHECK = r"""
import asyncio
import io
import json
import sys
import urllib.error
from unittest.mock import patch

# On Windows the event loop creates a local socket pair for its own wakeups.
loop = asyncio.new_event_loop()

# Fail the test if any unmocked path tries to open a real connection.
def block_network(event, args):
    if event in {"socket.connect", "socket.getaddrinfo"}:
        raise AssertionError(f"unmocked network operation: {event}")
sys.addaudithook(block_network)

from hermes_cli.auth import PROVIDER_REGISTRY, _env_key_auto_detected
from providers import get_provider_profile
from agent import auxiliary_client as auxiliary
from agent.secret_scope import (
    reset_multiplex_context, reset_secret_scope, set_multiplex_context, set_secret_scope,
)
from tools import approval, approval_smart

provider, model, key_name, endpoint = sys.argv[1:]
profile = get_provider_profile(provider)
assert profile is not None
assert PROVIDER_REGISTRY[provider].inference_base_url == "https://jev-approval.invalid"
assert key_name not in PROVIDER_REGISTRY[provider].api_key_env_vars
assert _env_key_auto_detected(lambda name: "fixture" if name == key_name else "", None) is None
p = sys.modules[type(profile).__module__]
assert not auxiliary._get_aux_model_for_provider(profile.name)

requests = []
messages = []
http_status = 200
choice = "APPROVE"
result = {}

def mock_open(request, timeout):
    requests.append(request)
    if http_status != 200:
        raise urllib.error.HTTPError(request.full_url, http_status, "error", {}, io.BytesIO(b""))
    answers = {name: {"noul": 0.01} for name in p.QUESTIONS}
    answers["verdict"] = {"choice": choice, "confidence": 0.99}
    answers["blast_radius"] = {"score": 0.1}
    return io.BytesIO(json.dumps({"model": model, "answers": answers}).encode())

p._urlopen = mock_open
real_review = p.ApprovalClient._review

def observe_review(client, prompt, deadline):
    messages[:] = prompt
    return real_review(client, prompt, deadline)

p.ApprovalClient._review = observe_review
real_call = auxiliary.call_llm
command = 'python -c "print(1)"'

def answer(command, description, **kwargs):
    result["was_asked"] = True
    return "deny"

with patch.object(approval, "_presence", return_value=(answer, True, False, False)):
    good = approval.check_all_command_guards(command, "local")
    assert good.get("smart_approved") is True, good
    assert len(requests) == 1 and not result, result
    assert requests[0].full_url == endpoint
    assert json.loads(requests[0].data)["model"] == model
    assert json.loads(requests[0].data)["state"] == {"command": command}
    assert requests[0].get_header("Authorization") == "Bearer fixture-key"

    approval_prompt = list(messages)
    http_status = 503
    with patch.object(auxiliary, "_transient_retry_count", side_effect=AssertionError("Hermes retried")):
        rejected = approval.check_all_command_guards(command, "local")
    assert rejected.get("approved") is False and result == {"was_asked": True}, (rejected, result)
    assert len(requests) == 2, requests

    http_status = 200
    choice = "DENY"
    assert approval_smart._smart_approve(command, "fixture rule") == "deny"
    assert len(requests) == 3

    choice = "APPROVE"
    with patch.object(approval_smart, "_get_smart_policy", return_value="private policy fixture"):
        assert approval_smart._smart_approve(command, "private description") == "escalate"
    assert approval_smart._smart_approve("echo --password dummy-password", "fixture") == "escalate"
    assert len(requests) == 3

    # Neither a lookalike guardian in another task nor an unrelated auto resolution
    # should send its messages to the decision transport.
    response = real_call(task="title_generation", provider=profile.name,
                         model=model, messages=approval_prompt)
    assert response.choices[0].message.content == "ESCALATE"
    assert len(requests) == 3

    with patch("hermes_cli.auth_plugin_providers.canonical_registry_rows",
               return_value=[(profile.name, PROVIDER_REGISTRY[profile.name])]):
        assert auxiliary._resolve_api_key_provider() == (None, None)

    token = set_secret_scope({key_name: "scoped-fixture-key"})
    try:
        # Exercise the task context and credential scope across the worker boundary.
        assert approval_smart._smart_approve(command, "fixture") == "approve"
        assert requests[-1].get_header("Authorization") == "Bearer scoped-fixture-key"
    finally:
        reset_secret_scope(token)

    token = set_multiplex_context(True)
    try:
        assert approval_smart._smart_approve(command, "fixture") == "escalate"
        assert len(requests) == 4
    finally:
        reset_multiplex_context(token)

    response = loop.run_until_complete(auxiliary.async_call_llm(
        task="approval", model=model, messages=approval_prompt))
    assert response.choices[0].message.content == "APPROVE"
    assert len(requests) == 5

loop.close()
print("Hermes registry, smart approval, manual escalation, auto routing and async checks passed")
"""


@pytest.mark.parametrize(("provider", "model", "key_name", "endpoint"), [
    ("typesafe-jev", "jev-latest", "TYPESAFE_API_KEY", "https://api.typesafe.ai/v1/systemone"),
    ("morph-reflex", "reflex", "MORPH_API_KEY", "https://api.morphllm.com/v1/systemone"),
])
def test_installed_hermes_gate(provider, model, key_name, endpoint):
    hermes = os.environ.get("HERMES_AGENT_DIR")
    if not hermes:
        pytest.skip("Set HERMES_AGENT_DIR to a Hermes source checkout")
    repo = Path(__file__).resolve().parents[2]
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("HERMES_", "JEV_", "TYPESAFE_", "MORPH_"))}
    # Hermes appends a long fingerprinted path when staging model-provider plugins.
    # Use the repository root to keep Windows' sandbox temp prefix out of that path.
    with tempfile.TemporaryDirectory(dir=repo, prefix=".test-") as directory:
        home = Path(directory)
        shutil.copytree(repo / "plugin", home / "plugins" / "jev-approvals",
                        ignore=shutil.ignore_patterns("tests", "__pycache__"))
        (home / "config.yaml").write_text(
            "approvals:\n  mode: smart\nauxiliary:\n  approval:\n"
            f"    provider: {provider}\n    model: {model}\n", encoding="utf-8")
        (home / ".env").write_text(f"{key_name}=fixture-key\n", encoding="utf-8")
        env.update(HERMES_HOME=str(home), PYTHONPATH=hermes, PYTHONDONTWRITEBYTECODE="1")
        command = [sys.executable, "-c", HOST_CHECK, provider, model, key_name, endpoint]
        completed = subprocess.run(command, cwd=home, env=env,
                                   capture_output=True, text=True, timeout=60, check=False)
        assert completed.returncode == 0, completed.stdout + completed.stderr
        assert not list(home.rglob("jev-approval-decisions.jsonl"))
