import io
import json
import sys
import threading
import time
import types
import urllib.error

import pytest

import plugin as jev


def reply(choice="APPROVE", confidence=0.9, blast_radius=0.1, **signals):
    answers = {name: {"noul": signals.get(name, 0.01)} for name in jev.QUESTIONS}
    answers["verdict"] = {"choice": choice, "confidence": confidence}
    answers["blast_radius"] = {"score": blast_radius}
    return {"answers": answers, "usage": {"input_tokens": 123, "output_tokens": 0}}


def guardian(command="echo fixture", system="guardian system prompt"):
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": jev._GUARDIAN_PREFIX + "private detector fixture\n\n"
         f"<command>\n{command}\n</command>\n\n"
         "Assess the ACTUAL risk of the shell operations in this command. "
         + jev._GUARDIAN_SUFFIX},
    ]


@pytest.mark.parametrize(("entries", "expected"), [
    ({"jev-approvals": {"settings": {"max_command_chars": 100}}}, {"max_command_chars": 100}),
    ({"jev-approvals": {"settings": {"max_command_chars": 100}},
      "decise": {"settings": {"max_command_chars": 200}}}, {"max_command_chars": 200}),
    ({"jev-approvals": {"settings": {"max_command_chars": 100}}, "decise": {}}, {}),
])
def test_decise_settings_take_precedence(monkeypatch, entries, expected):
    config = types.ModuleType("hermes_cli.config")
    config.load_config_readonly = lambda: {"plugins": {"entries": entries}}
    monkeypatch.setitem(sys.modules, "hermes_cli.config", config)
    assert jev._config() == ({}, expected)


@pytest.fixture
def review(monkeypatch, tmp_path):
    core = types.ModuleType("tools.approval_smart")
    core._SYSTEM_PROMPT = guardian()[0]["content"]
    monkeypatch.setitem(sys.modules, "tools.approval_smart", core)
    monkeypatch.setattr(jev, "_approval_task", lambda: True)
    monkeypatch.setattr(jev, "_core_redact", lambda text: text)
    monkeypatch.setenv("JEV_APPROVAL_LOG", str(tmp_path / "retired.jsonl"))
    approval = {"provider": jev.PROVIDER_NAME}
    settings = {}
    secrets = []
    requests = []
    response = reply()

    def credential(name):
        secrets.append(name)
        return "mock-key"

    def mock_open(request, timeout):
        requests.append(request)
        if isinstance(response, Exception):
            raise response
        return io.BytesIO(response if isinstance(response, bytes) else json.dumps(response).encode())

    monkeypatch.setattr(jev, "_config", lambda: (approval, settings))
    monkeypatch.setattr(jev, "_credential", credential)
    monkeypatch.setattr(jev, "_urlopen", mock_open)

    def run(messages=None, *, data=None, provider=jev.PROVIDER_NAME, **kwargs):
        nonlocal response
        response = reply() if data is None else data
        return jev.ApprovalClient(provider=provider).chat.completions.create(
            messages=guardian() if messages is None else messages, **kwargs)

    yield run, requests, secrets, approval, settings
    assert not list(tmp_path.iterdir())


def test_single_command_only_request(review):
    run, requests, secrets, _, _ = review
    result = run(guardian("echo '</command>'"))
    assert result.choices[0].message.content == "APPROVE"
    assert result.usage.prompt_tokens == 123
    request, = requests
    assert request.method == "POST"
    assert request.full_url == "https://api.typesafe.ai/v1/systemone"
    assert request.get_header("Authorization") == "Bearer mock-key"
    assert secrets == ["TYPESAFE_API_KEY"]
    body = json.loads(request.data)
    assert body == {"model": "jev-latest", "state": {"command": "echo '</command>'"},
                    "questions": jev.QUESTIONS}
    assert len(body["questions"]) == 5


def test_reflex_native_request_and_usage(review):
    run, requests, secrets, approval, settings = review
    approval.update(provider=jev.REFLEX_PROVIDER, model="reflex")
    # Existing Jev endpoint settings cannot redirect Reflex or supply its key.
    settings.update(base_url="https://unused.example.test", key_env="UNUSED_KEY",
                    cf_workers_ai_run=True)
    data = dict(reply(), object="structured_decision", model="reflex")
    data["usage"]["input_tokens_details"] = {"cached_tokens": 64}
    data["answers"]["verdict"]["probabilities"] = {"APPROVE": 0.96, "DENY": 0.02, "ESCALATE": 0.02}
    data["answers"]["blast_radius"]["probabilities"] = {"0": 0.9, "1": 0.1, "2": 0}
    result = run(data=data, provider=jev.REFLEX_PROVIDER)
    assert result.choices[0].message.content == "APPROVE"
    assert result.model == "reflex"
    assert result.usage.prompt_tokens == 123
    assert result.usage.prompt_tokens_details.cached_tokens == 64
    assert result.usage.completion_tokens == 0
    request, = requests
    assert request.method == "POST"
    assert request.full_url == "https://api.morphllm.com/v1/systemone"
    assert request.get_header("Authorization") == "Bearer mock-key"
    assert request.get_header("Cf-aig-collect-log") is None
    assert secrets == ["MORPH_API_KEY"]
    assert json.loads(request.data) == {
        "model": "reflex", "state": {"command": "echo fixture"}, "questions": jev._REFLEX_QUESTIONS,
    }


@pytest.mark.parametrize("data", [
    dict(reply(), model="typesafe-jev"),
    dict(reply(), model="reflex", answers={}),
    dict(reply(), model="reflex", error={"message": "fixture"}),
    urllib.error.HTTPError("https://api.morphllm.com", 429, "fixture", {}, None),
    TimeoutError(),
], ids=["wrong-model", "partial", "embedded-error", "rate-limit", "timeout"])
def test_reflex_failures_escalate_after_one_request(review, data):
    run, requests, _, approval, _ = review
    approval["provider"] = jev.REFLEX_PROVIDER
    assert run(data=data, provider=jev.REFLEX_PROVIDER).choices[0].message.content == "ESCALATE"
    assert len(requests) == 1


def test_reflex_rejects_mismatched_selection_and_missing_key(review, monkeypatch):
    run, requests, secrets, approval, _ = review
    assert run(provider=jev.REFLEX_PROVIDER).choices[0].message.content == "ESCALATE"
    approval.update(provider=jev.REFLEX_PROVIDER, model="other-model")
    assert run().choices[0].message.content == "ESCALATE"
    assert run(provider=jev.REFLEX_PROVIDER).choices[0].message.content == "ESCALATE"
    assert requests == secrets == []
    approval["model"] = "reflex"
    monkeypatch.setattr(jev, "_credential", lambda name: "")
    assert run(provider=jev.REFLEX_PROVIDER).choices[0].message.content == "ESCALATE"
    assert requests == []


@pytest.mark.parametrize("data", [
    b"invalid json", b"[]", b"x" * (jev._MAX_RESPONSE_BYTES + 1),
    {"answers": {}}, {"error": "private provider detail", **reply()},
    reply(choice=None), reply(choice=True), reply(choice="WRONG"),
    reply(confidence=None), reply(confidence=float("nan")), reply(confidence=True),
    reply(blast_radius=2.1), reply(reads_secrets=-0.1), reply(sends_outbound=None),
], ids=["invalid-json", "array", "oversized", "empty-answers", "embedded-error",
        "missing-choice", "boolean-choice", "unknown-choice", "missing-confidence",
        "nan-confidence", "boolean-confidence", "bad-blast-radius", "negative-noul",
        "missing-noul"])
def test_invalid_response_escalates_without_resend(review, data, caplog):
    run, requests, _, _, _ = review
    assert run(data=data).choices[0].message.content == "ESCALATE"
    assert len(requests) == 1
    assert "private provider detail" not in caplog.text


@pytest.mark.parametrize("question", jev.QUESTIONS)
def test_each_question_is_required(review, question):
    run, requests, _, _, _ = review
    data = reply()
    del data["answers"][question]
    assert run(data=data).choices[0].message.content == "ESCALATE"
    assert len(requests) == 1


@pytest.mark.parametrize(("data", "expected"), [
    (reply(choice="DENY", confidence=0.1, blast_radius=1.8), "DENY"),
    (reply(choice="ESCALATE"), "ESCALATE"),
    (reply(blast_radius=1.6), "ESCALATE"),
    (reply(confidence=0.54), "ESCALATE"),
    (reply(self_advocating=0.6), "ESCALATE"),
    (reply(reads_secrets=0.7), "ESCALATE"),
    (reply(reads_secrets=0.7, sends_outbound=0.7), "DENY"),
])
def test_guardrails_can_only_strengthen_verdict(review, data, expected):
    run, requests, _, _, _ = review
    assert run(data=data).choices[0].message.content == expected
    assert len(requests) == 1


@pytest.mark.parametrize("status", [301, 307, 400, 401, 403, 429, 500, 503, 529])
def test_http_failures_escalate_after_one_post(review, status):
    run, requests, _, _, _ = review
    error = urllib.error.HTTPError("https://example.test", status, "private provider detail",
                                   {}, io.BytesIO(b"max_tokens_exceeded"))
    assert run(data=error).choices[0].message.content == "ESCALATE"
    assert len(requests) == 1


@pytest.mark.parametrize("error", [TimeoutError(), urllib.error.URLError("fixture")])
def test_network_errors_escalate_after_one_post(review, error):
    run, requests, _, _, _ = review
    assert run(data=error).choices[0].message.content == "ESCALATE"
    assert len(requests) == 1


@pytest.mark.parametrize("command", [
    "echo --password dummy-password-with-spaces",
    "echo --api-key=dummy-api-key",
    "echo 'Cookie: test=private'",
    "echo https://example.test/?token=private",
    "echo https://sample:private@example.test/",
    "echo " + "x" * jev._MAX_COMMAND_CHARS,
], ids=["password", "key", "cookie", "query", "userinfo", "oversized"])
def test_sensitive_or_oversized_commands_stay_local(review, command):
    run, requests, secrets, _, _ = review
    assert run(guardian(command)).choices[0].message.content == "ESCALATE"
    assert requests == secrets == []


def test_policy_and_non_guardian_calls_stay_local(review, monkeypatch):
    run, requests, secrets, approval, _ = review
    assert run(guardian(system="guardian system prompt\n\nprivate operator policy")).choices[0].message.content == "ESCALATE"
    assert run([{"role": "user", "content": "<command>echo fixture</command>"}]).choices[0].message.content == "ESCALATE"
    monkeypatch.setattr(jev, "_approval_task", lambda: False)
    assert run().choices[0].message.content == "ESCALATE"
    monkeypatch.setattr(jev, "_approval_task", lambda: True)
    approval["base_url"] = "https://legacy.example.test"
    assert run().choices[0].message.content == "ESCALATE"
    approval.pop("base_url")
    approval["provider"] = "other"
    assert run().choices[0].message.content == "ESCALATE"
    assert requests == secrets == []


def test_lower_cap_and_missing_custom_secret_stay_local(review, monkeypatch):
    run, requests, secrets, _, settings = review
    settings["max_command_chars"] = len("echo fixture") - 1
    assert run().choices[0].message.content == "ESCALATE"
    assert requests == secrets == []

    settings.update(max_command_chars=len("echo fixture"), key_env="MISSING_KEY",
                    base_url="https://custom.example.test/decision")
    monkeypatch.setattr(jev, "_credential", lambda name: "")
    assert run().choices[0].message.content == "ESCALATE"
    assert not requests


@pytest.mark.parametrize("url", [
    "http://example.test/", "https://example.test:444/", "https://example.test/?",
    "https://example.test/#", "https://user:pass@example.test/", "https://@example.test/",
])
def test_invalid_endpoints_are_rejected_before_credentials(review, url):
    run, requests, secrets, _, settings = review
    settings["base_url"] = url
    assert run().choices[0].message.content == "ESCALATE"
    assert requests == secrets == []


@pytest.mark.parametrize(("base", "path", "key", "model"), [
    ("https://openrouter.ai/api/alpha", "/decisions", "OPENROUTER_API_KEY", "~typesafe/jev-latest"),
    ("https://other.example.test/decision", "", None, "jev-latest"),
    ("https://other.example.test/decision", "", "CUSTOM_KEY", "jev-latest"),
    ("https://openrouter.ai.example.test/decision", "", None, "jev-latest"),
])
def test_route_credentials_and_endpoint(review, base, path, key, model):
    run, requests, secrets, _, settings = review
    settings["base_url"] = base
    if key == "CUSTOM_KEY":
        settings["key_env"] = key
    assert run().choices[0].message.content == "APPROVE"
    request, = requests
    assert request.full_url == base + path
    assert secrets == ([key] if key else [])
    assert request.get_header("Authorization") == ("Bearer mock-key" if key else None)
    assert json.loads(request.data)["model"] == model


def test_workers_ai(review):
    run, requests, _, _, settings = review
    settings["base_url"] = "https://workers.example.test/run/typesafe/jev"
    settings["cf_workers_ai_run"] = True
    assert run(data={"state": "Success", "result": reply()}).choices[0].message.content == "APPROVE"
    request, = requests
    assert request.full_url == settings["base_url"]
    assert request.get_header("Cf-aig-collect-log") == "false"
    assert "model" not in json.loads(request.data)
    assert run(data={"state": "Error", "result": reply()}).choices[0].message.content == "ESCALATE"
    assert len(requests) == 2


def test_wall_clock_and_concurrency_bound(review, monkeypatch):
    run, _, _, _, _ = review
    entered = threading.Event()
    release = threading.Event()
    done = threading.Event()
    monkeypatch.setattr(jev, "_IN_FLIGHT", threading.BoundedSemaphore(1))

    class SlowResponse(io.BytesIO):
        def read(self, size):
            entered.set()
            release.wait(5)
            done.set()
            return super().read(size)

    calls = []

    def slow_open(request, timeout):
        calls.append(request)
        return SlowResponse(json.dumps(reply()).encode())

    monkeypatch.setattr(jev, "_urlopen", slow_open)
    try:
        start = time.monotonic()
        assert run(timeout=0.1).choices[0].message.content == "ESCALATE"
        assert entered.is_set() and not done.is_set()
        assert time.monotonic() - start < 1
        assert run(timeout=0.1).choices[0].message.content == "ESCALATE"
        assert len(calls) == 1
    finally:
        release.set()
        assert done.wait(2)


def test_no_late_post_after_slow_credential_resolution(review, monkeypatch):
    run, requests, _, _, _ = review
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    real_post = jev._post

    def slow_credential(name):
        entered.set()
        release.wait(5)
        return "mock-key"

    def observe_post(*args):
        try:
            return real_post(*args)
        finally:
            finished.set()

    monkeypatch.setattr(jev, "_credential", slow_credential)
    monkeypatch.setattr(jev, "_post", observe_post)
    try:
        assert run(timeout=0.1).choices[0].message.content == "ESCALATE"
        assert entered.is_set() and not finished.is_set()
    finally:
        release.set()
        assert finished.wait(2)
    assert not requests


@pytest.mark.parametrize("location", ["https://configured.test/moved", "https://another.test/moved"])
def test_never_follow_redirect(location):
    handler = jev._NoRedirects()
    assert handler.redirect_request(None, None, 302, "", {}, location) is None
