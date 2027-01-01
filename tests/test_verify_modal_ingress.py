"""Release probes distinguish Modal transport auth from Denali's Clerk boundary."""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "verify_modal_ingress", ROOT / "scripts" / "verify_modal_ingress.py",
)
assert SPEC and SPEC.loader
ingress = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ingress
SPEC.loader.exec_module(ingress)
VALUES = {
    "DENALI_MODAL_API_PROXY_KEY": "wk-synthetic-ingress-test",
    "DENALI_MODAL_API_PROXY_SECRET": "ws-synthetic-ingress-test",
}

SHA = "a" * 40


def response(status, value, *, content_type="application/json", authenticate=""):
    return ingress.Response(status, content_type, json.dumps(value).encode(), authenticate)


def healthy_responses(*, development=False, workspace="transilience-dev", execution_mode="active"):
    identity = ingress.deployment_identity(
        "development" if development else "production", workspace, execution_mode, SHA,
    )
    health = {"status": "ready", "deployment": identity}
    result = [
        response(401, None, content_type="text/plain"),
        response(200, health),
        response(401, {"detail": "authentication required"}, authenticate="Bearer"),
    ]
    if execution_mode == "active":
        result.extend([
            response(200, health),
            response(401, {"detail": "authentication required"}, authenticate="Bearer"),
        ])
    if development:
        result.append(response(200, {"paths": {"/v1/shared/connections": {}}}))
    return result


def run_check(
    responses=None, *, development=False, values=None, workspace="transilience-dev",
    execution_mode="active",
):
    environment = "development" if development else "production"
    target = ingress.deployment_target(environment, workspace)
    modal, web = target["modal_origin"], target["web_origin"]
    remaining = iter(responses if responses is not None else healthy_responses(
        development=development, workspace=workspace, execution_mode=execution_mode,
    ))
    calls = []

    def request(*arguments):
        calls.append(arguments)
        return next(remaining)

    return ingress.check(
        environment, modal, web, VALUES if values is None else values,
        workspace=workspace, execution_mode=execution_mode, expected_revision=SHA,
        include_development_routes=development, request=request, pause=lambda _seconds: None,
        stable_health_samples=1,
    ), calls


@pytest.mark.parametrize("development", [False, True])
def test_verified_probes_keep_proxy_credentials_at_direct_modal_origin(development):
    results, calls = run_check(development=development)
    assert len(results) == (6 if development else 5)
    assert calls[0][2] == {}
    assert calls[1][2] == calls[2][2] == {
        "Modal-Key": VALUES["DENALI_MODAL_API_PROXY_KEY"],
        "Modal-Secret": VALUES["DENALI_MODAL_API_PROXY_SECRET"],
    }
    assert calls[3][2] == calls[4][2] == {}
    if development:
        assert calls[5][1] == "/openapi.json"
        assert calls[5][2] == calls[1][2]
        assert calls[5][3] == ingress.OPENAPI_LIMIT_BYTES
    assert all(call[3] == ingress.METADATA_LIMIT_BYTES for call in calls[:5])


@pytest.mark.parametrize("bad_values", [
    {},
    {**VALUES, "DENALI_MODAL_API_PROXY_KEY": ""},
    {**VALUES, "DENALI_MODAL_API_PROXY_SECRET": ""},
    {**VALUES, "DENALI_MODAL_API_PROXY_KEY": "ak-deployment-token"},
    {**VALUES, "DENALI_MODAL_API_PROXY_KEY": "wk-key\nX-Evil: injected"},
    {**VALUES, "DENALI_MODAL_API_PROXY_SECRET": "ws-secret "},
    {**VALUES, "DENALI_MODAL_API_PROXY_SECRET": "ws-" + "x" * 257},
])
def test_missing_or_malformed_transport_credentials_fail_before_network(bad_values):
    with pytest.raises(ingress.SmokeFailure, match="credentials are missing or invalid"):
        run_check(values=bad_values)


@pytest.mark.parametrize("modal,web", [
    ("https://other.modal.run", ingress.ORIGINS["production"][1]),
    (ingress.ORIGINS["production"][0], "https://other.example"),
    (ingress.ORIGINS["development"][0], ingress.ORIGINS["development"][1]),
    ("https://user:pass@transilience-dev-denali-prod--denali-production-api.modal.run", "https://denali.transilience.cloud"),
])
def test_unreviewed_origin_never_receives_transport_credentials(modal, web):
    calls = []
    with pytest.raises(ingress.SmokeFailure, match="unreviewed ingress"):
        ingress.check("production", modal, web, VALUES, request=lambda *args: calls.append(args))
    assert calls == []


@pytest.mark.parametrize("index,replacement,reason", [
    (0, response(200, {"status": "ready"}), "expected HTTP 401"),
    (1, response(200, {"status": "starting"}), "health is not ready"),
    (2, response(401, {"detail": "edge denied"}), "Clerk authorization boundary"),
    (2, response(401, "Modal denied", content_type="text/plain"), "application JSON"),
    (2, response(401, {}, authenticate="Bearer"), "Clerk authorization boundary"),
    (2, response(200, {"tenant_id": "must-not-pass"}), "expected HTTP 401"),
    (3, response(302, {}), "expected HTTP 200"),
    (4, response(404, "missing", content_type="text/plain"), "expected HTTP 401"),
])
def test_release_fails_when_transport_and_application_boundaries_do_not_both_pass(
    index, replacement, reason,
):
    responses = healthy_responses()
    responses[index] = replacement
    with pytest.raises(ingress.SmokeFailure, match=reason):
        run_check(responses)


def test_development_keeps_shared_openapi_route_acceptance():
    responses = healthy_responses(development=True)
    responses[-1] = response(200, {"paths": {}})
    with pytest.raises(ingress.SmokeFailure, match="shared-connections route is absent"):
        run_check(responses, development=True)


def test_upstream_exception_and_body_cannot_leak_credentials_in_cli_errors(monkeypatch, capsys):
    monkeypatch.setattr(ingress.os, "environ", VALUES)
    secret = VALUES["DENALI_MODAL_API_PROXY_SECRET"]

    def request(*_arguments):
        raise RuntimeError(f"transport failed with {secret}")

    original = ingress.check
    monkeypatch.setattr(ingress, "check", lambda *args, **kwargs: original(
        *args, **kwargs, request=request,
    ))
    modal, web = ingress.ORIGINS["production"]
    assert ingress.main([
        "--environment", "production", "--modal-origin", modal, "--web-origin", web,
        "--expected-revision", SHA,
    ]) == 1
    output = capsys.readouterr()
    assert secret not in output.err + output.out
    assert "RuntimeError" not in output.err
    assert "request failed before a verified response" in output.err
    monkeypatch.setattr(ingress, "check", original)
    responses = healthy_responses()
    responses[1] = response(403, {"detail": secret})
    with pytest.raises(ingress.SmokeFailure) as error:
        run_check(responses)
    assert secret not in str(error.value)


@pytest.mark.parametrize("budget,expected", [(25, 25), (2.5, 2.5), (60, 25)])
def test_low_level_probe_bounds_request_timeout_and_response_size(monkeypatch, budget, expected):
    recorded = {}

    class FakeResponse:
        status = 200

        def getheader(self, _name, default=""):
            return default

        def read1(self, length):
            return b"x" * length

    class FakeConnection:
        sock = None

        def __init__(self, host, **kwargs):
            recorded.update(host=host, **kwargs)

        def request(self, *args, **kwargs):
            recorded["request"] = (args, kwargs)

        def connect(self):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            recorded["closed"] = True

    monkeypatch.setattr(ingress.http.client, "HTTPSConnection", FakeConnection)
    with pytest.raises(ingress.SmokeFailure, match="metadata budget"):
        ingress.get(ingress.ORIGINS["production"][0], "/healthz", {}, 16,
                    timeout_seconds=budget)
    assert recorded["timeout"] == expected
    assert recorded["closed"] is True


@pytest.mark.parametrize("budget", [0, -1, float("inf"), float("nan"), True, "25"])
def test_invalid_remaining_budget_never_opens_a_connection(monkeypatch, budget):
    monkeypatch.setattr(ingress.http.client, "HTTPSConnection", lambda *_a, **_k: pytest.fail(
        "expired or unsupported deadline must not start another request",
    ))
    with pytest.raises(ingress.SmokeFailure, match="metadata deadline"):
        ingress.get(ingress.ORIGINS["production"][0], "/healthz", {}, 16,
                    timeout_seconds=budget)


def test_remaining_budget_bounds_the_absolute_request_deadline(monkeypatch):
    times = iter([10.0, 10.2, 10.3, 11.1])
    socket_timeouts = []

    class Response:
        def read1(self, _limit):
            pytest.fail("body read must stop after the shorter absolute deadline")

    class Connection:
        sock = SimpleNamespace(settimeout=socket_timeouts.append)

        def __init__(self, *_args, **_kwargs):
            pass

        def connect(self):
            pass

        def request(self, *_args, **_kwargs):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(ingress.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(ingress.http.client, "HTTPSConnection", Connection)
    with pytest.raises(ingress.SmokeFailure, match="metadata deadline"):
        ingress.get(ingress.ORIGINS["production"][0], "/healthz", {}, 16, timeout_seconds=1)
    assert all(0 < value <= 1 for value in socket_timeouts)


def test_low_level_timeout_is_sanitized_without_immediate_retry(monkeypatch):
    calls = []

    class FakeConnection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            calls.append(args)
            raise TimeoutError(VALUES["DENALI_MODAL_API_PROXY_SECRET"])

        def close(self):
            pass

    monkeypatch.setattr(ingress.http.client, "HTTPSConnection", FakeConnection)
    with pytest.raises(ingress.SmokeFailure, match="metadata deadline") as error:
        ingress.get(ingress.ORIGINS["production"][0], "/healthz", {}, 16)
    assert len(calls) == 1
    assert VALUES["DENALI_MODAL_API_PROXY_SECRET"] not in str(error.value)


def test_readiness_waits_for_modal_and_vercel_convergence_without_credentials_on_web():
    expected = healthy_responses()
    responses = iter([
        expected[0], response(503, {}), expected[1], expected[2],
        response(401, "Modal denied", content_type="text/plain"), expected[3], expected[4],
    ])
    calls, waits = [], []

    def request(*args):
        calls.append(args)
        return next(responses)

    results = ingress.check(
        "production", *ingress.ORIGINS["production"], VALUES,
        expected_revision=SHA,
        request=request, pause=waits.append, stable_health_samples=1,
    )
    assert len(results) == 5
    assert waits == [5, 5]
    assert calls[4][2] == calls[5][2] == {}


def test_readiness_failure_is_bounded_and_does_not_retry_timeouts():
    calls, waits = [], []

    def request(*args):
        calls.append(args)
        if len(calls) == 1:
            return healthy_responses()[0]
        return response(401, {})

    with pytest.raises(ingress.SmokeFailure, match="expected HTTP 200, received 401"):
        ingress.check(
            "production", *ingress.ORIGINS["production"], VALUES,
            expected_revision=SHA,
            request=request, pause=waits.append, stable_health_samples=1,
        )
    assert len(calls) == ingress.READINESS_ATTEMPTS + 1
    assert waits == [5] * (ingress.READINESS_ATTEMPTS - 1)
    calls.clear()
    waits.clear()

    def timed_out(*args):
        calls.append(args)
        if len(calls) == 1:
            return healthy_responses()[0]
        raise ingress.SmokeFailure("request timed out within its metadata deadline")

    with pytest.raises(ingress.SmokeFailure, match="metadata deadline"):
        ingress.check(
            "production", *ingress.ORIGINS["production"], VALUES,
            expected_revision=SHA,
            request=timed_out, pause=waits.append, stable_health_samples=1,
        )
    assert len(calls) == 2
    assert waits == []


def test_health_acceptance_requires_consecutive_exact_revision_samples():
    identity = ingress.deployment_identity("production", "transilience-dev", "active", SHA)
    current = response(200, {"status": "ready", "deployment": identity})
    stale = response(200, {
        "status": "ready",
        "deployment": {**identity, "revision": "b" * 40},
    })
    responses = iter([
        response(401, None, content_type="text/plain"),
        current, stale, current, current, current,
        response(401, {"detail": "authentication required"}, authenticate="Bearer"),
        current, current, current,
        response(401, {"detail": "authentication required"}, authenticate="Bearer"),
    ])
    calls, waits = [], []

    def request(*args):
        calls.append(args)
        return next(responses)

    results = ingress.check(
        "production", *ingress.ORIGINS["production"], VALUES,
        expected_revision=SHA, request=request, pause=waits.append,
    )

    assert len(results) == 5
    assert len(calls) == 11
    assert waits == [5] * 6


@pytest.mark.parametrize("samples", [0, 6, True, 2.5])
def test_invalid_health_stability_budget_fails_before_network(samples):
    calls = []
    with pytest.raises(ingress.SmokeFailure, match="sample count is invalid"):
        ingress.check(
            "production", *ingress.ORIGINS["production"], VALUES,
            expected_revision=SHA, stable_health_samples=samples,
            request=lambda *args: calls.append(args),
        )
    assert calls == []


@pytest.mark.parametrize("deployment", ["production", "development"])
@pytest.mark.parametrize("credential", list(VALUES))
def test_deploy_rejects_missing_transport_credentials_before_any_modal_action(
    tmp_path, deployment, credential,
):
    if deployment == "production":
        from test_deploy_modal_prod_script import _run

        result = _run(tmp_path, "--confirm-production", **{credential: ""})
    else:
        from test_deploy_modal_dev_script import _run

        result = _run(tmp_path, **{credential: ""})
    assert result.returncode == 1
    assert "credentials are missing or invalid" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_modal_asgi_ingress_requires_transport_authentication():
    tree = ast.parse((ROOT / "modal_app.py").read_text())
    api = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "api"
    )
    asgi = next(
        item for item in api.decorator_list
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
        and item.func.attr == "asgi_app"
    )
    assert any(
        item.arg == "requires_proxy_auth" and isinstance(item.value, ast.Constant)
        and item.value.value is True for item in asgi.keywords
    )
    function = next(
        item for item in api.decorator_list
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
        and item.func.attr == "function"
    )
    scaledown = next(item.value for item in function.keywords if item.arg == "scaledown_window")
    assert isinstance(scaledown, ast.Constant) and scaledown.value == 60


def test_modal_images_pin_the_reviewed_deployment_identity():
    tree = ast.parse((ROOT / "modal_app.py").read_text())

    def assignment(name):
        return next(
            node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
        )

    def is_runtime_configuration(node):
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "execution"
            and node.func.attr == "runtime_configuration"
        )

    api_image_env = next(
        node for node in ast.walk(assignment("image"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "env"
    )
    assert any(is_runtime_configuration(argument) for argument in api_image_env.args)

    reasoner_image_env = next(
        node for node in ast.walk(assignment("behavior_reasoner_image"))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "env"
    )
    assert any(
        is_runtime_configuration(value)
        for argument in reasoner_image_env.args if isinstance(argument, ast.Dict)
        for key, value in zip(argument.keys, argument.values, strict=True) if key is None
    )


def test_behavior_reasoner_has_no_web_ingress():
    tree = ast.parse((ROOT / "modal_app.py").read_text())
    reasoner = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and node.name == "BehavioralReasonerRuntime"
    )
    decorators = [
        item for node in ast.walk(reasoner) for item in getattr(node, "decorator_list", [])
    ]
    assert not any(
        isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
        and item.func.attr in {"web_server", "asgi_app", "wsgi_app", "fastapi_endpoint"}
        for item in decorators
    )
    assert any(
        isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
        and item.func.attr == "method"
        for item in decorators
    )


@pytest.mark.parametrize("deployment", ["production", "development"])
def test_protected_workflows_preserve_only_source_transport_credentials(deployment):
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows" / f"deploy-modal-{deployment}.yml").read_text(),
    )
    environment = workflow["jobs"]["deploy"]["env"]
    for name in ("DENALI_MODAL_API_PROXY_KEY", "DENALI_MODAL_API_PROXY_SECRET",
                 "MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"):
        assert environment[name] == "${{ secrets." + name + " }}"
    assert not any("TRANSILIENCE_DEV" in name or "MIGRATION" in name for name in environment)
    assert environment["DENALI_DEPLOYMENT_WORKSPACE"] == "transilience-dev"


@pytest.mark.parametrize("development", [False, True])
@pytest.mark.parametrize("execution_mode", ["standby", "draining"])
def test_fenced_source_checks_never_claim_public_traffic_acceptance(
    development, execution_mode,
):
    results, calls = run_check(
        development=development, workspace="transilience-dev",
        execution_mode=execution_mode, values=VALUES,
    )
    expected_target = ingress.deployment_target(
        "development" if development else "production", "transilience-dev",
    )
    assert all(call[0] == expected_target["modal_origin"] for call in calls)
    assert len(calls) == (4 if development else 3)
    assert calls[1][2] == {
        "Modal-Key": VALUES["DENALI_MODAL_API_PROXY_KEY"],
        "Modal-Secret": VALUES["DENALI_MODAL_API_PROXY_SECRET"],
    }
    assert "public traffic acceptance was not performed" in results[-1]


def test_retired_workspace_cannot_use_source_transport_credentials():
    with pytest.raises(ingress.SmokeFailure, match="unreviewed ingress"):
        ingress.configuration("production", *ingress.ORIGINS["production"], VALUES,
                              workspace="transilience")


@pytest.mark.parametrize("field,value", [
    ("workspace", "transilience"),
    ("environment", "denali-dev"),
    ("app", "denali-dev"),
    ("execution_mode", "standby"),
    ("revision", "b" * 40),
])
@pytest.mark.parametrize("health_index", [1, 3])
def test_healthy_wrong_backend_or_execution_mode_does_not_prove_cutover(field, value, health_index):
    responses = healthy_responses()
    identity = ingress.deployment_identity("production", "transilience-dev", "active", SHA)
    replacement = response(200, {
        "status": "ready", "deployment": {**identity, field: value},
    })
    responses[health_index:health_index + 1] = [replacement] * ingress.READINESS_ATTEMPTS
    with pytest.raises(ingress.SmokeFailure, match="deployment identity does not match"):
        run_check(responses)


def test_missing_identity_and_unpinned_revision_fail_closed_before_acceptance():
    responses = healthy_responses()
    responses[1:2] = [response(200, {"status": "ready"})] * ingress.READINESS_ATTEMPTS
    with pytest.raises(ingress.SmokeFailure, match="deployment identity"):
        run_check(responses)
    calls = []
    with pytest.raises(ingress.SmokeFailure, match="full commit SHA"):
        ingress.check("production", *ingress.ORIGINS["production"], VALUES,
                      request=lambda *args: calls.append(args))
    assert calls == []


def test_rolling_deployment_waits_boundedly_for_matching_revision_before_acceptance():
    expected = healthy_responses()
    old_identity = ingress.deployment_identity("production", "transilience-dev", "active", "b" * 40)
    old_health = response(200, {"status": "ready", "deployment": old_identity})
    responses = iter([expected[0], old_health, *expected[1:3], old_health, *expected[3:]])
    waits = []
    results = ingress.check(
        "production", *ingress.ORIGINS["production"], VALUES,
        expected_revision=SHA, request=lambda *_args: next(responses), pause=waits.append,
        stable_health_samples=1,
    )
    assert len(results) == 5
    assert waits == [5, 5]
