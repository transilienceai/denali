"""Synthetic transfer acceptance: no real SDK client, Secret, cloud, or credential."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import json
import logging
import os
import sys
import time
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    spec = importlib.util.spec_from_file_location(
        "denali_transfer_under_test", SCRIPTS / "transfer_modal_migration_secrets.py",
    )
    assert spec and spec.loader
    transfer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(transfer)
finally:
    sys.path.remove(str(SCRIPTS))

ENVIRONMENT = "denali-dev"
SOURCE = "transilience"
TARGET = "transilience-dev"
PRIVATE_VALUE = "synthetic-confidential-value\n∞—测试\n"


def run(awaitable):
    return asyncio.run(awaitable)


@pytest.fixture(scope="module")
def recipient():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private, public


@pytest.fixture
def fake_modal(monkeypatch):
    class Image:
        def __init__(self):
            self.defaults = {}
            self.packages = ()

        def pip_install(self, *packages):
            self.packages = packages
            return self

        def env(self, values):
            self.defaults.update(values)
            return self

    class App:
        def __init__(self, name):
            self.name = name

        def function(self, **options):
            def decorate(function):
                function.options = options
                return function
            return decorate

    modal = SimpleNamespace(
        App=App, Image=SimpleNamespace(debian_slim=lambda **_kwargs: Image()),
    )
    monkeypatch.setitem(sys.modules, "modal", modal)
    return modal


def context(public, keys):
    return {
        "purpose": "exact-secret-transfer", "run": "synthetic-run",
        "source": transfer.WORKSPACE_IDS[SOURCE], "target": transfer.WORKSPACE_IDS[TARGET],
        "owner": transfer.WORKSPACE_IDS[SOURCE], "environment": ENVIRONMENT,
        "bundle": "synthetic-named-bundle", "secret_id": "st-synthetic",
        "recipient_sha256": hashlib.sha256(public).hexdigest(),
        "manifest_sha256": hashlib.sha256(transfer.canonical(keys)).hexdigest(),
    }


def runtime_token(expected_app, pinned, **overrides):
    claims = {
        "iss": "https://oidc.modal.com", "aud": "oidc.modal.com",
        "workspace_id": pinned["owner"], "environment_name": pinned["environment"],
        "app_name": expected_app, "function_name": "relay", "exp": time.time() + 300,
        **overrides,
    }
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "synthetic-header." + payload + ".synthetic-signature"


def relay_fixture(monkeypatch, fake_modal, recipient, *, bundle=None, pinned=None):
    private, public = recipient
    bundle = bundle or {
        "DENALI_CANARY_DEFAULT": "same-default",
        "DENALI_CANARY_DIFFERENT_DEFAULT": "stored-not-default",
        "DENALI_CANARY_EMPTY": "", "DENALI_CANARY_UNUSED": "unused-stored-key",
        "DENALI_CANARY_TEXT": PRIVATE_VALUE, "PYTHONUNBUFFERED": "0",
    }
    keys = transfer.checked_keys(list(bundle))
    pinned = pinned or context(public, keys)
    secret = object()
    app, relay = transfer.make_helper(secret, pinned, keys, public)
    for key, value in {**relay.options["image"].defaults, **bundle}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UNRELATED_IMAGE_OR_RUNTIME_KEY", "must-not-be-copied")
    monkeypatch.setenv("MODAL_IDENTITY_TOKEN", runtime_token(app.name, pinned))
    return private, public, pinned, bundle, app, relay, secret


def test_real_helper_crypto_copies_exact_stored_keys_and_default_collisions(
    monkeypatch, fake_modal, recipient, capsys,
):
    private, _public, pinned, bundle, _app, relay, secret = relay_fixture(
        monkeypatch, fake_modal, recipient,
    )
    envelope = relay()
    assert transfer.checked_bundle(transfer.open_envelope(private, pinned, envelope),
                                   sorted(bundle)) == bundle
    encoded = json.dumps(envelope)
    assert PRIVATE_VALUE not in encoded and "stored-not-default" not in encoded
    assert set(envelope) == {"wrapped", "nonce", "cipher"}
    assert relay.options["secrets"] == [secret]
    assert relay.options["serialized"] is True and relay.options["retries"] == 0
    assert relay.options["name"] == "relay"
    assert relay.options["max_containers"] == 1
    assert relay.options["image"].packages == ("cryptography==50.0.1",)
    assert capsys.readouterr() == ("", "")
    # A serialized helper receives public pins/public key; it cannot capture
    # controller credentials, source values, or the full source environment.
    closure = dict(zip(relay.__code__.co_freevars,
                       (cell.cell_contents for cell in relay.__closure__), strict=True))
    assert set(closure) == {
        "app_name", "function_name", "pinned_context", "pinned_keys", "recipient",
    }
    assert PRIVATE_VALUE not in repr(closure)


def test_pinned_sdk_registers_exact_oidc_name_without_remote_operations(monkeypatch):
    import warnings
    from importlib.metadata import version

    modal = pytest.importorskip("modal")
    if version("modal") != transfer.SDK_VERSION:
        pytest.skip("local metadata compatibility check requires the pinned operator SDK")

    def no_remote(*_args, **_kwargs):
        pytest.fail("offline helper registration must not run or authenticate")

    monkeypatch.setattr(modal.App, "run", no_remote)
    monkeypatch.setattr(modal.Client, "from_env", no_remote)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        app, function = transfer.make_helper(
            None,
            {"purpose": "workspace-proof", "owner": "ac-synthetic",
             "environment": ENVIRONMENT, "run": "synthetic"},
            [], b"",
        )
        # SDK 1.6.1 has no Function.name/tag or FunctionInfo.tag. This public
        # build-time layout is deprecated in 1.7, outside the operator pin.
        assert app.registered_functions == {"relay": function}
    info = function.info()
    assert info.secrets == [] and info.schedule is None and info.web_info is None


def test_workspace_proof_is_exact_and_mounts_no_secret(monkeypatch, fake_modal):
    pinned = {"purpose": "workspace-proof", "owner": transfer.WORKSPACE_IDS[SOURCE],
              "environment": ENVIRONMENT, "run": "synthetic"}
    app, relay = transfer.make_helper(None, pinned, [], b"")
    monkeypatch.setenv("MODAL_IDENTITY_TOKEN", runtime_token(app.name, pinned))
    assert relay() == {"verified": True, "workspace_id": pinned["owner"],
                       "environment": ENVIRONMENT}
    assert relay.options["name"] == "relay" and relay.options["secrets"] == []


@pytest.mark.parametrize("field", ["wrapped", "nonce", "cipher"])
def test_encrypted_helper_result_rejects_tampering(
    monkeypatch, fake_modal, recipient, field,
):
    private, _public, pinned, _bundle, _app, relay, _secret = relay_fixture(
        monkeypatch, fake_modal, recipient,
    )
    envelope = relay()
    raw = bytearray(base64.b64decode(envelope[field]))
    raw[-1] ^= 1
    envelope[field] = base64.b64encode(raw).decode()
    with pytest.raises(transfer.TransferRefused, match="^invalid-confidential-envelope$"):
        transfer.open_envelope(private, pinned, envelope)


def test_envelope_is_bound_to_context_and_recipient(monkeypatch, fake_modal, recipient):
    private, _public, pinned, _bundle, _app, relay, _secret = relay_fixture(
        monkeypatch, fake_modal, recipient,
    )
    envelope = relay()
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for key, expected in ((private, {**pinned, "environment": "denali-prod"}), (other, pinned)):
        with pytest.raises(transfer.TransferRefused, match="^invalid-confidential-envelope$"):
            transfer.open_envelope(key, expected, envelope)


@pytest.mark.parametrize("override", [
    {"workspace_id": "ac-wrong"}, {"environment_name": "denali-prod"},
    {"function_name": "api"}, {"function_name": "make_helper.<locals>.relay"},
    {"app_name": "denali-production"},
    {"iss": "https://untrusted.invalid"}, {"aud": "other-service"}, {"exp": 1},
])
def test_relay_rejects_wrong_runtime_identity_with_fixed_error(
    monkeypatch, fake_modal, recipient, override, capsys,
):
    _private, _public, pinned, _bundle, app, relay, _secret = relay_fixture(
        monkeypatch, fake_modal, recipient,
    )
    monkeypatch.setenv("MODAL_IDENTITY_TOKEN", runtime_token(app.name, pinned, **override))
    expected = "relay-identity-token-expired" if "exp" in override else (
        "relay-runtime-identity-mismatch"
    )
    with pytest.raises(RuntimeError, match="^migration-relay-refused:" + expected + "$"):
        relay()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("field", ["recipient_sha256", "manifest_sha256"])
def test_relay_checks_public_recipient_and_exact_manifest_pin(
    monkeypatch, fake_modal, recipient, field,
):
    _private, public = recipient
    bundle = {"EXACT_STORED_KEY": PRIVATE_VALUE}
    pinned = {**context(public, sorted(bundle)), field: "0" * 64}
    *_prefix, relay, _secret = relay_fixture(
        monkeypatch, fake_modal, recipient, bundle=bundle, pinned=pinned,
    )
    with pytest.raises(
        RuntimeError, match="^migration-relay-refused:relay-transfer-context-invalid$"
    ):
        relay()


@pytest.mark.parametrize("keys", [
    ["DUPLICATE", "DUPLICATE"], ["bad-name"], ["A", 1], "NOT-A-MANIFEST",
    ["MODAL_TOKEN_SECRET"], ["MODAL_UNKNOWN_FUTURE_KEY"], ["KEY"] * 513,
])
def test_stored_key_metadata_never_infers_or_admits_runtime_credentials(keys):
    with pytest.raises(transfer.TransferRefused):
        transfer.checked_keys(keys)


def aio(function):
    return SimpleNamespace(aio=function)


def test_metadata_uses_exact_authenticated_stored_manifest(monkeypatch, fake_modal):
    calls = []
    stored = ["UNUSED_STORED", "EMPTY_STORED", "PYTHONUNBUFFERED"]

    async def hydrate(*, client):
        calls.append(("hydrate", client))

    async def info():
        return SimpleNamespace(name="exact-bundle", environment_name=ENVIRONMENT)

    async def keys(*, refresh):
        calls.append(("stored-keys", refresh))
        return stored

    secret = SimpleNamespace(
        hydrate=aio(hydrate), info=aio(info), _get_keys=aio(keys), object_id="st-exact",
    )

    def from_name(name, *, environment_name):
        calls.append(("from-name", name, environment_name))
        return secret

    fake_modal.Secret = SimpleNamespace(from_name=from_name)
    monkeypatch.setattr(transfer, "version", lambda _name: transfer.SDK_VERSION)
    access = transfer.ModalAccess(transfer.Settings())
    client = object()
    access.clients[SOURCE] = client
    metadata = run(access.metadata(SOURCE, ENVIRONMENT, "exact-bundle"))
    assert metadata == {"id": "st-exact", "keys": sorted(stored), "secret": secret}
    assert calls == [("from-name", "exact-bundle", ENVIRONMENT),
                     ("hydrate", client), ("stored-keys", True)]


def test_sdk_creation_is_fail_if_exists_and_uses_exact_target_client(monkeypatch, fake_modal):
    calls = []

    async def create(name, bundle, **options):
        calls.append((name, bundle, options))

    fake_modal.Secret = SimpleNamespace(objects=SimpleNamespace(create=aio(create)))
    access = transfer.ModalAccess(transfer.Settings())
    client, bundle = object(), {"SYNTHETIC_KEY": PRIVATE_VALUE}
    access.clients[TARGET] = client
    run(access.create(TARGET, ENVIRONMENT, "exact-new-bundle", bundle))
    assert calls == [("exact-new-bundle", bundle,
                      {"environment_name": ENVIRONMENT, "client": client})]
    assert "allow_existing" not in calls[0][2]


def test_sdk_prepare_pins_profiles_and_ignores_exported_credentials(monkeypatch, fake_modal):
    calls, closed = [], []
    monkeypatch.setattr(transfer, "version", lambda _name: transfer.SDK_VERSION)

    def workspace_identity(_runner, profile, owner):
        calls.append(("cli-identity", profile, owner))

    def get(key, *, profile, use_env):
        assert use_env is False
        calls.append(("profile-config", profile, key))
        return profile + ":" + key

    async def create_client(key, secret):
        owner = key.split(":")[0]
        assert secret == owner + ":token_secret"

        async def close(*_args):
            closed.append(owner)

        return SimpleNamespace(owner=owner, __aexit__=close)

    def workspace(*, client):
        async def hydrate():
            pass

        return SimpleNamespace(name=client.owner, hydrate=aio(hydrate))

    monkeypatch.setattr(transfer, "workspace_identity", workspace_identity)
    monkeypatch.setitem(sys.modules, "modal.config", SimpleNamespace(
        config=SimpleNamespace(get=get),
    ))
    fake_modal.Client = SimpleNamespace(from_credentials=aio(create_client))
    fake_modal.Workspace = SimpleNamespace(from_context=workspace)
    monkeypatch.setenv("MODAL_TOKEN_ID", "ak-unrelated-exported-credential")
    monkeypatch.setenv("MODAL_TOKEN_SECRET", "as-unrelated-exported-credential")
    access = transfer.ModalAccess(transfer.Settings())
    run(access.prepare())
    assert calls[:2] == [("cli-identity", SOURCE, SOURCE), ("cli-identity", TARGET, TARGET)]
    assert set(access.clients) == {SOURCE, TARGET}
    run(access.close())
    assert set(closed) == {SOURCE, TARGET} and not access.clients


def test_wrong_workspace_is_rejected_before_any_sdk_credential_access(monkeypatch, fake_modal):
    monkeypatch.setattr(transfer, "version", lambda _name: transfer.SDK_VERSION)

    def wrong_workspace(*_args):
        raise transfer.MigrationFailure(PRIVATE_VALUE)

    monkeypatch.setattr(transfer, "workspace_identity", wrong_workspace)
    fake_modal.Client = SimpleNamespace(from_credentials=lambda *_args: pytest.fail("SDK access"))
    access = transfer.ModalAccess(transfer.Settings())
    with pytest.raises(transfer.TransferRefused, match="^workspace-identity-mismatch$"):
        run(access.prepare())
    assert not access.clients


class MemoryAccess:
    """Create-only synthetic Secret store with an auditable call sequence."""

    def __init__(self, existing=()):
        self.calls = []
        self.values = {SOURCE: {
            name: {"STORED": PRIVATE_VALUE + name, "EMPTY": ""}
            for name in transfer.MANIFESTS[ENVIRONMENT]
        }, TARGET: {}}
        self.values[TARGET] = {
            name: deepcopy(self.values[SOURCE][name]) for name in existing
        }

    async def prepare(self):
        self.calls.append(("prepare",))

    async def names(self, owner, environment):
        assert environment == ENVIRONMENT
        self.calls.append(("names", owner))
        return set(self.values[owner])

    async def metadata(self, owner, environment, name):
        assert environment == ENVIRONMENT
        self.calls.append(("metadata", owner, name))
        return {"id": "st-" + owner + "-" + name,
                "keys": sorted(self.values[owner][name]), "secret": object()}

    async def prove_runtime(self, owner, environment, _run):
        assert environment == ENVIRONMENT
        self.calls.append(("prove", owner))

    async def snapshot(self, owner, environment, name, _run):
        assert environment == ENVIRONMENT
        self.calls.append(("snapshot", owner, name))
        return deepcopy(self.values[owner][name])

    async def create(self, owner, environment, name, bundle):
        assert environment == ENVIRONMENT
        self.calls.append(("create", owner, name))
        if name in self.values[owner]:
            raise RuntimeError("create-only refuses an existing name")
        self.values[owner][name] = deepcopy(bundle)

    async def delete_canary(self, owner, environment, name, object_id):
        assert environment == ENVIRONMENT
        assert name.startswith("denali-migration-canary-")
        assert object_id == "st-" + owner + "-" + name
        self.calls.append(("delete-canary", owner, name))
        del self.values[owner][name]


def execute(access, mode):
    receipts, progress, pending = [], {}, []
    run(transfer.execute(access, mode, ENVIRONMENT, receipts, progress, pending))
    return receipts, progress, pending


def real_creates(access):
    return [call for call in access.calls if call[0] == "create"
            and not call[2].startswith("denali-migration-canary-")]


def test_plan_never_reads_values_runs_helper_or_mutates():
    access = MemoryAccess()
    assert execute(access, "plan") == ([], {}, [])
    assert all(call[0] in {"prepare", "names", "metadata"} for call in access.calls)
    assert not access.values[TARGET]


def test_transfer_proves_both_workspaces_then_copies_all_exact_bundles():
    access = MemoryAccess()
    original = deepcopy(access.values[SOURCE])
    receipts, _progress, pending = execute(access, "transfer")
    assert access.values[TARGET] == original == access.values[SOURCE]
    assert not pending and len(receipts) == 5
    assert {entry[2] for entry in real_creates(access)} == set(original)
    assert all(entry[1] == TARGET for entry in real_creates(access))
    assert access.calls.index(("prove", SOURCE)) < next(
        index for index, call in enumerate(access.calls) if call[0] == "create"
    )
    assert access.calls.index(("prove", TARGET)) < next(
        index for index, call in enumerate(access.calls) if call[0] == "create"
    )
    assert PRIVATE_VALUE not in json.dumps(receipts)


def test_transfer_refuses_to_overwrite_even_equal_existing_bundle():
    access = MemoryAccess(existing=transfer.MANIFESTS[ENVIRONMENT][:1])
    original = deepcopy(access.values)
    with pytest.raises(transfer.TransferRefused, match="^destination-mode-mismatch$"):
        execute(access, "transfer")
    assert not real_creates(access) and access.values == original


def test_resume_verifies_all_existing_bundles_before_first_missing_create():
    existing = transfer.MANIFESTS[ENVIRONMENT][::3]
    access = MemoryAccess(existing=existing)
    execute(access, "resume")
    first_create = min(access.calls.index(call) for call in real_creates(access))
    for owner in (SOURCE, TARGET):
        for name in existing:
            assert access.calls.index(("snapshot", owner, name)) < first_create
    assert {call[2] for call in real_creates(access)} == set(
        transfer.MANIFESTS[ENVIRONMENT]
    ) - set(existing)


def test_resume_late_existing_mismatch_blocks_all_real_creation():
    existing = transfer.MANIFESTS[ENVIRONMENT][::3]
    access = MemoryAccess(existing=existing)
    access.values[TARGET][existing[-1]]["STORED"] = "different-existing-binding"
    original = deepcopy(access.values)
    with pytest.raises(transfer.TransferRefused, match="^existing-secret-mismatch$"):
        execute(access, "resume")
    assert not real_creates(access) and access.values == original


def test_verify_never_rewrites_existing_destination():
    access = MemoryAccess(existing=transfer.MANIFESTS[ENVIRONMENT])
    receipts, _progress, pending = execute(access, "verify")
    assert len(receipts) == 5 and not pending and not real_creates(access)


def test_uncertain_canary_creation_is_not_retried_or_blindly_deleted():
    class Uncertain(MemoryAccess):
        async def create(self, *args):
            await super().create(*args)
            raise TimeoutError(PRIVATE_VALUE)

    access, pending = Uncertain(), []
    with pytest.raises(transfer.TransferRefused, match="^canary-cleanup-pending$"):
        run(transfer.canary(access, ENVIRONMENT, "run", pending))
    assert len(pending) == 1 and pending[0]["workspace"] == SOURCE
    assert pending[0]["bundle"].startswith("denali-migration-canary-")
    assert sum(call[0] == "create" for call in access.calls) == 1
    assert not any(call[0] == "delete-canary" for call in access.calls)
    assert PRIVATE_VALUE not in json.dumps(pending)


def test_canary_cleanup_failure_is_retained_as_needed_action():
    class FailedCleanup(MemoryAccess):
        async def delete_canary(self, owner, *args):
            if owner == SOURCE:
                raise TimeoutError(PRIVATE_VALUE)
            await super().delete_canary(owner, *args)

    pending = []
    with pytest.raises(transfer.TransferRefused, match="^canary-cleanup-pending$"):
        run(transfer.canary(FailedCleanup(), ENVIRONMENT, "run", pending))
    assert len(pending) == 1 and pending[0]["workspace"] == SOURCE


def test_cli_suppresses_python_native_and_log_output_and_raw_errors(monkeypatch, capfd):
    class NoisyFailure:
        def __init__(self, _settings, **_kwargs):
            pass

        async def prepare(self):
            print(PRIVATE_VALUE)
            print(PRIVATE_VALUE, file=sys.stderr)
            os.write(1, PRIVATE_VALUE.encode())
            os.write(2, PRIVATE_VALUE.encode())
            logging.error(PRIVATE_VALUE)
            raise RuntimeError(PRIVATE_VALUE)

    monkeypatch.setattr(transfer, "ModalAccess", NoisyFailure)
    result = transfer.main(["--environment", ENVIRONMENT])
    captured = capfd.readouterr()
    assert result == 1 and captured.err == ""
    response = json.loads(captured.out)
    assert response["reason"] == "operation-unconfirmed"
    assert response["complete"] is False
    assert PRIVATE_VALUE not in captured.out


def test_cli_requires_explicit_destination_confirmation_before_access(monkeypatch, capfd):
    monkeypatch.setattr(transfer, "ModalAccess", lambda *_args, **_kw: pytest.fail("access"))
    assert transfer.main(["--mode", "transfer", "--environment", ENVIRONMENT]) == 1
    response = json.loads(capfd.readouterr().out)
    assert response["reason"] == "explicit-transfer-confirmation-required"


def test_unrecognized_refusal_label_cannot_become_cli_secret_output(monkeypatch, capfd):
    class Refusal:
        def __init__(self, *_args, **_kwargs):
            pass

        async def prepare(self):
            raise transfer.TransferRefused(PRIVATE_VALUE)

    monkeypatch.setattr(transfer, "ModalAccess", Refusal)
    assert transfer.main(["--environment", ENVIRONMENT]) == 1
    output = capfd.readouterr().out
    assert json.loads(output)["reason"] == "operation-unconfirmed"
    assert PRIVATE_VALUE not in output


@pytest.mark.parametrize("stage", ["enter", "remote", "exit"])
def test_helper_context_cleanup_covers_enter_and_execution_failures(stage):
    calls, pending = [], []

    class Context:
        async def __aenter__(self):
            calls.append("enter")
            if stage == "enter":
                raise TimeoutError(PRIVATE_VALUE)

        async def __aexit__(self, *_args):
            calls.append("exit")
            if stage == "exit":
                raise TimeoutError(PRIVATE_VALUE)

    async def remote():
        calls.append("remote")
        if stage == "remote":
            raise RuntimeError(PRIVATE_VALUE)
        return {"synthetic": True}

    app = SimpleNamespace(name="denali-secret-relay-synthetic", run=SimpleNamespace(
        aio=lambda **_kwargs: Context(),
    ))
    function = SimpleNamespace(remote=aio(remote))
    exception = transfer.TransferRefused if stage in {"enter", "exit"} else RuntimeError
    with pytest.raises(exception):
        run(transfer.call_helper(app, function, object(), ENVIRONMENT, pending))
    assert calls.count("exit") == 1
    if stage == "enter":
        assert "remote" not in calls
    assert bool(pending) == (stage in {"enter", "exit"})
    assert PRIVATE_VALUE not in json.dumps(pending)


@pytest.mark.parametrize("failure", sorted(transfer.RELAY_FAILURES))
def test_fixed_remote_diagnostics_are_classified_after_clean_helper_exit(failure):
    calls, pending = [], []

    class Context:
        async def __aenter__(self):
            calls.append("enter")

        async def __aexit__(self, *_args):
            calls.append("exit")

    async def remote():
        raise RuntimeError("migration-relay-refused:" + failure)

    app = SimpleNamespace(name="denali-secret-relay-synthetic", run=SimpleNamespace(
        aio=lambda **_kwargs: Context(),
    ))
    function = SimpleNamespace(remote=aio(remote))
    with pytest.raises(transfer.TransferRefused, match="^" + failure + "$"):
        run(transfer.call_helper(app, function, object(), ENVIRONMENT, pending))
    assert calls == ["enter", "exit"] and pending == []


@pytest.mark.parametrize("error", [
    RuntimeError("migration-relay-refused:" + PRIVATE_VALUE),
    RuntimeError("migration-relay-refused:relay-runtime-identity-mismatch", PRIVATE_VALUE),
    TypeError("migration-relay-refused:relay-runtime-identity-mismatch"),
])
def test_unrecognized_remote_errors_never_become_receipt_labels(error, capfd):
    class Context:
        async def __aenter__(self):
            pass

        async def __aexit__(self, *_args):
            pass

    async def remote():
        raise error

    app = SimpleNamespace(name="denali-secret-relay-synthetic", run=SimpleNamespace(
        aio=lambda **_kwargs: Context(),
    ))
    function = SimpleNamespace(remote=aio(remote))
    with pytest.raises(type(error)) as raised:
        run(transfer.call_helper(app, function, object(), ENVIRONMENT, []))
    assert raised.value is error
    assert capfd.readouterr() == ("", "")


def test_execute_closes_partial_client_preparation_failure():
    class Partial(MemoryAccess):
        async def prepare(self):
            self.calls.append(("prepare",))
            raise RuntimeError(PRIVATE_VALUE)

        async def close(self):
            self.calls.append(("close",))

    access = Partial()
    with pytest.raises(RuntimeError):
        execute(access, "plan")
    assert access.calls == [("prepare",), ("close",)]


def test_uncertain_real_creation_stops_without_retry_or_overwrite():
    class Uncertain(MemoryAccess):
        async def create(self, owner, environment, name, bundle):
            await super().create(owner, environment, name, bundle)
            if not name.startswith("denali-migration-canary-"):
                raise TimeoutError(PRIVATE_VALUE)

    access, progress = Uncertain(), {}
    with pytest.raises(TimeoutError):
        run(transfer.execute(access, "transfer", ENVIRONMENT, [], progress, []))
    assert len(real_creates(access)) == 1
    assert progress == {"stage": "destination-create-unconfirmed",
                        "bundle": transfer.MANIFESTS[ENVIRONMENT][0]}
    assert not any(call[0] == "delete-canary" and not call[2].startswith(
        "denali-migration-canary-"
    ) for call in access.calls)
