#!/usr/bin/env python3
"""Exact, confidential transfer of Denali's four named bundles per environment.

Default plan is metadata-only. Non-plan modes require explicit confirmation and
prove encryption/key membership with disposable canaries before any real copy.
Values/envelopes/value digests/key names are never emitted or written to disk.
All lifecycle/creation uses public Modal SDK APIs. The sole reviewed private
compatibility boundary is Secret._get_keys(refresh=True), metadata only, pinned
to SDK 1.6.1 because its public Secret.info() omits the stored key manifest.
No raw RPC, environment-difference inference, application import, overwrite,
credential rotation, deployment, provider request or consumer cutover exists.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import warnings
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

from modal_migration_preflight import (
    CORE_SECRETS,
    ENVIRONMENTS,
    WORKSPACE_IDS,
    MigrationFailure,
    Runner,
    Settings,
    workspace_identity,
)

SDK_VERSION = "1.6.1"
MAX_KEYS = 512
MAX_PLAINTEXT = 4 * 1024 * 1024
METADATA_TIMEOUT = 25
HELPER_TIMEOUT = 90
IMAGE_TIMEOUT = 240
MANIFESTS = {
    environment: (
        CORE_SECRETS[environment],
        "denali-github-provider",
        "denali-platform-modal-proxy",
        "shasta-denali-bridge",
    )
    for environment in ENVIRONMENTS
}
RESERVED_RUNTIME_KEYS = frozenset(
    {
        "MODAL_TOKEN_ID",
        "MODAL_TOKEN_SECRET",
        "MODAL_TASK_ID",
        "MODAL_TASK_SECRET",
        "MODAL_IDENTITY_TOKEN",
        "MODAL_IDENTITY_TOKEN_PATH",
        "MODAL_IDENTITY_TOKEN_FILE",
        "MODAL_FUNCTION_ID",
        "MODAL_APP_ID",
        "MODAL_WORKSPACE",
        "MODAL_ENVIRONMENT",
        "MODAL_SERVER_URL",
        "MODAL_PROFILE",
        "MODAL_IS_REMOTE",
        "MODAL_AUTOMOUNT",
    }
)
RELAY_FAILURES = frozenset(
    {
        "relay-identity-token-invalid",
        "relay-runtime-identity-mismatch",
        "relay-identity-token-expired",
        "relay-transfer-context-invalid",
        "relay-confidential-read-failed",
        "relay-encryption-failed",
    }
)
SAFE_FAILURES = frozenset(
    {
        "invalid-key-metadata",
        "reserved-runtime-key",
        "invalid-confidential-bundle",
        "invalid-confidential-envelope",
        "unsupported-sdk-version",
        "workspace-identity-mismatch",
        "profile-api-credentials-unavailable",
        "secret-list-budget",
        "secret-identity-mismatch",
        "unsupported-key-metadata",
        "runtime-workspace-mismatch",
        "secret-metadata-changed",
        "canary-cleanup-refused",
        "canary-name-conflict",
        "canary-mismatch",
        "canary-cleanup-pending",
        "named-secret-scope-mismatch",
        "destination-mode-mismatch",
        "existing-secret-mismatch",
        "destination-secret-mismatch",
        "source-secret-changed",
        "explicit-transfer-confirmation-required",
        "helper-run-cleanup-unconfirmed",
        "client-cleanup-pending",
    }
) | RELAY_FAILURES


class TransferRefused(Exception):
    """Only fixed controller labels may cross the operator boundary."""


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def checked_keys(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)) or len(value) > MAX_KEYS:
        raise TransferRefused("invalid-key-metadata")
    if any(
        not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,255}", key)
        for key in value
    ) or len(set(value)) != len(value):
        raise TransferRefused("invalid-key-metadata")
    if RESERVED_RUNTIME_KEYS.intersection(value) or any(key.startswith("MODAL_") for key in value):
        raise TransferRefused("reserved-runtime-key")
    return sorted(value)


def checked_bundle(value: Any, keys: list[str]) -> dict[str, str]:
    if (
        not isinstance(value, dict)
        or set(value) != set(keys)
        or any(not isinstance(item, str) or "\0" in item for item in value.values())
        or len(canonical(value)) > MAX_PLAINTEXT
    ):
        raise TransferRefused("invalid-confidential-bundle")
    return value


def open_envelope(private: Any, context: dict, envelope: Any) -> dict[str, str]:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        if not isinstance(envelope, dict) or set(envelope) != {"wrapped", "nonce", "cipher"}:
            raise ValueError
        decoded = {}
        for key, value in envelope.items():
            if not isinstance(value, str) or len(value) > MAX_PLAINTEXT * 2:
                raise ValueError
            decoded[key] = base64.b64decode(value, validate=True)
        if len(decoded["nonce"]) != 12 or len(decoded["wrapped"]) != 256:
            raise ValueError
        aad = canonical(context)
        aes_key = private.decrypt(
            decoded["wrapped"],
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=aad,
            ),
        )
        plain = AESGCM(aes_key).decrypt(decoded["nonce"], decoded["cipher"], aad)
        if len(plain) > MAX_PLAINTEXT:
            raise ValueError
        value = json.loads(plain)
        if not isinstance(value, dict) or set(value) != {"context", "bundle"}:
            raise ValueError
        if value["context"] != context:
            raise ValueError
        return value["bundle"]
    except Exception:
        raise TransferRefused("invalid-confidential-envelope") from None


def make_helper(secret: Any | None, context: dict, keys: list[str], recipient: bytes):
    """Self-contained serialized helper; no application image or controller credentials."""
    import modal

    image = (
        modal.Image.debian_slim(python_version="3.12")
        .pip_install(
            "cryptography==50.0.1",
        )
        .env(
            {
                "DENALI_CANARY_DEFAULT": "same-default",
                "DENALI_CANARY_DIFFERENT_DEFAULT": "image-default",
                "DENALI_CANARY_NOT_A_SECRET": "excluded",
                "PYTHONUNBUFFERED": "1",
            }
        )
    )
    app_name = "denali-secret-relay-" + uuid4().hex[:16]
    app = modal.App(app_name)
    function_name = "relay"
    pinned_context = dict(context)
    pinned_keys = tuple(keys)

    def relay():
        import base64
        import hashlib
        import json
        import os
        import time

        failure = "relay-identity-token-invalid"
        try:
            # This probe returns only verified labels, never the identity token.
            token = os.environ["MODAL_IDENTITY_TOKEN"]
            parts = token.split(".")
            if len(parts) != 3 or len(parts[1]) > 32768:
                raise ValueError
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            failure = "relay-runtime-identity-mismatch"
            expected = {
                "iss": "https://oidc.modal.com",
                "aud": "oidc.modal.com",
                "workspace_id": pinned_context["owner"],
                "environment_name": pinned_context["environment"],
                "app_name": app_name,
                "function_name": function_name,
            }
            if any(claims.get(key) != value for key, value in expected.items()):
                raise ValueError
            failure = "relay-identity-token-expired"
            if type(claims.get("exp")) not in (int, float) or claims["exp"] <= time.time():
                raise ValueError
            failure = "relay-transfer-context-invalid"
            if pinned_context["purpose"] == "workspace-proof":
                if pinned_keys or recipient:
                    raise ValueError
                return {
                    "verified": True,
                    "workspace_id": claims["workspace_id"],
                    "environment": claims["environment_name"],
                }
            if pinned_context["purpose"] != "exact-secret-transfer":
                raise ValueError
            if any(key.startswith("MODAL_") for key in pinned_keys):
                raise ValueError
            if hashlib.sha256(recipient).hexdigest() != pinned_context["recipient_sha256"]:
                raise ValueError
            manifest = json.dumps(
                list(pinned_keys), sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode()
            if hashlib.sha256(manifest).hexdigest() != pinned_context["manifest_sha256"]:
                raise ValueError
            failure = "relay-confidential-read-failed"
            bundle = {key: os.environ[key] for key in pinned_keys}
            plain = json.dumps(
                {"context": pinned_context, "bundle": bundle},
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode()
            if len(plain) > 4 * 1024 * 1024:
                raise ValueError
            failure = "relay-encryption-failed"
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            aad = json.dumps(
                pinned_context, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode()
            aes_key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
            wrapped = serialization.load_pem_public_key(recipient).encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=aad,
                ),
            )
            cipher = AESGCM(aes_key).encrypt(nonce, plain, aad)
            return {
                key: base64.b64encode(item).decode()
                for key, item in (
                    ("wrapped", wrapped),
                    ("nonce", nonce),
                    ("cipher", cipher),
                )
            }
        except Exception:
            raise RuntimeError("migration-relay-refused:" + failure) from None

    function = app.function(
        # Serialized nested functions otherwise inherit their qualified Python
        # name, which differs from the exact OIDC function-name pin above.
        name=function_name,
        image=image,
        secrets=[secret] if secret is not None else [],
        timeout=60,
        retries=0,
        cpu=0.25,
        memory=256,
        max_containers=1,
        serialized=True,
    )(relay)
    return app, function


async def call_helper(app, function, client, environment, cleanup_pending=None):
    context = app.run.aio(client=client, environment_name=environment)
    entered = False
    try:
        await asyncio.wait_for(context.__aenter__(), IMAGE_TIMEOUT)
        entered = True
        return await asyncio.wait_for(function.remote.aio(), HELPER_TIMEOUT)
    except BaseException as error:
        if not entered:
            # SDK 1.6.1 App.run's cancelled async generator executes its own
            # disconnect finally. Also explicitly close our public context.
            # A timed-out enter can have created a server App before yielding;
            # absence of an acknowledged app ID is not proof of remote cleanup.
            try:
                await asyncio.wait_for(context.__aexit__(None, None, None), METADATA_TIMEOUT)
            except BaseException:
                pass
            if cleanup_pending is not None:
                cleanup_pending.append(
                    {"kind": "ephemeral-helper", "environment": environment, "app": app.name}
                )
            raise TransferRefused("helper-run-cleanup-unconfirmed") from None
        # Only our exact, fixed remote labels may cross the receipt boundary.
        # SDK/provider messages, claim values and confidential locals never do.
        if type(error) is RuntimeError and len(error.args) == 1:
            for failure in RELAY_FAILURES:
                if error.args[0] == "migration-relay-refused:" + failure:
                    raise TransferRefused(failure) from None
        raise
    finally:
        if entered:
            try:
                await asyncio.wait_for(context.__aexit__(None, None, None), METADATA_TIMEOUT)
            except BaseException:
                if cleanup_pending is not None:
                    cleanup_pending.append(
                        {"kind": "ephemeral-helper", "environment": environment, "app": app.name}
                    )
                raise TransferRefused("helper-run-cleanup-unconfirmed") from None


class ModalAccess:
    """Current public SDK lifecycle with one explicitly reviewed metadata accessor."""

    def __init__(self, settings: Settings, cleanup_pending=None):
        self.settings = settings
        self.clients = {}
        self.cleanup_pending = cleanup_pending if cleanup_pending is not None else []

    async def prepare(self):
        if version("modal") != SDK_VERSION:
            raise TransferRefused("unsupported-sdk-version")
        # The official CLI proves exact authenticated IDs before any helper or mount.
        for owner, profile in (
            ("transilience", self.settings.source_profile),
            ("transilience-dev", self.settings.destination_profile),
        ):
            try:
                await asyncio.to_thread(workspace_identity, Runner(self.settings), profile, owner)
            except MigrationFailure:
                raise TransferRefused("workspace-identity-mismatch") from None
        import modal
        from modal.config import config

        for owner, profile in (
            ("transilience", self.settings.source_profile),
            ("transilience-dev", self.settings.destination_profile),
        ):
            # Explicitly authorized profile use; no environment override, manual
            # token export, local credential-file parsing, or credential output.
            key = config.get("token_id", profile=profile, use_env=False)
            secret = config.get("token_secret", profile=profile, use_env=False)
            if not isinstance(key, str) or not isinstance(secret, str) or not key or not secret:
                raise TransferRefused("profile-api-credentials-unavailable")
            client = await asyncio.wait_for(
                modal.Client.from_credentials.aio(key, secret), METADATA_TIMEOUT
            )
            # Record immediately so even partial prepare failures close it.
            self.clients[owner] = client
            workspace = modal.Workspace.from_context(client=client)
            await asyncio.wait_for(workspace.hydrate.aio(), METADATA_TIMEOUT)
            if workspace.name != owner:
                raise TransferRefused("workspace-identity-mismatch")
            del key, secret

    async def close(self):
        pending = False
        for client in self.clients.values():
            try:
                await asyncio.wait_for(client.__aexit__(None, None, None), METADATA_TIMEOUT)
            except BaseException:
                pending = True
        self.clients.clear()
        if pending:
            raise TransferRefused("client-cleanup-pending") from None

    async def names(self, owner, environment):
        import modal

        secrets = await asyncio.wait_for(
            modal.Secret.objects.list.aio(
                environment_name=environment,
                max_objects=1025,
                client=self.clients[owner],
            ),
            METADATA_TIMEOUT,
        )
        if len(secrets) > 1024 or any(not isinstance(item.name, str) for item in secrets):
            raise TransferRefused("secret-list-budget")
        return {item.name for item in secrets}

    async def metadata(self, owner, environment, name):
        import modal

        if version("modal") != SDK_VERSION:
            raise TransferRefused("unsupported-sdk-version")
        secret = modal.Secret.from_name(name, environment_name=environment)
        await asyncio.wait_for(secret.hydrate.aio(client=self.clients[owner]), METADATA_TIMEOUT)
        info = await asyncio.wait_for(secret.info.aio(), METADATA_TIMEOUT)
        if info.name != name or info.environment_name != environment:
            raise TransferRefused("secret-identity-mismatch")
        # Sole approved private boundary. This reads authenticated stored key
        # metadata; it neither returns values nor infers membership from defaults.
        accessor = getattr(secret, "_get_keys", None)
        if accessor is None or not hasattr(accessor, "aio"):
            raise TransferRefused("unsupported-key-metadata")
        keys = checked_keys(await asyncio.wait_for(accessor.aio(refresh=True), METADATA_TIMEOUT))
        if not isinstance(secret.object_id, str) or not secret.object_id.startswith("st-"):
            raise TransferRefused("secret-identity-mismatch")
        return {"id": secret.object_id, "keys": keys, "secret": secret}

    async def prove_runtime(self, owner, environment, run):
        context = {
            "purpose": "workspace-proof",
            "owner": WORKSPACE_IDS[owner],
            "environment": environment,
            "run": run,
        }
        app, function = make_helper(None, context, [], b"")
        result = await call_helper(
            app, function, self.clients[owner], environment, self.cleanup_pending
        )
        if result != {
            "verified": True,
            "workspace_id": WORKSPACE_IDS[owner],
            "environment": environment,
        }:
            raise TransferRefused("runtime-workspace-mismatch")

    async def snapshot(self, owner, environment, name, run):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        before = await self.metadata(owner, environment, name)
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        context = {
            "purpose": "exact-secret-transfer",
            "run": run,
            "source": WORKSPACE_IDS["transilience"],
            "target": WORKSPACE_IDS["transilience-dev"],
            "owner": WORKSPACE_IDS[owner],
            "environment": environment,
            "bundle": name,
            "secret_id": before["id"],
            "recipient_sha256": hashlib.sha256(public).hexdigest(),
            "manifest_sha256": hashlib.sha256(canonical(before["keys"])).hexdigest(),
        }
        app, function = make_helper(before["secret"], context, before["keys"], public)
        envelope = await call_helper(
            app, function, self.clients[owner], environment, self.cleanup_pending
        )
        bundle = checked_bundle(open_envelope(private, context, envelope), before["keys"])
        after = await self.metadata(owner, environment, name)
        if after["id"] != before["id"] or after["keys"] != before["keys"]:
            raise TransferRefused("secret-metadata-changed")
        return bundle

    async def create(self, owner, environment, name, bundle):
        import modal

        # Public CREATE_FAIL_IF_EXISTS semantics. Never allow_existing or update.
        await asyncio.wait_for(
            modal.Secret.objects.create.aio(
                name,
                bundle,
                environment_name=environment,
                client=self.clients[owner],
            ),
            METADATA_TIMEOUT,
        )

    async def delete_canary(self, owner, environment, name, object_id):
        import modal

        if not name.startswith("denali-migration-canary-"):
            raise TransferRefused("canary-cleanup-refused")
        metadata = await self.metadata(owner, environment, name)
        if metadata["id"] != object_id:
            raise TransferRefused("canary-cleanup-refused")
        await asyncio.wait_for(
            modal.Secret.objects.delete.aio(
                name,
                environment_name=environment,
                client=self.clients[owner],
            ),
            METADATA_TIMEOUT,
        )


async def canary(access, environment, run, cleanup_pending):
    name = "denali-migration-canary-" + uuid4().hex
    dummy = {
        "DENALI_CANARY_DEFAULT": "same-default",
        "DENALI_CANARY_DIFFERENT_DEFAULT": "stored-not-default",
        "DENALI_CANARY_EMPTY": "",
        "DENALI_CANARY_UNUSED": uuid4().hex,
        "DENALI_CANARY_TEXT": "∞—测试\nline-two\n",
        "PYTHONUNBUFFERED": "0",
    }
    owned = []
    try:
        for owner in ("transilience", "transilience-dev"):
            if name in await access.names(owner, environment):
                raise TransferRefused("canary-name-conflict")
        for owner in ("transilience", "transilience-dev"):
            pending = {"workspace": owner, "environment": environment, "bundle": name}
            cleanup_pending.append(pending)
            await access.create(owner, environment, name, dummy)
            metadata = await access.metadata(owner, environment, name)
            owned.append((owner, metadata["id"], pending))
            copied = await access.snapshot(owner, environment, name, run)
            if not hmac.compare_digest(canonical(dummy), canonical(copied)):
                raise TransferRefused("canary-mismatch")
        return {"bundle": "disposable-canary", "key_count": len(dummy), "verified": True}
    finally:
        for owner, object_id, pending in owned:
            try:
                await access.delete_canary(owner, environment, name, object_id)
                cleanup_pending.remove(pending)
            except Exception:
                pass
        if cleanup_pending:
            raise TransferRefused("canary-cleanup-pending") from None


async def execute(access, mode, environment, receipts, progress, cleanup_pending):
    try:
        await _execute(access, mode, environment, receipts, progress, cleanup_pending)
    finally:
        close = getattr(access, "close", None)
        if close is not None:
            await close()


async def _execute(access, mode, environment, receipts, progress, cleanup_pending):
    await access.prepare()
    expected = set(MANIFESTS[environment])
    source = await access.names("transilience", environment)
    target = await access.names("transilience-dev", environment)
    if source != expected or not target <= expected:
        raise TransferRefused("named-secret-scope-mismatch")
    if mode == "transfer" and target or mode == "verify" and target != expected:
        raise TransferRefused("destination-mode-mismatch")
    for owner, names in (("transilience", source), ("transilience-dev", target)):
        for name in sorted(names):
            await access.metadata(owner, environment, name)
    if mode == "plan":
        return
    run = uuid4().hex
    progress.update(stage="runtime-workspace-proof", bundle=None)
    for owner in ("transilience", "transilience-dev"):
        await access.prove_runtime(owner, environment, run)
    progress.update(stage="canary", bundle=None)
    receipts.append(await canary(access, environment, run, cleanup_pending))
    if mode == "canary":
        return
    # Resume verifies ALL existing destination bundles before creating any real
    # missing bundle. An unequal existing Secret is never skipped or rewritten.
    for name in MANIFESTS[environment]:
        if name in target:
            progress.update(stage="existing-confidential-verification", bundle=name)
            before = await access.snapshot("transilience", environment, name, run)
            copied = await access.snapshot("transilience-dev", environment, name, run)
            if not hmac.compare_digest(canonical(before), canonical(copied)):
                raise TransferRefused("existing-secret-mismatch")
    for name in MANIFESTS[environment]:
        progress.update(stage="confidential-transfer", bundle=name)
        before = await access.snapshot("transilience", environment, name, run)
        if name not in target:
            progress.update(stage="destination-create-unconfirmed", bundle=name)
            await access.create("transilience-dev", environment, name, before)
        copied = await access.snapshot("transilience-dev", environment, name, run)
        if not hmac.compare_digest(canonical(before), canonical(copied)):
            raise TransferRefused("destination-secret-mismatch")
        reread = await access.snapshot("transilience", environment, name, run)
        if not hmac.compare_digest(canonical(before), canonical(reread)):
            raise TransferRefused("source-secret-changed")
        receipts.append({"bundle": name, "key_count": len(before), "verified": True})
        del before, copied, reread


@contextmanager
def confidential_output():
    previous = logging.root.manager.disable
    saved = []
    try:
        logging.disable(logging.CRITICAL)
        with open(os.devnull, "w") as sink:
            # Also suppress native SDK stderr, not only Python print/loggers.
            for fd in (1, 2):
                saved.append((fd, os.dup(fd)))
                os.dup2(sink.fileno(), fd)
            with redirect_stdout(sink), redirect_stderr(sink), warnings.catch_warnings(record=True):
                yield
    finally:
        for fd, backup in saved:
            os.dup2(backup, fd)
            os.close(backup)
        logging.disable(previous)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode", choices=("plan", "canary", "transfer", "verify", "resume"), default="plan"
    )
    parser.add_argument("--environment", choices=ENVIRONMENTS, required=True)
    parser.add_argument("--confirm-workspace")
    parser.add_argument("--modal-bin", default=sys.executable)
    args = parser.parse_args(arguments)
    receipts, cleanup_pending = [], []
    progress = {"stage": "preflight", "bundle": None}
    ok, reason = False, None
    try:
        with confidential_output():
            if args.mode != "plan" and args.confirm_workspace != "transilience-dev":
                raise TransferRefused("explicit-transfer-confirmation-required")
            # modal_bin accepts the real CLI executable. The default resolves
            # its same-environment console script without exposing credentials.
            modal_bin = args.modal_bin
            if modal_bin == sys.executable:
                modal_bin = str(Path(sys.executable).parent / "modal")
            access = ModalAccess(Settings(modal_bin=modal_bin), cleanup_pending=cleanup_pending)
            asyncio.run(
                execute(access, args.mode, args.environment, receipts, progress, cleanup_pending)
            )
            ok = True
    except BaseException as error:
        # Only our fixed labels are retained. No SDK/provider error, traceback,
        # locals, value digests or ciphertext reaches stdout or a receipt file.
        reason = (
            error.args[0]
            if type(error) is TransferRefused
            and len(error.args) == 1
            and error.args[0] in SAFE_FAILURES
            else "operation-unconfirmed"
        )
    print(
        json.dumps(
            {
                "ok": ok,
                "mode": args.mode,
                "environment": args.environment,
                "source": "transilience",
                "target": "transilience-dev",
                "sdk": SDK_VERSION,
                "reason": reason,
                "bundles": receipts,
                "cleanup_pending": cleanup_pending,
                "progress": {"stage": "verified", "bundle": None} if ok else progress,
                "complete": ok
                and (
                    args.mode in {"plan", "canary"}
                    or len(receipts) == 1 + len(MANIFESTS[args.environment])
                ),
                "controller_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            }
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
