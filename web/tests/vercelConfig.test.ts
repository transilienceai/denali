import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { getTransformedRoutes } from "@vercel/routing-utils";

import { apiIngressRewrite } from "../deployment/api-ingress.mjs";
import { config } from "../vercel.mjs";

test("Vercel routing preserves API and platform-owned routes before the SPA fallback", () => {
  const api = config.routes?.[1];
  assert.ok(api && "src" in api);
  for (const path of [
    "/api/v1/context",
    "/api/v1/connections/onboarding/callback",
    "/api/v1/connections/github/oauth/callback",
    "/api/v1/connections/entra/setup/callback",
    "/api/v1/connections/azure-repos/oauth/callback",
    "/api/v1/ci/github/123/vulnerability-imports/456/complete",
    "/api/v1/runtime/sessions/123/export",
    "/api/v1/vulnerabilities/imports",
    "/api/healthz",
    "/api/openapi.json",
    "/api/docs/oauth2-redirect",
    "/api/internal/v1/capabilities/context",
    "/api",
  ]) {
    assert.ok(new RegExp(api.src).test(path), `missing ingress for ${path}`);
    assert.equal(path.replace(new RegExp(api.src), api.dest), `$MODAL_API_ORIGIN${path.slice(4) || "/"}`);
  }
  for (const path of ["/_vercel/insights/script.js", "/assets/index.js", "/connections", "/api-other/v1/context"]) {
    assert.equal(new RegExp(api.src).test(path), false, path);
  }
  assert.deepEqual(config.routes?.[2], { handle: "filesystem" });
  const fallback = config.routes?.[3];
  assert.ok(fallback && "src" in fallback);
  assert.equal(fallback.dest, "/index.html");
  assert.equal(new RegExp(fallback.src).test("/_vercel/insights/script.js"), false);
  assert.equal(new RegExp(fallback.src).test("/connections"), true);
  assert.equal(new RegExp(fallback.src).test("/"), true);
});

const production = "https://transilience-denali-prod--denali-production-api.modal.run";
const development = "https://transilience-denali-dev--denali-dev-api.modal.run";
const secretNames = ["DENALI_MODAL_API_PROXY_KEY", "DENALI_MODAL_API_PROXY_SECRET"];

test("compiled transport overwrites client Modal headers without replacing application authorization", () => {
  const route = apiIngressRewrite();
  assert.deepEqual(route.transforms, secretNames.map((name, index) => ({
    type: "request.headers",
    op: "set",
    target: { key: index === 0 ? "Modal-Key" : "Modal-Secret" },
    args: `$${name}`,
    env: [name],
  })));
  assert.deepEqual(route.env, ["MODAL_API_ORIGIN"]);
  // No method/query/body/Authorization transform or application fetch loop is
  // introduced. Vercel retains the existing bytes, redirects and streaming.
  assert.equal(route.has, undefined);
  assert.equal(route.missing, undefined);
  assert.equal(route.respectOriginCacheControl, undefined);
  assert.equal(JSON.stringify(config).includes('"response.headers"'), false);
  assert.equal(JSON.stringify(config).toLowerCase().includes('"authorization"'), false);
  assert.equal(config.functions, undefined);
});

test("Vercel's routing compiler accepts the complete config without mixed routing formats", () => {
  assert.equal(config.rewrites, undefined);
  assert.equal(config.redirects, undefined);
  assert.equal(config.headers, undefined);
  const compiled = getTransformedRoutes(config);
  assert.equal(compiled.error, null);
  assert.ok(compiled.routes);
  assert.deepEqual(compiled.routes[0], {
    src: "^/api(?:/.*)?$",
    headers: { "Cache-Control": "private, no-store" },
    continue: true,
  });
  assert.deepEqual(compiled.routes[2], { handle: "filesystem" });
});

test("production and development ingress reject mismatched or unreviewed target origins", () => {
  assert.doesNotThrow(() => apiIngressRewrite({ VERCEL_ENV: "production", MODAL_API_ORIGIN: production }));
  assert.doesNotThrow(() => apiIngressRewrite({ VERCEL_ENV: "preview", MODAL_API_ORIGIN: development }));
  assert.doesNotThrow(() => apiIngressRewrite({ VERCEL_ENV: "development", MODAL_API_ORIGIN: development }));
  assert.doesNotThrow(() => apiIngressRewrite({ VERCEL_ENV: "production", VERCEL_TARGET_ENV: "denali-dev", MODAL_API_ORIGIN: development }));
  for (const environment of [
    { VERCEL_ENV: "production", MODAL_API_ORIGIN: development },
    { VERCEL_ENV: "preview", MODAL_API_ORIGIN: production },
    { VERCEL_ENV: "production", MODAL_API_ORIGIN: `${production}/` },
    { VERCEL_ENV: "production", MODAL_API_ORIGIN: `${production}.attacker.example` },
    { VERCEL_ENV: "production", MODAL_API_ORIGIN: "https://attacker.example" },
    { VERCEL_ENV: "production" },
    { VERCEL_TARGET_ENV: "unreviewed", MODAL_API_ORIGIN: production },
  ]) assert.throws(() => apiIngressRewrite(environment), /Denali|MODAL_API_ORIGIN/);
});

test("destination workspace uses its own exact environment and runtime credential references", () => {
  for (const [target, origin] of [
    ["production", "https://transilience-dev-denali-prod--denali-production-api.modal.run"],
    ["preview", "https://transilience-dev-denali-dev--denali-dev-api.modal.run"],
    ["denali-dev", "https://transilience-dev-denali-dev--denali-dev-api.modal.run"],
  ]) {
    const route = apiIngressRewrite({
      VERCEL_TARGET_ENV: target,
      DENALI_MODAL_WORKSPACE: "transilience-dev",
      MODAL_API_ORIGIN: origin,
    });
    assert.deepEqual(route.transforms?.map((transform) => transform.args), [
      "$DENALI_TRANSILIENCE_DEV_API_PROXY_KEY", "$DENALI_TRANSILIENCE_DEV_API_PROXY_SECRET",
    ]);
    assert.equal(JSON.stringify(route).includes('"response.headers"'), false);
  }
  for (const environment of [
    { VERCEL_ENV: "production", DENALI_MODAL_WORKSPACE: "transilience-dev", MODAL_API_ORIGIN: production },
    { VERCEL_ENV: "preview", DENALI_MODAL_WORKSPACE: "transilience-dev", MODAL_API_ORIGIN: "https://transilience-dev-denali-prod--denali-production-api.modal.run" },
    { VERCEL_ENV: "production", DENALI_MODAL_WORKSPACE: "transilience", MODAL_API_ORIGIN: "https://transilience-dev-denali-prod--denali-production-api.modal.run" },
    { DENALI_MODAL_WORKSPACE: "unknown" },
    { DENALI_MODAL_WORKSPACE: "" },
  ]) assert.throws(() => apiIngressRewrite(environment), /Denali|MODAL_API_ORIGIN/);
});

test("configuration compilation retains runtime references even with credentials in the build environment", () => {
  const keySentinel = "wk-test-build-must-not-inline-20261202";
  const secretSentinel = "ws-test-build-must-not-inline-20261202";
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", `
    const { config } = await import(${JSON.stringify(new URL("../vercel.mjs", import.meta.url).href)});
    process.stdout.write(JSON.stringify(config));
  `], {
    encoding: "utf8",
    env: {
      ...process.env,
      VERCEL_ENV: "production",
      VERCEL_TARGET_ENV: "production",
      MODAL_API_ORIGIN: production,
      DENALI_MODAL_API_PROXY_KEY: keySentinel,
      DENALI_MODAL_API_PROXY_SECRET: secretSentinel,
    },
  });
  assert.equal(result.status, 0, result.stderr);
  const compiled = JSON.parse(result.stdout);
  assert.equal(result.stdout.includes(keySentinel), false);
  assert.equal(result.stdout.includes(secretSentinel), false);
  assert.ok(result.stdout.includes("$DENALI_MODAL_API_PROXY_KEY"));
  assert.ok(result.stdout.includes("$DENALI_MODAL_API_PROXY_SECRET"));
  assert.ok(compiled.routes.every((route: { transforms?: { type: string }[] }) =>
    route.transforms?.every((transform) => transform.type === "request.headers") ?? true));
});

test("frontend and response configuration expose no proxy credential", () => {
  const vite = readFileSync(new URL("../vite.config.ts", import.meta.url), "utf8");
  const client = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");
  for (const name of secretNames) {
    assert.equal(vite.includes(name), false);
    assert.equal(client.includes(name), false);
  }
  const headers = JSON.stringify(config.routes?.flatMap((route) => "headers" in route ? [route.headers] : []));
  assert.equal(headers.includes("Modal-Key"), false);
  assert.equal(headers.includes("Modal-Secret"), false);
  assert.ok(headers.includes("private, no-store"));
});
