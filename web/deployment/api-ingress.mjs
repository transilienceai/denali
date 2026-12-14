import { deploymentEnv, routes } from "@vercel/config/v1";
import deploymentTargets from "./modal-targets.json" with { type: "json" };

const environments = {
  production: "production",
  preview: "development",
  development: "development",
  "denali-dev": "development",
};

export function apiIngressRewrite(environment = process.env) {
  const target = environment.VERCEL_TARGET_ENV || environment.VERCEL_ENV || "development";
  if (!Object.hasOwn(environments, target)) throw new Error("Unsupported Denali Vercel target environment");
  const workspace = environment.DENALI_MODAL_WORKSPACE ?? "transilience";
  const targets = deploymentTargets.environments[environments[target]].targets;
  if (!Object.hasOwn(targets, workspace)) throw new Error("Unsupported Denali Modal workspace");
  const selected = targets[workspace];
  const configuredOrigin = environment.MODAL_API_ORIGIN;
  if (configuredOrigin !== undefined && configuredOrigin !== selected.modal_origin) {
    throw new Error("MODAL_API_ORIGIN must match the Denali target environment and workspace");
  }
  if ((environment.VERCEL_TARGET_ENV || environment.VERCEL_ENV) && !configuredOrigin) {
    throw new Error("MODAL_API_ORIGIN is required for hosted Denali deployments");
  }

  // deploymentEnv emits references resolved only by Vercel's routing layer at
  // request time. Never read credential values here or put them in VITE_* or
  // response headers. 'set' transforms replace any client-supplied Modal pair.
  const modalOrigin = deploymentEnv("MODAL_API_ORIGIN");
  const route = routes.rewrite("/api/:path*", `${modalOrigin}/:path*`, {
    requestHeaders: {
      "Modal-Key": deploymentEnv(selected.proxy_key_name),
      "Modal-Secret": deploymentEnv(selected.proxy_secret_name),
    },
  });
  if (environments[target] === "development") {
    // Vercel authenticates automation at its edge. Never forward that credential
    // or its optional cookie-creation instruction into the Modal application.
    for (const key of [
      "x-vercel-trusted-oidc-idp-token", "x-vercel-protection-bypass", "x-vercel-set-bypass-cookie",
    ]) {
      route.transforms.push({ type: "request.headers", op: "delete", target: { key } });
    }
  }
  return route;
}
