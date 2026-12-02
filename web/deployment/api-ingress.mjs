import { deploymentEnv, routes } from "@vercel/config/v1";

const productionOrigin = "https://transilience-denali-prod--denali-production-api.modal.run";
const developmentOrigin = "https://transilience-denali-dev--denali-dev-api.modal.run";
const allowedOrigins = {
  production: productionOrigin,
  preview: developmentOrigin,
  development: developmentOrigin,
  "denali-dev": developmentOrigin,
};

export function apiIngressRewrite(environment = process.env) {
  const target = environment.VERCEL_TARGET_ENV || environment.VERCEL_ENV || "development";
  const expectedOrigin = allowedOrigins[target];
  if (!expectedOrigin) throw new Error("Unsupported Denali Vercel target environment");
  const configuredOrigin = environment.MODAL_API_ORIGIN;
  if (configuredOrigin !== undefined && configuredOrigin !== expectedOrigin) {
    throw new Error("MODAL_API_ORIGIN must match the Denali target environment");
  }
  if ((environment.VERCEL_TARGET_ENV || environment.VERCEL_ENV) && !configuredOrigin) {
    throw new Error("MODAL_API_ORIGIN is required for hosted Denali deployments");
  }

  // deploymentEnv emits references resolved only by Vercel's routing layer at
  // request time. Never read credential values here or put them in VITE_* or
  // response headers. 'set' transforms replace any client-supplied Modal pair.
  const modalOrigin = deploymentEnv("MODAL_API_ORIGIN");
  return routes.rewrite("/api/:path*", `${modalOrigin}/:path*`, {
    requestHeaders: {
      "Modal-Key": deploymentEnv("DENALI_MODAL_API_PROXY_KEY"),
      "Modal-Secret": deploymentEnv("DENALI_MODAL_API_PROXY_SECRET"),
    },
  });
}
