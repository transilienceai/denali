import { routes } from "@vercel/config/v1";
import { apiIngressRewrite } from "./deployment/api-ingress.mjs";

export const config = {
  framework: "vite",
  installCommand: "npm ci",
  buildCommand: "npm run build",
  outputDirectory: "dist",
  rewrites: [
    // Add transport authentication in the CDN rewrite itself. A Function or
    // Routing Middleware proxy would impose a smaller evidence-upload limit.
    // Clerk/CI Authorization, raw bodies, query strings and callbacks retain
    // the existing reverse proxy behavior and application authorization.
    apiIngressRewrite(),
    // Vercel injects Web Analytics and other platform routes under /_vercel.
    // Keep that reserved namespace out of the SPA fallback so those handlers
    // can serve JavaScript and receive events instead of returning index.html.
    routes.rewrite("/:path((?!_vercel/).*)", "/index.html"),
  ],
  headers: [
    {
      source: "/api/:path*",
      headers: [{ key: "Cache-Control", value: "private, no-store" }],
    },
  ],
};
