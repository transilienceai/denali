import { apiIngressRewrite } from "./deployment/api-ingress.mjs";

export const config = {
  framework: "vite",
  installCommand: "npm ci",
  buildCommand: "npm run build",
  outputDirectory: "dist",
  // Request-header transforms require the low-level routes format throughout.
  // Do not mix routes with rewrites, redirects or headers config properties.
  routes: [
    {
      src: "^/api(?:/.*)?$",
      headers: { "Cache-Control": "private, no-store" },
      continue: true,
    },
    // Add transport authentication in the CDN rewrite itself. A Function or
    // Routing Middleware proxy would impose a smaller evidence-upload limit.
    // Clerk/CI Authorization, raw bodies, query strings and callbacks retain
    // the existing reverse proxy behavior and application authorization.
    apiIngressRewrite(),
    // Serve real assets before the SPA fallback, matching rewrite precedence.
    { handle: "filesystem" },
    // Vercel injects Web Analytics and other platform routes under /_vercel.
    // Keep that reserved namespace out of the SPA fallback so those handlers
    // can serve JavaScript and receive events instead of returning index.html.
    { src: "^/((?!_vercel/).*)$", dest: "/index.html" },
  ],
};
