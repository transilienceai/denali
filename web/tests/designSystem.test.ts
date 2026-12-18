import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const tokens = readFileSync(new URL("../src/design-tokens.css", import.meta.url), "utf8");
const styles = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
const index = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const favicon = readFileSync(new URL("../public/favicon.ico", import.meta.url));

test("vendors the canonical Transilience role-token snapshot for plain CSS", () => {
  assert.match(tokens, /Snapshot digest: d0a557b38a98/);
  assert.match(tokens, /--color-role-surface-page-default:/);
  assert.match(tokens, /--color-role-surface-action-default:/);
  assert.match(tokens, /:root\.dark/);
  assert.match(tokens, /@media \(prefers-color-scheme: dark\)/);
  assert.match(tokens, /@media \(max-width: 767px\)/);
  assert.doesNotMatch(tokens, /(^|\n)\s*@(theme|utility)\b/);
});

test("Denali foundations consume mapped tokens and Inter", () => {
  assert.match(styles, /^@import "\.\/design-tokens\.css";/);
  assert.match(styles, /font-family: "Inter", system-ui, sans-serif/);
  assert.match(styles, /--ink: var\(--color-role-text-content-heading\)/);
  assert.match(styles, /--panel: var\(--color-role-surface-container-default\)/);
  assert.match(styles, /--coral: var\(--color-role-surface-action-default\)/);
  assert.match(styles, /--denali-brand-primary: #895bf7/);
  assert.match(styles, /--color-role-foreground-brand: var\(--denali-brand-primary\)/);
  assert.match(styles, /--app-sidebar-fg-active: var\(--color-role-foreground-accent\)/);
  assert.doesNotMatch(styles, /DM Sans|Manrope|IBM Plex Sans/);
});

test("connection evidence states use theme-aware role surfaces", () => {
  assert.match(styles, /\.validation-summary \{[\s\S]*?background: var\(--color-role-status-low-subtle\)/);
  assert.match(styles, /\.validation-summary\.partial \{[\s\S]*?background: var\(--color-role-status-medium-subtle\)/);
  assert.match(styles, /\.validation-summary\.unhealthy \{[\s\S]*?background: var\(--color-role-status-critical-subtle\)/);
  assert.match(styles, /\.validation-grid > div,[\s\S]*?background: var\(--color-role-surface-container-default\)/);
  assert.match(styles, /\.validation-grid > div\.not_applicable \{[\s\S]*?background: var\(--color-role-surface-component-subtle\)/);
  assert.match(styles, /\.region-discovery \{[\s\S]*?background: var\(--color-role-status-low-subtle\)/);
});

test("runtime investigation surfaces preserve dark-mode evidence and authority states", () => {
  assert.match(styles, /\.investigation-metric,[\s\S]*?background: var\(--color-role-surface-container-default\)/);
  assert.match(styles, /\.investigation-chain \{[\s\S]*?background-color: var\(--color-role-surface-component-subtle\)/);
  assert.match(styles, /\.investigation-constraints > div\.attention \{[\s\S]*?background: var\(--color-role-status-medium-subtle\)/);
  assert.match(styles, /\.investigation-response-boundary \{[\s\S]*?background: var\(--color-role-status-low-subtle\)/);
});

test("persistent casework uses theme-aware queue and control surfaces", () => {
  assert.match(styles, /\.casework-table-row \{[\s\S]*?background: var\(--color-role-surface-container-default\)/);
  assert.match(styles, /\.casework-control-boundary,[\s\S]*?background: var\(--color-role-status-low-subtle\)/);
  assert.match(styles, /\.casework-edit-form textarea,[\s\S]*?background: var\(--color-role-surface-component-default\)/);
  assert.match(styles, /\.detection-casework-control \{[\s\S]*?background: var\(--color-role-surface-container-inverse\)/);
});

test("ships Denali's favicon from the public root", () => {
  assert.match(index, /<link rel="icon" href="\/favicon\.ico" sizes="any" \/>/);
  assert.ok(favicon.byteLength > 0);
});

test("workspace styles use defined roles, type tokens and shared motion settings", () => {
  const entry = readFileSync(new URL("../src/design-system.css", import.meta.url), "utf8");
  const sheets = [...entry.matchAll(/@import "\.\/(.+?\.css)";/g)].map(([, name]) => ({
    name, css: readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8"),
  }));
  assert.equal(sheets[0]?.name, "styles.css");
  const definitions = new Set(
    [tokens, ...sheets.map(({ css }) => css)].flatMap((css) =>
      [...css.matchAll(/(--[\w-]+)\s*:/g)].map((match) => match[1]),
    ),
  );
  // styles.css also contains the legacy pages. All new feature sheets are token-only.
  for (const { name, css } of sheets.slice(1)) {
    assert.doesNotMatch(css, /#[\da-f]{3,8}\b|var\(--color-(?:primitive|semantic)-|font(?:-size)?:[^;{}]*\dpx/i, name);
    for (const [, token] of css.matchAll(/var\((--[\w-]+)\)/g)) {
      assert.ok(definitions.has(token), `${name} references undefined ${token}`);
    }
  }
  const motion = sheets.find(({ name }) => name === "motion.css")?.css;
  assert.ok(motion);
  assert.match(motion, /prefers-reduced-motion: reduce[\s\S]*animation: none[\s\S]*transition: none/);
});
