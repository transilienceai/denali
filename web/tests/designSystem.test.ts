import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { JSDOM } from "jsdom";

const tokens = readFileSync(new URL("../src/design-tokens.css", import.meta.url), "utf8");
const styles = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
const index = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const favicon = readFileSync(new URL("../public/favicon.ico", import.meta.url));
const entry = readFileSync(new URL("../src/design-system.css", import.meta.url), "utf8");
const sheets = [...entry.matchAll(/@import "\.\/(.+?\.css)";/g)].map(([, name]) => ({
  name, css: readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8"),
}));

// Check the winning declarations in the actual import order. JSDOM leaves var() references intact.
function themedDocument(content: string) {
  const css = [tokens, ...sheets.map(({ css }) => css.replace(/^@import .*$/gm, ""))].join("\n");
  const { window } = new JSDOM(`<!doctype html><style>${css}</style><div class="app-shell">${content}</div>`);
  const style = (selector: string) => window.getComputedStyle(window.document.querySelector(selector)!);
  return { window, style };
}

test("the sidebar, header and organization switcher follow the selected theme", (t) => {
  const { window, style } = themedDocument(`
    <aside class="sidebar"><button class="nav-button" aria-current="page">Overview</button></aside>
    <header class="topbar"><div class="identity-control">
      <button class="cl-organizationSwitcherTrigger"><span class="cl-organizationPreviewMainIdentifier">Demo</span></button>
    </div></header>`);
  t.after(() => window.close());
  for (const theme of ["light", "dark", "light"]) {
    window.document.documentElement.className = theme;
    const surface = style(".app-shell").getPropertyValue("--navigation-surface");
    assert.ok(surface);
    assert.equal(surface === "var(--panel)", theme === "light");
    assert.equal(style(".sidebar").background, "var(--navigation-surface)");
    assert.equal(style(".topbar").background, "var(--navigation-surface)");
    assert.equal(style(".cl-organizationPreviewMainIdentifier").color, "var(--ink)");
    assert.equal(style(".nav-button").color, "var(--accent)");
  }
});

test("analysis and evaluation cards pair readable foregrounds with themed panels", (t) => {
  const { window, style } = themedDocument(`
    <section class="behavior-reasoner-panel configured"></section>
    <section class="behavior-reasoner-panel unconfigured"></section>
    <section class="behavior-evaluation-strip"><div class="behavioral_candidate"></div><div></div></section>
    <section class="detection-coverage-card complete"><span class="detection-coverage-state">Complete</span></section>`);
  t.after(() => window.close());
  window.document.documentElement.className = "dark";
  for (const selector of [".configured", ".unconfigured", ".behavioral_candidate", ".behavior-evaluation-strip > div:last-child", ".detection-coverage-card"]) {
    assert.match(style(selector).background, /var\(--panel\)/, selector);
    assert.equal(style(selector).color, "var(--ink)", selector);
  }
  assert.equal(style(".detection-coverage-state").color, "var(--green)");
  assert.doesNotMatch(sheets.map(({ css }) => css).join("\n"), /\.detection-coverage-state\s*\{[^}]*display:\s*none/);
});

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
