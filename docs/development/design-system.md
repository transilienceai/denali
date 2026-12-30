# Denali browser design system

Use the same visual language from workspace selection through setup, evidence review and account management. The React app and the connector test harness import `web/src/design-system.css`. Keep imports there in cascade order so previews and production render the same controls.

## Choose the right layer

| File in `web/src` | Responsibility |
| --- | --- |
| `design-tokens.css` | Vendored Transilience snapshot. Refresh from the canonical export. Leave the generated values intact. |
| `styles.css` | Imports the snapshot, assigns Denali roles and defines shell layout, legacy views and base controls. |
| `overview.css`, `dataViews.css` | Overview cards, metrics and coverage, then shared list controls, tables and nested evidence panels. |
| `detections.css` | Behavioral analysis, evaluation results and rule coverage, including narrow layouts. |
| `detailViews.css` | Resource drawers, tabs, evidence properties, investigation timelines and casework. |
| `onboarding.css` | Native and shared provider selection, forms, progress and validation coverage. |
| `signedOut.css`, `whatDenaliFinds.css` | The signed-out page: its two layouts, the sign-in steps and Request access, then the purple side with what Denali finds. |
| `states.css`, `motion.css` | Loading, errors, animations and the reduced-motion policy. |

Use `--canvas` for the page, `--panel` for raised content, `--line` for separators, `--ink` for primary text, `--muted` for supporting text and `--accent` for links and selected controls. The brand mark and chart use `--color-role-foreground-brand`. Pair action and status backgrounds with their foreground roles and a visible label. Use the type, spacing and radius tokens. Keep color literals and pixel font sizes out of feature sheets.

The sidebar and top bar share `--navigation-surface` in expanded, compact and mobile layouts. Use the light panel in light mode and keep the darker navigation surface scoped to the dark theme. Check the workspace name, hover, focus and current page after switching themes in both directions and reloading.

Use neutral panels for rule coverage and put state colors on the icon and text badge. Keep the label visible on phones. Use `--caution` with `--amber-soft` for partial coverage. Unknown coverage has its own neutral label. Check analysis with and without a configured model, including long identifiers, pending work, errors and candidate rows.

## Compose a screen

- Register the destination with the navigation map and use `WorkspaceShell`. A `page-stack` starts with a `page-intro` and a clear task heading. Add a `result-count` only for a measured value. Reuse `panel`, `filterbar`, `primary-action` and `secondary-action`.
- Keep search and filters in place while rows refresh. Use `LoadingStatus` for an inline operation. Use `LoadingState` with `overview`, `connections`, `list`, `table` or `drawer` for delayed data. Pass a short label describing the actual request. Placeholders are decorative. Never fabricate counts, percentages or a successful result.
- Show distinct loading, unavailable, empty, filtered and error states. Explain the next available action. Keep unknown or inapplicable evidence separate from measured zero, and validation separate from collection.
- Use `DetailDrawer` for drill-downs. Its close button, focus management and Escape handling must work while the request is pending and after failure. Leave the selected tab and record in the existing navigation model.
- Build provider setup in `ConnectionOnboardingWizard` with the shared connector controls. Use `getConnectionProgress` and `connectionJourney` for active work. A previous successful result can remain in history while a retry runs. Disable conflicting submissions and editable inputs for the affected connection. Keep navigation and evidence inspection available.
- Prefer container queries for panels that can sit beside a sidebar. Keep long identifiers readable at narrow widths. Give keyboard focus a visible outline and provide text alternatives for icon-only actions.

## Motion and verification

Use `--motion-fast` for feedback, `--motion-enter` and `--ease-out` for short entrances. Limit movement to the element that changed. Never remount a form to replay an animation when polling returns. Keep essential status text visible when motion is disabled. Continuous motion is reserved for real pending work.

Run `npm --prefix web ci`, `npm --prefix web test` and `npm --prefix web run build`. The design-system test checks feature sheets for missing tokens, literal palettes and pixel font sizes. In a browser, check both themes, reduced motion, keyboard navigation and widths from 320px through desktop. Exercise delayed and failed requests, a read-only workspace, retry, and drawer dismissal. Use synthetic data for screenshots. See the [hosted development guide](hosted-dev-environment.md) for signed-in preview testing.
