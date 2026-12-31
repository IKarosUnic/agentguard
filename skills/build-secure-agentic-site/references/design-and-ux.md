# Design & UX Guidelines for Secure Agentic Websites

Use these tokens, archetypes, and anti-slop rules when creating a new Open Agentic Website or polishing an existing one. Every starter template under `../templates/` implements this system using zero external CDNs, zero Google Fonts, and zero runtime dependencies.

## 1. Core `:root` Design Tokens

Define a single, coherent token set in `styles.css` and inherit it in `assistant.css` so the embedded agentic assistant looks native to the product.

```css
:root {
  /* Surfaces */
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-subtle: #f1f5f9;

  /* Ink & borders */
  --ink: #0f172a;
  --ink-muted: #475569;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;

  /* Single primary accent (>= 4.5:1 with white ink) */
  --primary: #0f4c5c;
  --primary-hover: #0b3a46;
  --primary-ink: #ffffff;

  /* Semantic status (used sparingly for real state) */
  --status-pass: #166534;
  --status-pass-bg: #f0fdf4;
  --status-warn: #b45309;
  --status-warn-bg: #fffbeb;
  --status-critical: #991b1b;
  --status-critical-bg: #fef2f2;
  --status-info: #0369a1;
  --status-info-bg: #f0f9ff;

  /* Typography (system stacks protect strict CSP & BYOK boundary) */
  --font-sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;

  /* Fluid type scale */
  --text-xs: 0.75rem;
  --text-sm: 0.875rem;
  --text-base: 1rem;
  --text-lg: clamp(1.0625rem, 0.98rem + 0.3vw, 1.25rem);
  --text-xl: clamp(1.25rem, 1.1rem + 0.6vw, 1.625rem);
  --text-2xl: clamp(1.75rem, 1.35rem + 1.5vw, 2.5rem);

  /* 4px / 8px spacing rhythm */
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-6: 24px;
  --space-8: 32px;
  --space-12: 48px;
  --space-16: 64px;

  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
}
```

Use `font-variant-numeric: tabular-nums;` on scores, counts, prices, timestamps, SHA-256 digests, and table columns containing numbers.

## 2. Four Profession Archetypes

Choose the visual personality that matches the real business or tool rather than defaulting to a generic dark template:

| Archetype | Default Polarity | Accent Direction | Visual Character |
| --- | --- | --- | --- |
| **Advisory / Legal / Finance** | Warm off-white (`#fafaf9`) | Deep navy (`#1e3a5f`) or slate (`#1f2937`) | Generous margins, ruled lists, restrained serif/sans pairing, calm authority. |
| **Clinical / Healthcare** | Pure crisp light (`#f8fafc`) | Calm teal (`#0f766e`) or muted blue (`#0369a1`) | High contrast (`>= 7:1` body ink), obvious spacing, plain-language labels, zero clutter. |
| **Technical / Security Product** | Cool alabaster (`#f8fafc`) or optional charcoal (`#0f172a`) | Deep teal-slate (`#0f4c5c`) or crisp steel blue (`#1d4ed8`) | Hairline dividers, tabular numbers, compact code/hash blocks, underline tabs. |
| **Local Service / Hospitality** | Soft paper light (`#fffdf8`) | Earthy forest (`#14532d`) or terracotta (`#9a3412`) | Split hero with focal detail card, clear pricing/hours rows, direct booking CTA. |

## 3. Anti-Slop Rules

- **No neon gradients or glow effects.** Avoid purple-pink-cyan backgrounds, blurred blobs, and heavy drop shadows.
- **No border-inside-border-inside-border card soup.** Use whitespace, subtle surface shifts, and single `1px` hairline borders (`--border`) or horizontal rules.
- **Alternate section layouts.** Vary rhythm across the page (split hero -> ruled list -> proof or interactive demo -> numbered steps -> FAQ or contact -> integrated assistant) instead of repeating identical 3-column card grids.
- **One filled primary CTA per viewport.** Use clear verb-object labels (e.g., "Audit Self", "Request Quote", "Book Tour"), never vague "Submit" or "Click here".
- **Readable typography.** Keep headlines to 2-3 lines max, constrain prose to `60ch-72ch`, keep body text at `16px+`, and enforce `>= 4.5:1` foreground/background contrast.
- **Touch and overflow safety.** Keep mobile tap targets `>= 44x44px`, add `overflow-x: auto` to tables and code blocks, and verify zero horizontal scroll at `390px`.
- **Seamless assistant theming.** Map `--ns-bg`, `--ns-fg`, `--ns-primary`, `--ns-accent`, `--ns-border`, `--ns-panelbg`, `--ns-msgbg`, `--ns-muted`, and `--ns-font` directly to the host site's `:root` tokens.
- **Accessible motion and focus.** Always include `:focus-visible` outlines and `@media (prefers-reduced-motion: reduce)`.

## 4. Mandatory Visual QA Gate

Before marking any site or UI change complete:

1. Serve the site locally using `serve_site.mjs` (never open via `file://`).
2. Capture headless Chrome screenshots at **desktop (`1440x900`)** and **mobile (`390x844`)** viewports.
3. Inspect above-the-fold hierarchy, headline wrapping, button contrast, whitespace balance, inline SVG labels, embedded assistant legibility, and horizontal overflow/clipping.
4. Fix any visual defect, re-capture, and delete temporary screenshots before committing.
