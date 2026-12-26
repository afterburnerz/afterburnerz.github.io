# afterburnerz.github.io

## Terms and Conditions updates

Every HTML page loads `terms-gate.js`. It reads `terms.html` itself (meta
`terms-version`) and shows an acceptance notice with the update date that the
visitor must accept before using the site. Acceptance is stored only in that
browser's `localStorage` (`ab-terms-accepted`: version and timestamp, nothing
else). On `terms.html` the notice is a compact bar so the Terms stay readable.
Chat only boots (and only then calls the worker API) after acceptance.

When changing the Terms:

1. Bump `terms-version` (YYYY-MM-DD) in `terms.html`.
2. Update the visible "Last updated ... Version ..." line in `terms.html` and
   the section 9 wording about updates and acceptance.
3. Update `FALLBACK_VERSION` in `terms-gate.js` (used only if `terms.html`
   cannot be fetched).
4. Bump the cache-busting query on `<script src="terms-gate.js">` only if the
   gate script itself changed (not needed for a Terms-only change).

## Afterburner Jarvis (admin-only)

The chat and report flows also feed **Afterburner Jarvis**, the owner's
moderation helper. It is visible and controllable only from the dev panel's
"Jarvis" tab (the `jarvis` dev tab, shown for the `admin` account). It has
three independent live switches - bans, suggestion replies and bug replies -
plus a spam-ban length in days, and an activity log. The rules and endpoints
are documented in `worker/README.md`; the server-side analyzer lives in
`worker/src/index.js`. In the browser, reporting asks for a category and an
explanation, and dev report/feedback cards show Jarvis's verdict and, for
cases it handed over, a manual ban form.
