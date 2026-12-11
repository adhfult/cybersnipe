# robots.txt as the site's own API map

Check `robots.txt` for machine-facing docs before crawling. They are the cheapest legitimate route table
available: authored by the target, no guessing, no enumeration.

Look for `Allow:` entries for AI crawlers — `/llms.txt`, `/mcp-tools.md`, `/ai.txt`.

Measured on `www.zomato.com` (2026-11): `User-agent: *` was `Disallow: /`, but `GPTBot` /
`ClaudeBot` / `PerplexityBot` blocks carried `Allow: /llms.txt` and `Allow: /mcp-tools.md`.
`/llms.txt` (8,625 B) named the private JSON API verbatim —
`GET /webroutes/getPage?page_url=&location=&isMobile=` — plus the page-URL grammar
(`/<area>/restaurants?category=1`, `/<area>/<res-name>/order`) and the POST ordering endpoints. That one
read replaced the whole shallow-crawl guesswork.

Rules:

- Fetch the doc **and** the paths it names. State which are unreachable for a *structural* reason rather
  than treating the robots `Allow` as proof the path serves. On zomato, `/mcp-tools.md` is robots-allowed
  but edge-denied with the generic 239-byte 403.
- Treat the doc as an inventory, not as authorization: anything it advertises as POST stays out of reach
  for a GET/HEAD grant, and saying so is the honest outcome.

## The JSON renderer is the E2 differential

When one server-side page model is reachable two ways (SSR HTML and a JSON endpoint), diff the two field
sets for fields the HTML withholds. On zomato the restaurant phone came back as `phoneStr: "+918****4884"`
in **both** renderers, so the "withheld on the page, present in the API" class was dead and provable in
bytes — a far stronger negative than "no IDOR found".

Check the anonymous `user` block too: `{is_admin_user, admin_access, admin_links}` with empty arrays means
there is no privilege material to tamper with, which closes the auth-flag-flip lead without a probe.

## Sink encoding: measure truncation, not just escaping

When a canary is reflected, record the **exact** served bytes per context, not "escaped/not escaped".
On zomato's `og:url` / `canonical` the value was decoded and re-escaped (`"`→`&quot;`) **and truncated at
`<`** (`zq"zq<zq>` arrived as `zq"zq`), which is what kills `</script>`. Attribute escape alone would not
have been a complete answer. Inside `window.__PRELOADED_STATE__ = JSON.parse("…")` the same input became
`\"` with `\`→`\\` — a correct two-level escape chain, and a different measurement.

Use a cookie-borne canary with the same value as the negative control: URL canary 34× present, cookie
canary 0× present proves the reflection is URL-derived rather than echoing arbitrary request state.
