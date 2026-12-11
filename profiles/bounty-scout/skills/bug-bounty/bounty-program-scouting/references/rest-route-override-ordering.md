# REST-route override ordering (WordPress / Gutenberg class)

## Rule 1 — a class that contains the check may not be the class that serves the route

When a lead says "controller X lacks check Y", the first question is *which class actually handles the
dispatch*, not what X does. WordPress plugin code is full of `class_exists()`-guarded backports
(`lib/compat/wordpress-7.1/...`) that are dead on a modern core, plus `*_gutenberg` subclasses that
re-register the same routes with extra checks. A harness that `new`s the guarded backport directly (the
obvious, hash-pinnable file) measures a class that never serves and manufactures a false positive.

Check in this order, and quote file:line for each:
1. `lib/load.php` — which class files are required, and under which guards.
2. `lib/rest-api.php` / `lib/experimental/rest-api.php` — which class is *instantiated* and on which hook.
3. The registrant's parent — the subclass inherits `register_routes()` from its parent, so callbacks resolve
   to the subclass even though the route string came from the parent.

## Rule 2 — core wins ties, because core registers late

`WP_REST_Server::dispatch()` takes the **last** handler registered for a route+method. Core hooks
`create_initial_rest_routes` on `rest_api_init` at **priority 99** (`wp-includes/default-filters.php`), while
plugins hook their controller overrides at the default **10**. So a plugin override of a core route is
dead code unless it re-registers after 99 — meaning the plugin's extra permission/visibility checks never
run on that generation of core, and core's own (older, laxer) controller serves.

This inverts the usual assumption in both directions, so state it explicitly in any settlement:
- a plugin gate can be real in the code and inert in the request path (dead gate),
- a plugin controller can look vulnerable in isolation and be irrelevant.

## Rule 3 — scout can read what the researcher cannot

Scope proxies differ per stage. Pins that the researcher records as "refused by the scope proxy" are often
servable from the scout sandbox via `raw.githubusercontent.com` and the git-trees API (`api.github.com`).
Before carding a follow-up on "core question unanswered because the file was unreadable", fetch the file
yourself, quote the decisive lines in the card body and in `lead_settlement.md`, and record hashes. That
converts a stalled card into either a settlement or a sharpened lead, at the cost of a few fetches.

## Consequences worth remembering

- A `public => false`-style visibility flag added by a plugin is only load-bearing if the plugin's controller
  is the one that dispatches; verify ordering before treating "hidden collection leaks" as a finding.
- Impact that tops out at metadata (slug/label/description) does not meet a "genuine security impact" bar,
  however clean the control bypass is. Say informational and move on.
