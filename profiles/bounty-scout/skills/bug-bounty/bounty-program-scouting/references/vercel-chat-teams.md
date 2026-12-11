# vercel/chat Teams — the control lives in the dependency, not in the repo

Moved out of SKILL.md to keep it under the 100 KB cap. Same content, verbatim.

Do not re-open the Teams `serviceUrl` lead (`t_bd2150e7`). It was settled from the pin by reading the
dependency, because the repo alone looks unguarded:

- `packages/adapter-teams/src/index.ts:240-249` sets `skipAuth: Boolean(config.webhookVerifier)`, which is
  **false by default** — so `createTeamsAdapter` DOES verify Bot Framework JWTs. `skipAuth` is the deprecated
  alias for `dangerouslyAllowUnauthenticatedRequests` (`@microsoft/teams.apps` v2.2.1 `apps/src/app.ts:355-380`).
  Docs confirm (`teams.mdx:137`, `:216`); a custom `webhookVerifier` replacing JWT auth is documented, i.e. app code.
- The decisive check is `apps/src/middleware/auth/inbound-activity-token-validator.ts:79-81`: for non-Entra
  channel tokens the JWT `serviceurl` claim is compared to the **body's** `serviceUrl`. `http-server.ts:118-125`
  passes `expectedServiceUrl: undefined` on purpose so the body becomes the expectation. So
  `index.ts:346-349` ("prefer activity.serviceUrl for consistency") is not unvalidated-over-validated.
- Entra/agentic branch skips that comparison (`:109-123`, comment says serviceurl is absent from those tokens)
  but is pinned to `azp`/`appid == AGENT_365_PLATFORM_APP_ID` (`:130-135`).

The sink is still real and worth naming: `app.ts:44-57` builds a ConnectorClient for an arbitrary origin with
`token: () => this.getBotToken()`, while the repo's own `api/client.ts:60-66` ships `TRUSTED_CONNECTOR_HOSTS`
and refuses untrusted hosts (`:81-85`). `@microsoft/teams.api` does not restrict the base URL either
(`clients/index.ts:77-109`; v2.0.14 `:55-56` assigns it raw; `clients/service-url.ts` does not exist at
v2.0.14). The doc sentence `teams.mdx:545` "The Connector helpers restrict serviceUrl to Microsoft-owned
hosts" is true of the helpers, false of `apiFor` — a real asymmetry, but not reportable without an
SDK-reachable attacker-controlled thread id, and `chat.thread(threadId)` (`packages/chat/src/chat.ts:2409-2432`)
is the app's own input.

**Method worth reusing:** when a lead's open question is "can an attacker control field X", the repo's code
is the wrong place to stop. Read the auth middleware in the dependency named by `package.json` — it is where a
signed claim gets cross-checked against the body. Note that the declared range here is `^2.0.14`, so check both
the floor and the newest tag before claiming a version range.
