# Activity-driven connector: does a thread id route the bot token?

Applies when a chat-adapter hypothesis says "a decoded conversation id / thread id / serviceUrl from an
inbound activity decides which origin receives the bot credential".

## Check the SDK's request pipeline before tracing the adapter's sink

The adapter's own parser being unverified proves nothing: framework handlers registered as
`app.on("message", ctx => …)` receive `ctx.activity` only after the SDK's HTTP layer has authorised the
request. Trace the real order, from the framework package the lockfile pins:

1. `HttpServer.authorize(headers, body)` -> `serviceTokenValidator.check(authHeader, body)` — runs **before**
   the adapter callback, so the adapter never sees an unauthorised body.
2. `ServiceTokenValidator.check` passes `body.serviceUrl` as `expectedServiceUrl` into the JWT validator.
3. `JwtValidator.validateServiceUrl` string-compares the token's `serviceurl` claim to that expectation
   (case-insensitive, trailing slash stripped) and throws on mismatch or on a missing claim.

Consequence: when the SDK verifies natively, the `serviceUrl` that reaches the identifier encoder is always
attested by a Microsoft-signed token, so "sender chooses the token's destination" is false. **Falsify on
this line, not on the adapter's unguarded client factory.** A microsoft-ids adapter that lacks a host
allowlist can still be airtight because the gate sits upstream.

## Read the guard's configuration switch before believing it

Look for `skipAuth: Boolean(config.<customVerifier>)`. A custom verifier **replaces** native verification,
so the body's `serviceUrl` is trusted on that configuration. That is the app's verifier quality — application
code, usually out of policy — so record it as an untested residual with the exact precondition, never as a
finding, and say you could not read the verifier when it lives in another package.

## Distinguish "unguarded sink" from "reachable sink"

It is worth executing both halves and reporting both:

- **Sink**: run the pin's own class against a loopback HTTP server; assert the credential factory is invoked
  and the `Authorization` header arrives. This makes the defence-in-depth gap a measurement, not a claim.
- **Gate**: sign a JWT with your own RSA key and substitute only `getJwksClient` (a genuine run needs the
  vendor's signing key, unreachable offline). Then the real `check()` decides: body/claim mismatch must be
  rejected, matching body accepted, and a foreign value accepted **only** when the signed claim carries it.

A failing positive control here is a harness bug, not a result: if the matching case is rejected, confirm the
token actually carries the claim you think it does before reading anything into the rejections.

## Report shape

Verdict belongs to the version the lockfile pins, not to the version range. Declare which one you executed and
name the range leg as UNTESTED rather than implying coverage. When the package ships the same guard in a sibling
module, cite it: it proves the maintainers know the control is needed and turns the residual into a concrete,
cheap hardening suggestion instead of speculation.
