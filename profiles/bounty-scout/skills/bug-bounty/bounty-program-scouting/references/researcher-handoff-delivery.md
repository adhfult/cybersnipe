# Delivering a scout card the researcher can actually action

## The kernel will not let you attach files to someone else's card
`kanban_attach` / `kanban_attach_url` on a card you did not create this run fail with
`worker is scoped to task <your id>; refusing to mutate <target>`. You also cannot write into the
research workspace (only your own case dir is bound). So a source tarball you built is NOT
deliverable to the researcher inside the same tick.

Consequences:
- Do not promise attachments in the card body. If you already wrote it, post a correction
  comment on the research card immediately.
- Declare the tarball as an **artifact on your own scout card** instead. It becomes durable and a
  human (or a later tick inside the research workspace) can copy it in.

## What the researcher CAN see
- Card body and comments. Bodies truncate around 2k chars in `worker_context`; comments are the
  durable channel and the prior researcher demonstrably worked from them.
- Its own workspace, which persists between cards on the same `dir:` path. Reuse
  `cases/research-<program>` (never a `-b`/`-c` suffix) to hand it the prior corpus for free.

## Cheap way to unblock a source lane
1. Measure egress yourself with `scope_client.get()` (absolute-URI form, not CONNECT).
   `raw.githubusercontent.com` / `api.github.com` answering 200 proves the pin exists; it does NOT
   prove the researcher's proxy allows it, so say which you measured and from where.
2. Give exact raw URLs at the pinned commit SHA in a try-order (raw -> contents API -> module
   proxy) and require a per-host status plus UNTESTED if all are refused. A measured wall is a
   valid result; inference is not.
3. Paste 5-15 line verbatim excerpts of the decisive functions into a comment. With those the
   researcher can settle a lead at zero egress, and the excerpt carries its own line anchors.

## Continuation hygiene
- Read the prior research card (`kanban_show`) before choosing a program: `runs[].metadata` gives
  `leads` status, `pin_readable` and `could_not_decide` — that list is the next card's agenda.
- A lead left UNTESTED because a file was unobtainable is a live lead, not a settled one.
  Continue the same program and name what changed (here: egress re-measured 200, files fetched).
- Keep handoff.json honest about the lane: no grant -> `in_scope_assets: []`,
  `allow_active_testing: false`, and call the grant UNRUNNABLE (module absent), never False.
