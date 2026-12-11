# Scout tick: the task body tail is unreadable, and so are long card bodies

## The CONTINUATION offset is not a signal

Every scout tick arrives with the task body cut mid-sentence and a `[truncated, N chars omitted]`
marker. Observed N values: **4,331** (t_073fe95f) and **3,333** (t_ef669e4e) for the same static
template. The visible cut point was identical in both, so the prompt budget (which includes memory,
skills index and plugin sections) moves the marker, not the content. **Do not** infer "a continuation
block exists because the omission is larger than last tick".

Decide on board evidence instead, and say so explicitly in `handoff.json` reason + the completion
metadata:

1. `kanban_show` the previous tick on the candidate lane; read its **comments and run metadata**, which
   are visible even when the parent body is not. The researcher's last output normally lists
   "left for a future run" items and distinguishes UNMEASURED from REFUTED.
2. A lane is only abandoned when its leads are settled (measured) or the program stopped paying/opened.
   Leads that need an off-envelope vantage point (WAF at the edge, another observer, a target-side
   session) are settled *for autonomous work* — that is a defensible move-on, but it must be argued
   from those bytes, never from "I could not read the body".
3. A re-selection is genuinely a continuation only if it carries the prior leads **and** adds material
   the prior run did not have. Cheapest source of new material: re-read the live policy and compare the
   scope list with what the prior grant actually covered. On airbnb (t_20ef384a) the earlier cards had
   only the four HotelTonight test origins; `##Highest Impact Scope * `*.airbnb.com`` had never been in
   any grant, so the second card in two hours was a new surface, not a repeat.

## Card bodies are truncated too — front-load or split

The researcher's `worker_context` cut a 4.7 KB card body inside **Phase 0**, losing hypotheses, the
compliance envelope and the output list. Per-comment visible budget is ~2,500 chars: comment bodies of
2,808 and 2,529 chars were cut, 1,990 chars came through whole.

- Put the grant gate and the origin list in the **first ~3,000 chars** of the body.
- Put hypotheses, the binding compliance rules and the output list in a **comment of ≤2,000 chars**.
- Say in the body that the rest lives in the comments, and number the comments (1/3, 2/3, 3/3).
- Assume every tail is lost and never rely on "it is in the body" for a rule the worker must obey.
