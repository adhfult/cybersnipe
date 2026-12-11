# Verifying a continuation's premise before carrying it

A continuation block ("FIX-BYPASS CANDIDATE", planner hypotheses) is a claim about a commit, not a
fact. Two failure modes have already occurred: a pinned SHA that does not resolve, and a pin that
resolves in a repo that is only a staging mirror of the real change.

Do these four checks first; they take four HTTP calls and decide the run.

1. **Does the SHA resolve, in the repo the block names?**
   `GET https://api.github.com/repos/<owner>/<repo>/commits/<sha>` → 200 with `commit.message`,
   or 422 `No commit found for SHA`. A 422 against the named repo and a 200 against a sibling
   (e.g. `kubernetes/kubernetes` vs `kubernetes/apiserver`) means the block's repo attribution is
   wrong, not that the fix is fake — check the other repo before writing the premise off.
2. **Is the named repo a published mirror?** Repos whose committer is "Kubernetes Publisher" are
   staging mirrors of `staging/src/k8s.io/*`. Their commit message carries
   `Kubernetes-commit: <sha>`, which is the upstream commit. The mirror holds only the files of
   the staging module; upstream holds the module **plus** the wiring in `pkg/`, `cmd/`, and
   `test/integration/`. Pin upstream when the finding depends on who calls the changed code.
3. **Compare file lists.** Mirror 2 files vs upstream 4 files is normal and is itself evidence
   about where the guard is wired (classifier in `pkg/controlplane/apiserver/config.go`, oracle
   test in `test/integration/...`). Quote line numbers against the pin that has every file.
4. **Read the tests the fix shipped with.** A merged fix usually lands with an integration test
   that encodes the attack it defends against (impersonated conditional user, dry-run and real
   delete, storage assertion). That test is the best map of what is already closed; hypotheses
   duplicating it are falsified before any code reading, and it names the exact behaviours a
   bypass would have to defeat.

Then settle what is cheap and leave one lead open. In the k8s unsafe-delete case the decisive
cheap checks were: `IsAllow()` semantics in `pkg/authorization/authorizer/conditions.go`
(true only for unconditional Allow), the other handler entry point that constructs the same
option (`DeleteCollection`, which rejects it outright), and the fail-closed branch for a missing
decision. Those three closed H2-H4 in about ten minutes of reading and left H1 (cross-tree
enumeration) as the only honest open lead.

Write the settlement as a table of candidate paths with verdict + `file:line` evidence. The
researcher must not have to re-derive a refutation; that is the whole value of the scout stage.
