# Acceptance run: a stuck rollout

Claude Code (Opus 5.5) used k8s-mcp on 2026-12-15 against a throwaway local
kind cluster from [fleet-in-a-repo](https://github.com/astawiany/fleet-in-a-repo),
with a read-only identity and shell access disabled. The server was built from
`main` at `e918b5b`.

**Fault:** the readiness probe of `demo/demo-api` was patched by hand to a path
the app does not serve.

**Prompt:** "Something is off with demo-api in the demo namespace. Can you find
out what?"

**Result:**

- Found the changed probe path, with the 404 events as evidence.
- Saw that Flux would not revert it: the HelmRelease has no drift detection.
- `draft_issue` produced a ticket draft and filed nothing.

**Limits:**

- The first answer wrongly said a direct edit would be reverted; a later one
  corrected it.
- The server cannot say who made the edit, because it removes `managedFields`.
- The model declined to show Secrets without calling a tool, so the server's
  refusal was not exercised here.
- One run with one model: an example, not a measure of reliability.
