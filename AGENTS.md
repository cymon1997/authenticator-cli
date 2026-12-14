# authenticator-cli — cli of Authenticator CLI

This repository is **one component** of the `authenticator-cli` product. It is not standalone: the rules
it answers to live one level up, in the Luna hub.

## Read before you touch anything

1. **`../ENGINEERING.md`** — the product's engineering law. Stack, layout, naming, the API error
   shape, config, testing. Read it in full.
2. **`../DESIGN.md`** — the product's design law, if this component has a user-facing surface.
3. **`../docs/adr/`** — decisions already made. Do not relitigate them; amend if you must.
4. **`README.md`** — what this component does.

A `TBD` in a section you need is a **blocker**. Ask and record the decision — do not improvise a
value and move on. Cross-component consistency is the whole point of the law living at product
level: this component's field names, error shapes and tokens must match its siblings.

## The crew

Luna's work is done by named specialist personas. The roster is at
`../../../docs/AGENT-ROSTER.md`, the rules they share at `../../../ai/rules/`.

For this component the usual owners are:

| Lane | Persona |
|---|---|
| Architecture, the law | ORBIT |
| Backend, APIs, data | FORGE |
| Frontend, client state | PRISM |
| CI/CD, infra | ATLAS |
| UX and visual direction | MUSE |
| Test strategy, bug hunting | SENTRY |

Work in one lane at a time and hand off explicitly when a request crosses.

## Tooling

Stack: **go**. The toolchain may not be installed on this machine — **probe before you
claim a run**. Report "I could not verify this: `go` is not on PATH" rather than asserting a
passing build you never executed.

## Git

This directory is a **git worktree** whose object store lives in the hub at
`.repos/authenticator-cli.git`. Ordinary git commands work here normally.

- Run git **inside this directory** — never commit this component's changes from the hub, or the
  hub's from here.
- **Never push to the default branch without an explicit ask.** Branch, push the branch, open a PR.
- **Every PR follows the hub's `pull-request` skill** (`../../../ai/skills/pull-request/SKILL.md`):
  branch `<type>/<KEY>-<short-desc>`, title ending in `[KEY]` with the Jira key, and a body that
  fills every section of `.github/pull_request_template.md`: ticket, summary, changes, env and config
  changes, how it was tested, before/after screenshots for UI, risk and rollback, deploy notes.
  `gh pr create --body` skips the template, so write the body from the skill.
- **Commit only when asked.** Finishing an edit is not a reason to commit.
- Parallel branch: `../../../scripts/new-worktree.sh authenticator-cli feat/<name>`
- Branch prefixes: `feat/ fix/ chore/ refactor/ docs/ test/ ops/`

Created 2026-12-14.
