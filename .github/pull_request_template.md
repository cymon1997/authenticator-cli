<!--
Title: <type>(<area>): <what changes, in plain words> [KEY-123]
Branch: <type>/<KEY-123>-<short-desc>
Keep every section. If one doesn't apply, write one line saying so ("None.", "No UI change.").
Full guideline: the Luna hub's ai/skills/pull-request/SKILL.md
-->

## Ticket
[KEY-123](https://cymonevo.atlassian.net/browse/KEY-123): ticket title
<!-- or: No ticket. Why, and who asked. -->

## Summary
The problem or goal for the user, then what this PR does about it. For a fix, give the cause.

## Changes
- `path/to/file`: what changed and why

## Environment and config changes
None.
<!-- Env vars (names only, never values), migrations, new or upgraded dependencies, feature flags,
     ports, cron, DNS, Jenkins, third-party dashboard settings:
| What | Kind | Staging | Production | Who sets it |
|---|---|---|---|---|
-->

## How it was tested
- `<typecheck command>`: result
- `<test command>`: N passed (new: …)
- `<build command>`: result
- Manual: what you walked through, where, at what screen size
<!-- Name anything you couldn't test, and why. -->

## Screenshots
No UI change.
<!-- Any visible change: before and after, desktop 1440 and phone 390.
| | Before | After |
|---|---|---|
| Desktop 1440 | | |
| Phone 390 | | |
-->

## Risk and rollback
Low / medium / high, and why. Rollback: revert this PR, or say why that isn't enough.

## Deploy notes
What merging deploys and where, and any step by hand or anything that has to wait for production.

## Checklist
- [ ] Read `ENGINEERING.md` (and `DESIGN.md` for UI) before the first edit
- [ ] Typecheck, lint, test and build are green, and the output is above
- [ ] No secrets, tokens or real customer data in the diff, the screenshots or this description
- [ ] Env, config and migrations are listed above, and `.env.example` and the README are updated to match
- [ ] Docs, ADR or law amendment updated in the same change, or none needed
- [ ] Jira ticket moved to In Review, with this PR linked
