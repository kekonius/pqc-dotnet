# Issue tracker: GitHub

Issues, specs, and tickets for this repo live as GitHub Issues. Use the `gh` CLI for every operation; it infers the repo from `git remote -v`.

## Issues

- **Create**: `gh issue create --title "..." --body "..." --label "..."`. Use a heredoc for multi-line bodies.
- **Read**: `gh issue view <number> --comments`.
- **List**: `gh issue list --state open --json number,title,body,labels --jq '...'` with `--label` and `--state` filters.
- **Comment**: `gh issue comment <number> --body "..."`.
- **Labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`.
- **Close**: `gh issue close <number> --comment "..."`.

Area labels this repo uses: `tls`, `jwt`, `kem-wrap`, `agility`, `doctor`, `ci`, `docs`, one per commit scope. Apply the ones that fit when creating an issue; never create new area labels without asking.

When a skill says "publish to the issue tracker": create a GitHub issue. When a skill says "fetch the relevant ticket": `gh issue view <number> --comments`.

## Pull requests as a triage surface

**PRs as a request surface: no.**

When set to `yes`, external PRs (author association `CONTRIBUTOR`, `FIRST_TIME_CONTRIBUTOR`, or `NONE`) run through the same labels and states as issues, using `gh pr view`, `gh pr diff`, `gh pr comment`, `gh pr edit --add-label`, and `gh pr close`.

## Pull requests

- **Base branch**: `main`. Never commit to it directly.
- **Branch naming**: `<type>/<kebab>`, where the type is one of the commit types (`feat/`, `fix/`, `test/`, `refactor/`, `docs/`, `chore/`), one branch per issue.
- **Commit style**: conventional commits with an area scope: `<type>(<scope>): <summary>`. Types are `feat`, `fix`, `test`, `refactor`, `docs` and `chore`. Scopes are `tls`, `jwt`, `kem-wrap`, `agility`, `doctor`, `ci` and `docs`. Example: `feat(jwt): validate ML-DSA tokens`.
- **PR title**: same style as the commits. **PR body**: what changed and why, then `Closes #<issue>`.
- **Create**: `gh pr create --base main --title "..." --body "..."`.
- **Merge method**: squash. `gh pr merge <number> --squash --delete-branch`.
- **CI checks to wait for**: `linux-alpine` (every .NET step inside the `sdk:10.0-alpine` image: `pqc-doctor --require MLKem,MLDsa` and `pqc-doctor-experimental`, publishing both reports as `pqc-doctor-linux-alpine`, then build, format and tests with `PQC_REQUIRED=1`) and `windows` (on the hosted `windows-2025` runner: the same two executables, publishing both reports as `pqc-doctor-windows`, then build, format and tests with `PQC_REQUIRED=1`). The `main` ruleset requires both. `gh pr checks <number> --watch` blocks until they finish.
- **Auto-merge policy**: `land` merges once every check is green and the PR has no requested changes. A red check is never merged around.

### CI exceptions

Every exception names the ticket that removes it. This list may only shrink: adding an entry takes an ADR.

- **Windows hybrid TLS may be proven by hand.** Marked for removal: #12 removes it. The spike (#9) found the probe can be automated on the hosted runner, provided the group goes first in the ECC Curve Order policy rather than through `Enable-TlsEccCurve` alone (`docs/research/windows-schannel-hybrid-tls.md`).

## Backlog

No backlog file. GitHub Issues are the only list of open work.

## Agent briefs

A ticket that is `ready-for-agent` carries an agent brief in its body or as the last triage comment. The format and principles are in `docs/agents/agent-brief.md`. `pick-up` and `implement` read it as the contract; the rest of the thread is context.

## Tickets from a spec

`to-tickets` publishes tickets as GitHub sub-issues of the spec issue, in dependency order, with native blocking dependencies between them and the `ready-for-agent` label. The commands are the same as the wayfinding operations below; only the labels differ.

## Wayfinding operations

Used by `wayfinder`. The **map** is a single issue with **child** issues as tickets.

- **Map**: an issue labelled `wayfinder:map`, holding the Destination / Notes / Decisions-so-far / Not-yet-specified / Out-of-scope body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue: `gh api --method POST repos/<owner>/<repo>/issues/<map>/sub_issues -F sub_issue_id=<child-db-id>`, where the database id comes from `gh api repos/<owner>/<repo>/issues/<n> --jq .id` (not the `#number`, not the `node_id`). Where sub-issues are unavailable, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: GitHub's native issue dependencies: `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`. GitHub reports `issue_dependencies_summary.blocked_by` (open blockers only, the live gate). Where dependencies are unavailable, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Frontier query**: list the map's open children, drop any with an open blocker or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.
