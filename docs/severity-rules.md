# Severity Rules and Protected Branch Policy

GoPushGuard classifies every detected `git push` on two orthogonal axes:
1. **Detection:** Is this command a push? (Structural AST analysis across aliases and nested shells)
2. **Severity:** How dangerous is this push? (`severity: medium` vs `severity: high`)

This document states what each policy rule does, what triggers it, and what the user sees before any push executes.

---

## Policy Rules

| Rule Tag | Trigger | Severity |
| :--- | :--- | :--- |
| `rule:force-push` | Any force flag or force refspec | `high` |
| `rule:protected-branch` | Destination branch is `main` or `master`, or pushes all branches | `high` |
| *(none / generic)* | Standard push to an unprotected branch | `medium` |

When a single command or pipeline contains multiple push operations (e.g., `git push && git push --force`), the overall verdict carries the **highest severity** and the **union of all fired rules**.

---

## The Protected-Branch Policy: Ask, Never Deny

A push targeting `main` or `master` is a high-stakes action.

**Resolved Open Choice:** GoPushGuard handles protected branches by **asking with `severity: high` and a dedicated approval message naming the branch**, rather than denying the command or logging silently.

- **DEC-permission-ask holds:** The tool never blocks or denies execution unilaterally. The developer or operator remains in ultimate control.
- **Dedicated visibility:** Instead of a generic prompt, the user receives an explicit warning naming the target branch before the command is permitted to execute.
- **Auditable logging:** The invocation log permanently records `severity: high` and `rules: ["rule:protected-branch"]`.

---

## Approval Messages

GoPushGuard renders exactly four user-facing approval prompts:

1. **Force push to a named protected branch:**
   > `Force push targets protected branch '<branch>'. Please approve.`
   *(e.g., `git push --force origin main`)*

2. **Force push to an unnamable protected target:**
   > `Force push targets a protected branch. Please approve.`
   *(e.g., `git push --mirror --force`)*

3. **Standard push to a named protected branch:**
   > `Push targets protected branch '<branch>'. Please approve.`
   *(e.g., `git push origin main` or a bare `git push` while checked out on `main`)*

4. **Standard push to an unnamable protected target:**
   > `Push targets a protected branch. Please approve.`
   *(e.g., `git push --all`)*

5. **Force push to an unprotected branch:**
   > `Force push detected. Please approve.`
   *(e.g., `git push -f origin feature/login`)*

6. **Generic push (unprotected, non-force):**
   > `Push ready, please approve.`
   *(Standard prompt pinned by REQ-naive-detection)*

---

## What Force Means

The `rule:force-push` rule triggers on any of the following argument forms:
- Standalone long flags: `--force`, `--force-with-lease`, `--force-if-includes`
- Attached long flags: `--force-with-lease=refs/heads/main`, `--force-if-includes=...`, `--force=...`
- Short option: `-f`
- Bundled short cluster: any cluster containing `f`, such as `-fu` (`-f -u`) or `-fo`
- Refspec force prefix: a leading `+` on any refspec, such as `git push origin +main` or `+HEAD:main`

---

## Destination Branch Resolution

To determine if a push targets a protected branch, GoPushGuard resolves destination branches in order:

1. **Explicit refspecs:** Read directly from command arguments:
   - `origin main` -> `main`
   - `origin HEAD:master` -> `master`
   - `-u origin main` -> `main`
   - `--delete origin main` -> `main`
   - `origin feature:main` -> `main` (destination side wins)
   - `origin :main` -> `main` (delete refspec form)
   - `origin refs/heads/main` -> `main` (namespace stripped)
   - `origin refs/tags/v1` -> ignored (tags namespace is not a branch)
2. **Repository HEAD fallback:**
   For a bare `git push` with no explicit refspecs, GoPushGuard reads `.git/HEAD` from the repository working directory (`cwd`). If `.git/HEAD` points to `ref: refs/heads/main` or `refs/heads/master`, the protected branch rule fires.
3. **All / Mirror flags:**
   `--all` and `--mirror` push all branches and therefore trigger `rule:protected-branch` with `severity: high`.
4. **Fallback on unknown destinations:**
   If a destination cannot be known literally (e.g. `git push origin $BRANCH`), or if HEAD is detached, unreadable, or not in a git repository, the push falls back to the generic `severity: medium` path. GoPushGuard never guesses and never raises a false `high` severity.

---

## Deliberate Scope Boundaries

To maintain reliability, simplicity, and safety:
- **Fixed branch names:** In v1, protected branches are strictly `main` and `master` (exact case-sensitive match).
- **No server-side lookup:** GoPushGuard does not make network requests to GitHub, GitLab, or remotes to query remote branch protection rules.
- **Fail-open & non-blocking:** An unparseable command or an unresolvable refspec yields `severity: medium` or allow; nothing is denied.
