# AGENTS.md — Permanent Engineering Instructions for `hookspec`

This file is the permanent operating constitution for AI coding agents and human contributors working on `hookspec`. Read this file and `docs/PROJECT_STATE.md` at the start of every session before modifying code.

## 1. Project Overview & Non-Negotiable Invariants

`hookspec` is a zero-dependency TypeScript SDK, CLI, and GitHub Action for offline multi-provider webhook signing, cryptographic verification, idempotency, chaos testing, and fixture record/replay.

**Intended users:** Backend and full-stack developers building or testing webhook endpoints across Node.js 20+, Express, Fastify, Koa, Next.js App Router, Hono, Cloudflare Workers, Bun, and Deno.

**Non-negotiable invariants:**
1. **Zero runtime dependencies:** `package.json` `"dependencies"` MUST remain `{}`. All cryptography uses standard Web Crypto (`globalThis.crypto.subtle`).
2. **Cross-runtime & cross-OS compatibility:** Core verification/signing/handlers must run on Web Standard runtimes (Node >= 20, Bun, Deno, Workers, Edge) without Node-only imports in `src/crypto.ts`, `src/providers/*`, `src/fixtures/*`, or `src/idempotency/*`. Tests and CLI must pass on Ubuntu, macOS, and Windows across Node 20, 22, and 24.
3. **Dual ESM + CJS output:** Every public export in `src/index.ts`, `./chaos`, and `./fixtures` must build cleanly for both ESM (`dist/esm`) and CommonJS (`dist/cjs`).
4. **Fail-closed security:** Empty/whitespace secrets must always fail closed (`INVALID_KEY`), signature checks must use constant-time comparison (`timingSafeEqual` / `timingSafeEqualStrings`), raw request body reads must be byte-bounded, and outbound HTTP calls must not silently follow redirects (`redirect: 'manual'`).
5. **Attribution hygiene:** Use `@seedfunded` for author/maintainer attribution. Never commit secrets, tokens, or private user data.

## 2. Project Knowledge System (Read Before Working)

| Document | Purpose |
| :--- | :--- |
| `docs/PROJECT_STATE.md` | Verified snapshot of what is actually implemented, entry points, and current limitations |
| `docs/ARCHITECTURE.md` | Module boundaries, dependency flow, extension points, and architectural constraints |
| `docs/decisions/` | Architecture Decision Records (ADRs) for significant design choices |
| `docs/ROADMAP.md` | Prioritized pending and future work (strictly separated from implemented state) |
| `docs/DEVELOPMENT_LOG.md` | Cumulative, concise log of completed engineering sessions and decisions |
| `docs/KNOWN_ISSUES.md` | Active bugs, environment caveats, and tracked technical debt |
| `docs/prompts/agent.md` & `improve.md` | Verbatim original constitution & transformation prompts (read-only; do not modify) |
| `SECURITY.md` | Security design principles and vulnerability reporting policy |

## 3. Setup, Build, Test & Validation Commands

```bash
npm install              # Dev dependencies only (typescript, @types/node)
npm run typecheck        # Strict TypeScript check (tsc --noEmit)
npm run build            # Dual ESM + CJS build (dist/esm + dist/cjs)
npm test                 # Build + cross-platform node --test runner (scripts/run-tests.mjs)
npm run check            # Repository invariant & packaging integrity check (scripts/check-integrity.mjs)
```

## 4. Mandatory Session-Start Procedure

Before writing any code:
1. Read `AGENTS.md` and `docs/PROJECT_STATE.md` (plus `docs/ARCHITECTURE.md` and `docs/KNOWN_ISSUES.md` when touching core modules).
2. Inspect Git branch, working tree status (`git status`), and recent commits (`git log -n 10`).
3. Preserve any uncommitted or untracked user changes — never overwrite, reset, or discard them.
4. Inspect the actual source files and tests for the components you plan to touch; never rely solely on docs or prior summaries.
5. Reconcile any discrepancy between docs and code before building on top of it.

## 5. Change Discipline & Regression Protection

- Make small, cohesive, reviewable changes rather than broad rewrites.
- Do not add abstractions, config flags, or dependencies without a concrete, explainable benefit.
- Every bug fix must include a regression test that fails without the fix and passes with it.
- Never delete meaningful tests, weaken assertions, or skip checks to make a build pass.
- For high-risk changes (cryptography, parsers, HTTP adapters, idempotency, CI/action security), perform an explicit post-implementation self-audit checking edge cases, error paths, and security boundaries.

## 6. Git Safety & Prohibited Actions

- **Never** run destructive Git commands (`git reset --hard`, `git clean -fd`, force checkout, history rewrites, `git push --force`) or delete branches/tags/user files.
- **Never** commit, push, tag, create a GitHub release, or run `npm publish` unless explicitly requested by the user.
- When commits are requested, split them into clean atomic commits grouped by logical concern (`feat(...)`, `fix(...)`, `security(...)`, `test(...)`, `docs(...)`, `ci(...)`, `chore(...)`).

## 7. Anti-Hallucination & Verification Standard

In all reports and documentation, explicitly distinguish:
- **Verified:** Directly inspected in source files or executed and observed in command output.
- **Inferred:** Supported by code/docs evidence but not directly executed.
- **Unverified:** Not established with available evidence (state the exact reason, e.g., sandbox socket restriction).

Never claim a test, build, or security check passed without running it.

## 8. Priority Order When Requirements Conflict

1. Preserve user work, data, credentials, and repository integrity.
2. Prevent security vulnerabilities and irreversible damage.
3. Preserve correctness and critical existing functionality.
4. Maintain architectural integrity and compatibility.
5. Follow documented product requirements and constraints.
6. Improve maintainability, testability, and extensibility.
7. Improve user and developer experience.
8. Add new functionality.

## 9. Mandatory Session-End Procedure

Before concluding any development session:
1. Review the full diff and confirm every change is intentional and scoped.
2. Run `npm run typecheck`, `npm run build`, `npm test`, and `npm run check`.
3. Report exact commands run and actual results (separating passes, new failures, pre-existing failures, and environment-blocked checks).
4. Update `docs/PROJECT_STATE.md`, `docs/ARCHITECTURE.md`, `docs/decisions/`, `docs/DEVELOPMENT_LOG.md`, `docs/ROADMAP.md`, and `docs/KNOWN_ISSUES.md` when material changes occurred.
5. Never mark incomplete or unverified work as complete.
