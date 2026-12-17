# vibecheck

Zero-dependency pre-flight safety scanner and project-guard discoverer for AI-generated and Vibe-coded projects. Catches deterministic launch blockers and deployment/environment blindspots in seconds, outputs a plain-language HTML report with copy-ready AI fix prompts, and complements [`dev-skills`](https://github.com/1y4w1s/dev-skills) with versioned JSON + fix-prompt enrichment.

## Positioning: Standalone Outpost × `dev-skills` Companion

- **`vibecheck` (this repo)**: fast, zero-dependency **launch/environment pre-flight**, **project-native guard discovery** (Node/Python/Rust/CI-lint/configured guards), and **dual human/AI delivery outputs** (HTML report with 1-click Copy AI Fix Prompt + versioned JSON).
- **[`dev-skills`](https://github.com/1y4w1s/dev-skills)**: pre-write engineering/UX priors (`SKILL.md`), deep multi-language AST/taint/contract/runtime gates, and unified delivery orchestration (`deliver_gate`).

## Quickstart

```bash
pip install -e .
vibecheck .
vibecheck . --profile strict       # also flags unignored .claude/settings.local.json
vibecheck . --changed              # scan modified, staged, and untracked git files only
vibecheck . --base origin/main     # scan committed diff vs base ref (+ untracked)
vibecheck . --run-guards           # run project_guards from .vibecheck.json or .dev-skills.json
vibecheck . --format json --no-html
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m vibecheck.cli .
```

## Complementary Integration with `dev-skills`

Pair `vibecheck` with `dev-skills` via `--with-vibecheck` (`deliver_gate` forwards `--diff-base` and `--profile`, deduplicates overlapping rules semantically, and reuses `vibecheck`'s `fix_prompt` and discovered `ci-lint` guards):

```bash
uvx --from git+https://github.com/1y4w1s/dev-skills deliver-gate check . --diff-base auto --with-vibecheck
```

## Checks & Capabilities

1. **Unignored `.env` & local agent leaks (`VC_ENV_NOT_IGNORED`)**: `.env*` files (excluding `.example`/`.sample`/`.template`/`.dist`) not ignored by `.gitignore` or already tracked by git; under `--profile strict`, also flags unignored `.claude/settings.local.json`.
2. **Client secret exposure (`VC_CLIENT_SECRET_EXPOSURE`)**: Server secrets in `NEXT_PUBLIC_*`/`VITE_*`/`PUBLIC_*`/`REACT_APP_*` env vars, Vite `define()` secret injection, and hardcoded key prefixes in client code.
3. **Postgres / Supabase RLS gaps (`VC_UNSAFE_RLS`)**: `USING (true)` policies, PII tables without `ENABLE ROW LEVEL SECURITY`, and views in RLS schemas missing `security_invoker = true`.
4. **Database production traps (`VC_DB_PROD_TRAP`)**: Global `UNIQUE(idempotency_key)` missing user/tenant scope, and Postgres `UNIQUE` constraints/indexes on nullable columns without `NULLS NOT DISTINCT` or `WHERE ... IS NOT NULL`.
5. **Raw error stack leaks (`VC_ERROR_LEAK`)**: HTTP responses returning `err.stack` (JS/TS) or `traceback.format_exc()`/`format_exception()` (Python, AST-verified).
6. **Deploy blindspots (`VC_DEPLOY_BLINDSPOT`)**: Production `sourcemap: true` / `productionBrowserSourceMaps: true`, permissive CORS with credentials (`Access-Control-Allow-Origin: *` + credentials), unpinned/over-privileged GitHub Actions workflows (comment-masked via `text_mask.py`), `Dockerfile` `COPY/ADD .` without `.dockerignore` (or missing `.env`/`.git`), and hardcoded `localhost`/`127.0.0.1` in `.env.production*`, `vercel.json`, or `wrangler.toml`.
7. **Project-native guard discovery (`detect_project_guards`)**: Discovers repo-native Node/Python/Rust/pre-commit/policy guards, extracts safe `ci-lint` commands from `.github/workflows/*.yml`, and runs configured `project_guards` from `.vibecheck.json` (or `.dev-skills.json`) when `--run-guards` is passed.
