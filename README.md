# vibecheck

Zero-dependency pre-flight scanner for AI-generated and Vibe-coded projects. Catches deterministic launch blockers and production blindspots before you deploy, and generates copy-ready fix prompts for your AI coding assistant.

## Quickstart

```bash
pip install -e .
vibecheck .
vibecheck . --changed            # scan modified, staged, and untracked files only
vibecheck . --base origin/main   # scan committed diff vs base ref (+ untracked)
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m vibecheck.cli .
```

## Integration with dev-skills

For pre-commit/PreToolUse hooks, multi-domain static gates, and SARIF/Markdown reporting, pair `vibecheck` with [`dev-skills`](https://github.com/1y4w1s/dev-skills) (`--with-vibecheck` forwards `--diff-base` and deduplicates findings):

```bash
uvx --from git+https://github.com/1y4w1s/dev-skills deliver-gate check . --diff-base auto --with-vibecheck
```

## Checks (v0.2 Scope)
1. **Unignored `.env` leaks (`VC_ENV_NOT_IGNORED`)**: `.env*` files (excluding `.example`/`.sample`/`.template`/`.dist`) not ignored by `.gitignore` or already tracked by git.
2. **Client secret exposure (`VC_CLIENT_SECRET_EXPOSURE`)**: Server secrets in `NEXT_PUBLIC_*`/`VITE_*`/`PUBLIC_*`/`REACT_APP_*` env vars, Vite `define()` secret injection, and hardcoded key prefixes in client code.
3. **Postgres / Supabase RLS gaps (`VC_UNSAFE_RLS`)**: `USING (true)` policies, PII tables without `ENABLE ROW LEVEL SECURITY`, and views in RLS schemas missing `security_invoker = true`.
4. **Database production traps (`VC_DB_PROD_TRAP`)**: Global `UNIQUE(idempotency_key)` missing user/tenant scope, and Postgres `UNIQUE` constraints/indexes on nullable columns without `NULLS NOT DISTINCT` or `WHERE ... IS NOT NULL`.
5. **Raw error stack leaks (`VC_ERROR_LEAK`)**: HTTP responses returning `err.stack` (JS/TS) or `traceback.format_exc()`/`format_exception()` (Python).
6. **Deploy blindspots (`VC_DEPLOY_BLINDSPOT`)**: Production `sourcemap: true` / `productionBrowserSourceMaps: true`, `Dockerfile` `COPY/ADD .` without `.dockerignore` (or missing `.env`/`.git`), and hardcoded `localhost`/`127.0.0.1` in `.env.production*`, `vercel.json`, or `wrangler.toml`.
