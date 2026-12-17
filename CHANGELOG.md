# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- `--changed` incremental scan mode in CLI and `scan_project` to scan only modified, staged, or untracked git files while preserving root `project_guards` detection.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `ruff check src tests` and `pytest` on Python 3.10 and 3.12.
- Deterministic `[tool.ruff]` configuration in `pyproject.toml`.
- Zero-dependency comment masking (`text_mask.py`) for JS/TS CORS and GitHub Actions workflow (`VC_DEPLOY_BLINDSPOT`) checks, plus Python AST-backed error-leak and CORS inspection.

### Changed
- Modularized `checks.py` and `cli.py` into focused modules (`models.py`, `text_mask.py`, `checks_sql.py`, `checks_config.py`, `git_scope.py`, `guards.py`) while keeping public imports backward-compatible.

### Fixed
- Resolve `.git` repository root via `resolve_guard_root` when scanning subdirectories so `project_guards` are detected consistently.

## [0.2.0] - 2026-12-12

### Added
- `detect_project_guards` to discover Node, Python, Rust, CI, pre-commit, policy files, and `.dev-skills.json` guards.
- `--profile fast|strict` (with `.claude/settings.local.json` exposure check under `strict`) and `--run-guards` CLI options.
- Deep-water production checks (`VC_DB_PROD_TRAP`, `VC_DEPLOY_BLINDSPOT`) and HTML report generation (`report.py`).
