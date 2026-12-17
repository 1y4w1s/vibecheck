---
doc_type: plan
status: active
lang: zh-CN
source_files: []
---

# vibecheck PRD（独立前哨 × `dev-skills` 互补伴侣）

## Goal
1. **独立使用**：让 Vibe Coder 在部署前运行一条零依赖本地命令，在 3 秒内扫出真实生产与部署阶段的高确定性盲区，并输出精确到 `file:line` 的白话 HTML 报告与可直接复制给 AI 修复的 Prompt。
2. **与 `dev-skills` 相辅相成**：作为部署/环境态前哨、项目原生守卫发现器（含安全 `ci-lint` 提取与 `.vibecheck.json`/`.dev-skills.json` 守卫执行）和版本化 JSON + `fix_prompt` 供给方，与 `dev-skills` 的写前高杠杆先验及深度多语言 AST/运行时门禁形成无重叠互补。

## Scope (v0.2 — 6 项高确定性静态检查)
1. **`.env` 裸奔 (`VC_ENV_NOT_IGNORED`)**：存在 `.env*`（排除 `.env.example`/`.sample`/`.template`/`.dist`）但未被 `.gitignore` 忽略，或已被 `git` 追踪。
2. **前端打包泄露密钥 (`VC_CLIENT_SECRET_EXPOSURE`)**：`NEXT_PUBLIC_*` / `VITE_*` / `PUBLIC_*` / `REACT_APP_*` 命名了 `SECRET` / `SERVICE_ROLE` / `PRIVATE_KEY` / `PASSWORD` 等、`vite.config` `define` 注入密钥，以及前端源码硬编码高置信密钥前缀。
3. **Postgres / Supabase RLS 裸奔 (`VC_UNSAFE_RLS`)**：`CREATE POLICY ... USING (true)`、含敏感字段表漏开 `ENABLE ROW LEVEL SECURITY`、RLS 语境下 `CREATE VIEW` 缺 `security_invoker = true`。
4. **数据库生产并发与唯一性陷阱 (`VC_DB_PROD_TRAP`)**：全局 `UNIQUE(idempotency_key)` 漏掉 `user_id`/`tenant_id` 作用域、Postgres `UNIQUE` 约束/索引包含可空列却缺 `NULLS NOT DISTINCT` 或 `WHERE ... IS NOT NULL`。
5. **原始堆栈泄露 (`VC_ERROR_LEAK`)**：JS/TS 接口响应直接返回 `err.stack`，或 Python `JSONResponse`/`HTTPException`/`jsonify` 直接返回 `traceback.format_exc()`/`format_exception()`。
6. **部署与容器盲区 (`VC_DEPLOY_BLINDSPOT`)**：`vite.config`/`nuxt.config` 开启 `sourcemap: true` 或 `next.config` 开启 `productionBrowserSourceMaps: true`、`Dockerfile` 使用 `COPY/ADD .` 却缺少 `.dockerignore`（或漏掉 `.env`/`.git`）、以及 `.env.production*`/`vercel.json`/`wrangler.toml` 硬编码 `localhost`/`127.0.0.1`。

## Non-Goals
- 不做付费墙、账号系统、云端扫描或服务端托管。
- 不捆绑 Playwright / Chromium 浏览器探针（避免重型安装门槛）。
- 不搬运跨文件污点图或泛化的 BOLA/鉴权推断规则（控制误报与扫描耗时）。
- 不自动改写用户源码（只提供精确修复 Prompt）。

## Acceptance Criteria
- [x] 建立最小包骨架（`pyproject.toml`、`src/vibecheck`、`tests`），`pip install -e .` 与 `pytest` 通过。
- [x] 完成 v0.2 6 项检查器与各自正反对照（TP / TN）单元测试（12/12 通过），确保低误报与正确退出码（`0` 通过 / `1` 发现问题 / `2` 目标无效）。
- [x] 完成 `vibecheck-report.html` 生成器（含白话风险说明与一键复制修复 Prompt）。
- [x] 在 12 个真实本地多栈项目上实测并人工复核，确认 11/12 零误报且在 `sub2api-gateway/backend/.dockerignore` 命中真实漏配问题。
