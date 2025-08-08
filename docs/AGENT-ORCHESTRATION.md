# Agent Orchestration

Goals
- Single orchestrator at a time; agents do not duplicate work
- Plans split into PR-sized tasks; PRs auto-reviewed/merged; conflicts auto-repaired

Controls
- Manual: `/agent plan plan_master.json` comment on any issue/PR
- Dispatch: run `Agent Dispatch` workflow with input `plan`
- Scheduled: `Auto review and merge agent PRs` and `Auto-merge and Conflict Repair`

Concurrency and locking
- Workflow-level `concurrency: agent-orchestrator` to prevent overlap
- Soft lock via GitHub Issue label `orchestrator-lock` created/closed around runs

Branch/PR conventions
- Agent branches prefixed `agent/<area>/<timestamp>`
- One topic per branch; PR body lists scope and auto-merge intent
- PRs that carry binaries or legacy paths are closed automatically

Conflict repair
- Rebase agent branches onto `main` in scheduled job; force-push with lease
- If rebase fails, leave comment and require manual intervention

CI environment
- `rust-ci.yml` runs fmt/clippy/tests
- `actionlint.yml` validates workflows
- Agent plans run under stable Rust toolchain; `gh` CLI provided by `cli/gh-action@v2`

Extending
- Add new plan files under `tools/` and trigger via `/agent plan <file>`
- Add per-area plans (header, kdf, mac, rs, split) and umbrella plans (`plan_all*.json`)
