# AutoSOC GUI

Next.js (App Router) + React + TypeScript + Tailwind. Local-first. The route handlers under `src/app/api` are the only server side; there is no separate web backend.

## Run

```powershell
cd GUI
npm install
npm run dev          # real mode, http://localhost:3000
npm run dev:demo     # fabricated demo data, banner on every page
npm run lint ; npm run typecheck ; npm run build
```

Configuration is read server-side from the process environment or the repository-root `.env` (never sent to the browser):
`AUTOSOC_MONGO_URI` / `MONGODB_URI`, `AUTOSOC_DB` (default `autosoc_assembled`, as the assembled runner), `AUTOSOC_SPLUNK_URL` (presence only), `AUTOSOC_PYTHON` (interpreter for preflight, default `python`).

## Structure

```
src/
  app/          routes only: pages (thin) and api/ route handlers
  views/        one component per screen (Dashboard, NewRun, LiveRun, RunDetails, History)
  components/
    layout/     AppShell, status context
    ui/         shared primitives (Card, Pill, states, role legend)
    workflow/   workflow diagram
    runs/       runs table, audit-log terminal
  lib/          browser helpers (api client, formatting, workflow stage logic)
  server/       server-only code: env, MongoDB, datasets, Python preflight bridge
  demo/         fabricated demo data, used only by npm run dev:demo
  types/        API response types shared by server and browser
```
## Screens

`/` Dashboard, `/new` New Run, `/live` Live Run, `/runs/[id]` Run Details, `/history` History.

## What is real

| Item | Source |
|---|---|
| Runs, state, outcome, transitions, attempts, artifact refs | MongoDB `rounds` (read-only) |
| Judge decision, gates, metrics | MongoDB `judge_results` (`decision`, `mandatory_gates`, `baseline_metrics`, `candidate_metrics`) |
| Live output / timeline | MongoDB `audit_records` (capped at 500). The runner's terminal text is not persisted. |
| Prepared sets, counts, detections, label coverage | `05_platform_integrations/.../prepared/**/manifest.json`, `labels/reviewed_label_set.json`, `detections/index.json` (read-only) |
| Preflight | The Python runner `run_with_real_red_and_blue.py --preflight-only`, spawned with an argument array (`src/server/preflight.ts`) |

History fetches the newest 5 rounds (`sort created_at,_id desc`, `limit 5` in MongoDB). Older pages load only when "Load 5 more" is clicked. Search and filters apply only to loaded rows.

Missing metrics are `null` and render as "Unavailable", never 0. A set is never shown as judge-ready from the manifest alone: Start needs file checks AND a Python preflight with exit code 0.

## Gaps (Python integration still needed)

1. **Starting a run.** `POST /api/runs` returns 501. The runner needs each Splunk search approved by typing `APPROVE apv-<sha>` on an interactive TTY (`ManualCLIApprovalAuthorizer` refuses non-TTY stdin). A browser launch needs a Python-side approval service or a `confirm` callback, which this task did not change. Start stays disabled.
2. **Approvals in the GUI.** Pending approvals are not persisted, so Live Run cannot display or submit them. In real mode it shows no Approve button. Demo mode shows a local-only mock.
3. **Active step.** Rounds store the last entered state, so the "active" step is inferred as the next one. Running attempts are listed from `attempt_log`.
4. **Splunk connectivity** is not probed by the GUI.
5. **Python preflight** needs the runner's dependencies (`pymongo`, etc.) and a configured `.env`. If it cannot run, the New Run screen reports that readiness is unproven.
6. Not built: Datasets and Settings sidebar items from the mockup; Red/Blue proposal bodies and event-ID lists (stored in other collections); custom edit constraints, model provider and time range are shown but not submitted.
7. Fonts fall back to system fonts (no network font loading). Screenshots were the visual reference; Stitch HTML was used for colors, spacing and animations.
