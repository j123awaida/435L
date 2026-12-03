# Sprint II plan — Joseph Awaida (Services 7, 8, 9)

**Deadline: Thursday 4 December 2026, 11:59 PM, strict.** Anything pushed or uploaded later is a zero.
**Send your report sections to Mohamad by Thursday 6:00 PM**, so there is time to merge, check and upload.

Your three services are: Service 7 Vulnerability Management (`app/vulnerabilities.py`), Service 8 Notification and Alert Management (`app/notifications.py`) and Service 9 Security Playbooks (`app/playbooks.py`). Their prefix is `/Joseph-Awaida`.

---

## 1. What is already done for you (branch `sprint2`)

| Requirement | Status | Where |
| --- | --- | --- |
| 5. HTTP status codes | **Done in code.** 400 (replaces 422), 401, 403, 404, 409, 500 (generic, no internals), 503 (database unavailable; also Service 8 when the provider is not configured), plus one JSON error body with a `request_id`. Postman/Newman screenshots are still needed. | `app/errors.py`, installed in all three services |
| Enhancement 1: API Versioning (Service 7) | **Done.** v1 is the Sprint I API at `/Joseph-Awaida/vulnerabilities` and `/Joseph-Awaida/v1/vulnerabilities`, with `Deprecation`, `Sunset` and `Link: successor-version` headers. v2 is at `/Joseph-Awaida/v2/vulnerabilities`: a filters + sort + pagination envelope, a new record shape (`cve`, `cvss.score`, `cvss.risk_band`, `discovered_by`) and an `API-Version` header. Demo screenshots are still needed. | `app/vulnerabilities.py` |
| Enhancement 2: Third-Party Notification Provider (Service 8) | **Done.** High/Critical notifications queue an e-mail delivery. `POST /Joseph-Awaida/notifications/deliveries/dispatch` sends to the provider: Delivered, Retrying with backoff, or Failed (a 401 bad key fails at once). The endpoint returns 503 if no credentials are set. Status is at `GET /notifications/deliveries` and `GET /notifications/{id}/deliveries`. The key comes from `.env` / `NOTIFY_PROVIDER_API_KEY(_FILE)` only. The mock provider runs as a container on host port 19100. | `app/notify_provider.py`, `app/mock_provider.py`, `deploy/mock-provider.Dockerfile` |
| Enhancement 3: Incomplete Workflow Alerts (Service 9) | **Done.** `POST /Joseph-Awaida/workflow-alerts/scan` finds actions Pending/In Progress longer than `WORKFLOW_STALE_MINUTES` and notifies the assignee (or the playbook creator) through the outbox and the worker into Service 8. Each stall is alerted once. `GET /workflow-alerts` lists them. | `app/workflow_alerts.py`, `scripts/notification_worker.py` |
| 2. Pytest | **Done.** 36 + 23 + 19 tests, all passing, run against a throwaway database. The Service 8 tests use the real mock provider app. Screenshots are still needed. | `services/vulnerability_management/tests`, `services/notification_management/tests`, `services/playbook_management/tests` |
| 1. PyBuilder + Makefile | **Done.** One `build.py`, `Makefile` and requirements per service. Running them and taking screenshots is still needed. | `services/vulnerability_management`, `services/notification_management`, `services/playbook_management` |
| 3. Docker | **Done.** One Dockerfile per service; `docker-compose.yml` runs `vulnerabilities`, `notifications` and `playbooks` on host ports 18007, 18008 and 18009, plus `mock-provider` and `worker`. Screenshots are still needed. | `services/*/Dockerfile`, `docker-compose.yml` |
| 4. Profiling + optimization | **Not done.** | see step 6 |
| Report sections | **Not done.** | see step 8 |

Mohamad's Services 4-6 already have everything, including 80 screenshots. Use his material as the model: `evidence/sprint2/screenshots/`, `scripts/sprint2/capture_all.ps1`, `scripts/sprint2/build_report.py`, and the report `docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx`.

---

## 2. Rules from the brief that cost marks if missed

- Every requirement (1-6) and every enhancement needs **screenshots of real runs**, a **caption** and an **explanation** placed beside each screenshot in the report. Missing screenshots give a zero for that point.
- Caption format: `Figure N: Joseph Awaida - Service X (Name) - Requirement - Operation`.
- **No screenshots of source code** as proof. Screenshots of the *contents of generated files* are required.
- Profiling needs before-and-after measurements of the **same workload**; do not claim an improvement the numbers do not show.
- Postman screenshots must show the request, the response body and the status code for 400, 401, 403, 404, 500 and 503.
- Do not change anything in the Sprint I report.

---

## 3. Setup (Windows, once)

> **History was rewritten on 3 December 2026** (commit messages only; every file is unchanged). If you cloned the repository before that, re-sync before working:
> `git fetch origin --prune --tags --force`, then `git switch sprint2` and `git reset --hard origin/sprint2` (or simply clone again).

```powershell
git fetch origin
git switch sprint2
git pull
git switch -c joseph/sprint-2-evidence
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-lock.txt -r requirements-sprint2.txt
```

You also need Docker Desktop, GNU Make, Node.js (for `npx newman`) and Microsoft Word.

Create the git-ignored `.env` with the provider key. The same value goes to both variables because the mock provider checks it; never commit it:

```powershell
.venv\Scripts\python.exe -c "import secrets; k=secrets.token_urlsafe(24); open('.env','w').write(f'NOTIFY_PROVIDER_API_KEY={k}\nMOCK_PROVIDER_API_KEY={k}\n')"
```

**Docker memory:** running all 11 containers at once froze Docker on an 8 GB laptop. Start only what you need:

```powershell
docker compose up -d --build identity vulnerabilities notifications playbooks mock-provider worker
docker compose --profile setup run --rm seed
```

---

## 4. Requirement 1 — PyBuilder and Makefile (each service)

From each folder (`services\vulnerability_management`, `services\notification_management`, `services\playbook_management`), using the prefix `js7`, `js8` or `js9`:

| Screenshot | Command | What it shows |
| --- | --- | --- |
| `jsN-01-make-help` | `make help` | the targets |
| `jsN-02-make-build` | `make build` | full PyBuilder run ending in BUILD SUCCESSFUL |
| `jsN-03-build-artifacts` | list `target\dist` + `python -m zipfile -l <wheel>` + `target\reports` | **generated files' contents** |
| `jsN-04-make-clean` | `make clean; Get-ChildItem -Name` | clean state |

Take each screenshot with `scripts\sprint2\shoot.ps1`:

```powershell
.\scripts\sprint2\shoot.ps1 -Name js8-02-make-build -WorkDir services\notification_management -Command "make build" -Lines 48
```

## 5. Requirement 2 — Pytest (each service)

| Screenshot | Command |
| --- | --- |
| `jsN-05-pytest-verbose-top` | `..\..\.venv\Scripts\python.exe -m pytest -v 2>&1 \| Select-Object -First 44` |
| `jsN-06-make-test` | `make test 2>&1 \| Select-Object -Last 44` |
| `jsN-07-make-coverage` | `make coverage` |

In the report, explain the strategy: shared fixtures in `services/testing_support.py`, a throwaway database, unit tests with `pytest.raises` and boundaries (CVSS 0/10/10.1, CVE patterns, risk bands, backoff, severity threshold, step numbers), the mock provider over an in-process transport, and the workflow scan with a controlled clock.

## 6. Requirement 4 — Profiling and three optimizations (one per service)

1. Add workloads to `scripts/sprint2/profile_services.py`: `prepare()` branches `vulnerabilities`, `notifications`, `playbooks`, and seed data in `build_database()` (for example 20,000 vulnerabilities on 500 assets, 50,000 notifications for 50 users, 2,000 playbooks with 10 actions each and their `action_history`). Copy Mohamad's workload pattern and use `InlineClient`.
2. **Before:** `python -m scripts.sprint2.profile_services vulnerabilities --label before` (same for `notifications` and `playbooks`).
3. Find the hot spot in `cprofile_tottime.txt` and `line_profile.txt`. Likely candidates, to be **confirmed by the profile**:
   - **Service 7:** v1 `GET /vulnerabilities/search` returns every match with no limit. Add `limit`/`offset`, as Mohamad did for threat and log search.
   - **Service 8:** `GET /notifications/user/{id}` and `/search` return every notification. Paginate them; the `notification_filters(user_id,status)` index exists.
   - **Service 9:** `action_history` has no index. Playbook retrieval (`WHERE playbook_id=?`) and the workflow scan's correlated `MAX(recorded_at) WHERE action_id=?` scan the whole history for every action. Add `CREATE INDEX action_history_by_action ON action_history(action_id, recorded_at)` and `CREATE INDEX action_history_by_playbook ON action_history(playbook_id)` in `app/sprint2_joseph.sql`.
4. Implement the fixes, then `make test` in each service and `python -m pytest tests/test_services.py tests/test_integration.py`.
5. **After:** run the same workload with `--label after`, then compare with `python -m scripts.sprint2.compare_profiles` (add your services to its `HOT` dict).

Screenshots per service: `jsN-09-make-profile`, `jsN-10-cprofile-before`, `jsN-11-cprofile-after`, `jsN-14-compare`, plus line and memory profile excerpts in the report.

## 7. Requirements 3 and 5, and enhancement demos

**Docker** (`jd-*`):
- the image build
- `make docker-build` per service
- `docker images`
- `docker compose ps` (status, health, ports)
- the network, the volume
- `docker compose exec notifications printenv` (the provider key must **not** be shown — filter it out with `Select-String -NotMatch KEY`)
- logs of `notifications` and `worker`
- stop/start/restart
- data surviving container removal

Mohamad's `dk-*` screenshots and the `docker` group of `capture_all.ps1` show the commands. Wrap compose lifecycle commands in `cmd /c "... 2>&1"`.

**Postman status codes** (`jh-*`):
1. Create `scripts/sprint2/postman_joseph_sprint2.py`, modeled on `postman_sprint2.py`, for `http://127.0.0.1:18007/18008/18009/Joseph-Awaida`.
2. Folders:
   - 0 Authentication (log in through Service 1: `http://127.0.0.1:18000/Hassan-Nasrallah/users/login`)
   - 1 Service 7 status codes (201, 400 CVSS 11, 401, 403 employee, 404, 409 skip a lifecycle step)
   - 2 Service 8 (201, 400, 403 other user's notification, 404, 409 idempotency conflict)
   - 3 Service 9 (201, 400 starting without an assignee, 403, 404, 409 out-of-order step)
   - 4 API versioning, 5 Provider, 6 Workflow alerts
   - 7 500 errors (`ENABLE_FAULT_INJECTION=true`, route `/Joseph-Awaida/diagnostics/fault`)
   - 8 503 errors (database locked via `run_postman.py --lock-database`; provider dispatch with an empty key)
3. Run one screenshot per code:
   ```powershell
   .venv\Scripts\python.exe -m scripts.sprint2.run_postman --collection postman/Joseph-Sprint2-Services-7-8-9.postman_collection.json --environment data/joseph-newman-private.environment.json "1 Service 7 status codes" "404 Vulnerability does not exist"
   ```
4. Passwords come from `docker compose exec -T identity cat /srv/data/demo-credentials.json` and go into the git-ignored `data/joseph-newman-private.environment.json`. Never screenshot passwords, tokens or the provider key.

**Enhancement demos:**
- **API versioning:**
  1. The same record from v1 and v2 side by side.
  2. The v1 response headers (`Deprecation`, `Sunset`, `Link`).
  3. v2 pagination with the `next` link, sorting `-cvss`, a filter by `cve`.
  4. A bad `sort` returning 400.
  5. v1 still accepting writes (backward compatibility).
  6. Explain the deprecation timeline.
- **Third-party provider:**
  1. Create a Critical notification, which queues a delivery, then dispatch and show it Delivered with a message id. Show the provider's received messages: `GET http://127.0.0.1:19100/v1/messages` with the key, never shown on screen.
  2. Switch the provider to `unavailable` (`PUT /v1/mode`): dispatch gives Retrying with `next_attempt_at`; then show recovery.
  3. Set a wrong key in `.env` and run `docker compose up -d notifications`: the delivery fails with HTTP 401.
  4. With an empty key, dispatch returns 503.
  5. Show the low-severity notification that was not queued.
  6. Explain the key-rotation procedure.
- **Workflow alerts:**
  1. Run with `WORKFLOW_STALE_MINUTES=1`.
  2. Create a playbook with two actions and wait a minute, then scan: two alerts, and the outbox/worker delivers the notifications to Service 8 (show them via `GET /notifications/user/{id}`).
  3. Scan again: `already_alerted` 2, no duplicates.
  4. Advance one action, let it stall again, then scan: a new alert.
  5. The analyst sees only their own alerts (`GET /workflow-alerts`), and the employee gets 403.

## 8. Report

Open `docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx`. Every section has a placeholder headed **"Services 7-9 (Joseph Awaida)"**. Write your sections in a separate Word file, `docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx`, with the same headings in the same order:

1. Sprint II overview (purpose and scope; no Sprint I repetition)
2. PyBuilder and Makefile, per service
3. Pytest: strategy, representative tests, counts
4. Docker: design, the provider and the worker containers, secrets handling
5. Profiling: workload, environment, all four tools, three before/after optimizations with numbers, limitations
6. HTTP status codes: when each is returned, Postman screenshots, how 500 hides internals, the provider 503
7. Your three enhancements (owner, target service, design, implementation, demonstration, evidence, results, limitations)
8. Limitations and lessons learned, references

Commit the Word file and screenshots (`evidence/sprint2/screenshots/joseph/`), push your branch and tell Mohamad, who pastes your sections into the placeholders and refreshes the table of contents.

## 9. Git

- Small, meaningful commits on `joseph/sprint-2-evidence`; open a pull request into `sprint2` or tell Mohamad to merge.
- Do not rewrite `main` or the `sprint1-final` tag.
- Push before Thursday 11:59 PM.

---

## 10. Prompt to paste into your AI coding assistant

Open the repository folder (`435L`) in your AI coding assistant, on your branch, and paste this:

```text
You are helping me (Joseph Awaida) finish Sprint II of the EECE 435L final project in this repository. Deadline: Thursday 4 December 2026, 11:59 PM. I must send my report sections to my teammate Mohamad by 6 PM.

Read docs/sprint2/JOSEPH-SPRINT2-PLAN.md first: it lists what is already done and every remaining step. My services are Service 7 (app/vulnerabilities.py), Service 8 (app/notifications.py) and Service 9 (app/playbooks.py), prefix /Joseph-Awaida; my enhancements are API versioning, a third-party notification provider (app/notify_provider.py with app/mock_provider.py) and incomplete workflow alerts (app/workflow_alerts.py). Mohamad's Services 4-6 are complete and are the model to copy: look at services/threat_intelligence/, scripts/sprint2/ (profile_services.py, postman_sprint2.py, run_postman.py, shoot.ps1, capture_all.ps1, compare_profiles.py, build_report.py) and evidence/sprint2/.

Do, in order, committing after each step with a clear message (do not add any AI co-author or "generated with" lines to commit messages):
1. Verify: run `make test` in services/vulnerability_management, services/notification_management, services/playbook_management, and `python -m pytest tests/test_services.py tests/test_integration.py`. Fix anything failing.
2. Profiling (requirement 4): extend scripts/sprint2/profile_services.py with seeded workloads for vulnerabilities, notifications and playbooks; run them with --label before; confirm the hot spot in each service from cProfile and line_profiler (candidates in the plan: unbounded v1 vulnerability search, unbounded notification listing/search, action_history without indexes used by playbook retrieval and the workflow scan); implement one justified optimization per service; keep all tests green; run --label after with the identical workload; extend compare_profiles.py; only claim improvements the numbers show.
3. Postman (requirement 5 + enhancements): create scripts/sprint2/postman_joseph_sprint2.py modeled on postman_sprint2.py with folders for authentication (login through http://127.0.0.1:18000/Hassan-Nasrallah/users/login), the status codes of each service (400, 401, 403, 404, 409, 500 via ENABLE_FAULT_INJECTION, 503 via run_postman --lock-database and the unconfigured provider), API versioning, the provider and workflow alerts, as listed in the plan. Generate the collection and a passwordless environment template in postman/.
4. Screenshots: write scripts/sprint2/capture_joseph.ps1 modeled on capture_all.ps1 (with -Resume) that captures every screenshot named in the plan into evidence/sprint2/screenshots/joseph/ using shoot.ps1. Start only the containers needed (docker compose up -d --build identity vulnerabilities notifications playbooks mock-provider worker; seed with docker compose --profile setup run --rm seed). The provider key lives only in the git-ignored .env: never print it, never show passwords or tokens. Check each PNG and retake any that is cut off or shows red PowerShell error noise.
5. Report: build docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx with the sections and headings listed in section 8 of the plan, every screenshot beside its explanation, captions "Figure N: Joseph Awaida - Service X (Name) - Requirement - Operation", numbers taken from the generated files (JUnit/coverage XML, profiling summaries).
6. Push my branch and tell me exactly what to send Mohamad.
Ask me before pushing to sprint2, deleting anything, or force-pushing.
```
