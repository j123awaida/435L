# Sprint II handover: integrating Joseph Awaida's Services 7-9

Written 2026-12-03. Services 1-6 are merged, built and verified. This file is the complete recipe
for the last piece, and is written to be handed to a fresh session with no other context.

---

## 0. Read this first (context for a new session)

| | |
|---|---|
| Repository | `C:\Users\user\Desktop\EECE 435L\435L` |
| GitHub | `https://github.com/j123awaida/435L` |
| Working branch | `sprint2` (Sprint I is frozen at tag `sprint1-final`) |
| Machine | Windows 11. PowerShell for scripts; Git Bash also available |
| Python | the project venv: `.\.venv\Scripts\python.exe` — always use it, there is no global install to rely on |
| make | GNU Make 4.4.1 from MinGW (`C:\MinGW\bin\make`) |
| Team | Hasan Nasrallah (Services 1-3), Mohamad Nasrallah (Services 4-6, this repo's owner), Joseph Awaida (Services 7-9) |
| Deadline | 2026-12-04 23:59, submitted on Moodle |

### Rules that must not be broken

1. **The report is generated, never hand-edited.** Anything typed into the `.docx` is destroyed the
   next time `build_report.py` runs. All content changes go into the Python builders.
2. **No Claude/AI attribution in any commit** — no `Co-Authored-By` trailer, no mention in the
   message. Plain commit messages only.
3. **Sprint I is frozen.** Do not modify the `sprint1-final` tag, the Sprint I report, or the route
   prefixes `/Mohammad-Nasrallah` and `/Hassan-Nasrallah` — they are the Sprint I contract.
4. **Never commit the private teammate plans** in `C:\Users\user\Desktop\EECE 435L\Sprint2-Teammate-Plans\`.
5. **Do not start all 11 Docker containers.** It froze this 7.7 GB laptop. Start only what is needed.

---

## 1. Where things stand

| | State |
|---|---|
| Services 1-3 (Hasan) | Merged into `sprint2` and fully written into the report |
| Services 4-6 (Mohamad) | Done |
| Services 7-9 (Joseph) | **Code, tests, PyBuilder, Makefile and Dockerfile are already on `sprint2`.** Missing: his profiling runs, Postman collection, screenshots and report sections |
| Report | 135 pages, 173 figures (83 Mohamad + 90 Hasan), table of contents filled, PDF exported |
| Placeholders left | 10, all Joseph's (section 6) |
| Known blocker for Joseph | His three services are not registered in the profiling harness (step 3 below) |

### Baseline numbers — anything below these after a merge means something regressed

- Team tests: **82 passed**
- Service suites: identity 49, asset_management 37, incident_management 31, threat_intelligence 55,
  audit_logging 54, security_reports 29, vulnerability_management 36, notification_management 23,
  playbook_management 19 — **333 total**
- Report: **173 figures** numbered 1..173, **66 TOC entries**, **135 pages**
- `verify_report.py` today: **14 passed, 2 warnings, 1 failed** (the one failure is Joseph's
  unregistered profiling, the warnings are his 10 placeholders and his missing `HOT` entries).
  When his work is in, it must be **0 failed, 0 warnings**.

---

## 2. The nine services

| # | Folder under `services/` | Profile name | Owner |
|---|---|---|---|
| 1 | `identity` | `users` | Hasan |
| 2 | `asset_management` | `assets` | Hasan |
| 3 | `incident_management` | `incidents` | Hasan |
| 4 | `threat_intelligence` | `threats` | Mohamad |
| 5 | `audit_logging` | `logs` | Mohamad |
| 6 | `security_reports` | `reports` | Mohamad |
| 7 | `vulnerability_management` | `vulnerabilities` | Joseph |
| 8 | `notification_management` | `notifications` | Joseph |
| 9 | `playbook_management` | `playbooks` | Joseph |

---

## 3. File locations

| What | Path (relative to the repository root) |
|---|---|
| Combined report (output) | `docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx` |
| PDF copy | `docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.pdf` |
| Report builder | `scripts/sprint2/build_report.py` |
| Hasan's section builder (**the model for Joseph's**) | `scripts/sprint2/build_hasan_report.py` |
| Hasan's standalone sections | `docs/sprint2/Hasan-Nasrallah-Sprint2-Sections.docx` |
| **Verification script** | `scripts/sprint2/verify_report.py` |
| TOC refresh + PDF export | `scripts/sprint2/refresh_report.ps1` |
| Screenshot capture (Services 4-6) | `scripts/sprint2/capture_all.ps1` |
| Screenshot capture (Hasan's) | `scripts/sprint2/capture_hasan.ps1` |
| Single-shot helper | `scripts/sprint2/shoot.ps1` |
| Build-file generator (Services 1-3, 7-9) | `scripts/sprint2/generate_service_builds.py` |
| Profiling harness | `scripts/sprint2/profile_services.py` |
| Before/after comparison | `scripts/sprint2/compare_profiles.py` |
| Screenshots | `evidence/sprint2/screenshots/` (Hasan's in `screenshots/hasan/`) |
| Profiling output | `evidence/sprint2/profiling/<profile name>/{before,after}/` |
| Teammate test reports | `evidence/sprint2/reports/<profile name>/{pytest.xml,coverage.xml}` |
| Team tests | `tests/` |
| Teammate guide (sent to them) | `docs/sprint2/TEAMMATES-SPRINT2-GUIDE.md` |
| Moodle staging folder | `C:\Users\user\Desktop\EECE 435L\Sprint2-Moodle-Submission` |

---

## 4. When Joseph replies

### Step 1 — look before merging

He will push a branch, probably `joseph/sprint-2-evidence`.

```powershell
cd 'C:\Users\user\Desktop\EECE 435L\435L'; git fetch origin; git log --oneline sprint2..origin/joseph/sprint-2-evidence; git diff --stat sprint2...origin/joseph/sprint-2-evidence
```

Read the diffstat before merging. Check especially whether he touched **shared** files:
`app/*.py`, `scripts/sprint2/profile_services.py`, `scripts/sprint2/compare_profiles.py`,
`scripts/sprint2/generate_service_builds.py`, `scripts/sprint2/run_postman.py`,
`scripts/sprint2/build_report.py`. Hasan's changes to those were purely additive — confirm Joseph's
are too, or the Services 1-6 evidence can shift under us.

```powershell
git checkout sprint2; git merge --ff-only origin/joseph/sprint-2-evidence
```

If that is not a fast-forward, use a plain `git merge` and resolve carefully.

### Step 2 — confirm he did not revert the Makefile fix

```powershell
.\.venv\Scripts\python.exe -m scripts.sprint2.verify_report
```

The Makefile checks must stay green. Background: `make` hands any recipe containing a shell
metacharacter (`;` or `&&`) to `cmd.exe`, which reads the unquoted `../../.venv/...` as a command
and fails with `'..' is not recognized`. That broke `make clean`, `make profile` and `make run` in
all nine services; `make help`, `test`, `coverage` and `build` were unaffected because make runs
those directly. The fix is a quoted `PYTHON` plus a `ROOT_PYTHON` for recipes that `cd` to the
repository root. It lives in `generate_service_builds.py`, so Services 1-3 and 7-9 can simply be
regenerated; Services 4-6 are hand-written and were patched directly.

```powershell
.\.venv\Scripts\python.exe -m scripts.sprint2.generate_service_builds; git diff --stat
```

Expect **no** Makefile changes. (The generator writes LF line endings, so other files may show as
modified with no content change; `git diff --stat` shows the real differences, and
`git checkout -- <path>` restores the rest.)

### Step 3 — register his services in the profiling harness (he is blocked without this)

`scripts/sprint2/profile_services.py` ends with:

```python
ALL = ['users', 'assets', 'incidents', 'threats', 'logs', 'reports']
```

`vulnerabilities`, `notifications` and `playbooks` are missing, so `make profile` in any of his
three services fails with an `argparse` "invalid choice" error even though the Makefile is correct.
`compare_profiles.py` has the same hole in its `HOT` dictionary. Following the pattern Hasan used,
he needs to add:

- a workload function per service — see `users_workload`, `assets_workload`, `incidents_workload`;
- a seeding entry if his services need bulk rows — see `HASAN_ROWS` and `seed_hasan`;
- a branch in `prepare()` returning `(app, workload, profiled_functions, line_profiled)`;
- his three names in `ALL`, and in `HOT` in `compare_profiles.py` with each service's hot function.

Everything he adds must be **additive**: Services 1-6 read the same harness, and their numbers are
already in the report.

### Step 4 — wire his sections into the report

`scripts/sprint2/build_report.py` already has the hooks, under the `teammate sections` heading:

- `TEAMMATE_SHOTS` — add `'Joseph Awaida': Path('evidence/sprint2/screenshots/joseph')`
- `teammate_sections()` — add his seven entries, mapping each placeholder name to his function
- `teammate_enhancement()` — currently hard-codes Hasan; extend it to emit Joseph's enhancement too
  and drop the `[Joseph Awaida inserts ...]` line once he has delivered

He should write `scripts/sprint2/build_joseph_report.py` as a copy of `build_hasan_report.py`:

- it opens with `from scripts.sprint2 import build_report as base`, then
  `base.ME = ME = 'Joseph Awaida'` and `base.SHOTS = Path('evidence/sprint2/screenshots/joseph')`;
- each section function starts with the shared numbered level-1 heading (automatically dropped when
  the section is inserted into the combined report), then a level-2 heading reading exactly
  `'<Section> - Services 7-9 (Joseph Awaida)'`, matching the placeholder names in section 6;
- his enhancements must be three separate functions `enhancement1/2/3`, and his closing must be
  split into `limitations`, `references` and `appendix` — the combined report takes only
  `limitations` at the placeholder and places `references` and `appendix` in their own sections.

**Figure numbers and caption names need no manual work.** The shared `Report.shot()` counter runs
across the whole document, and `authored_by()` swaps the caption name and screenshot folder for the
duration of each teammate section. Renumbering by hand is never correct here.

### Step 5 — rebuild

```powershell
.\.venv\Scripts\python.exe -m scripts.sprint2.build_report
```

```powershell
.\scripts\sprint2\refresh_report.ps1
```

The first prints `Saved ... with N figures.` and names any missing screenshot. The second fills the
table of contents using Word and writes the PDF, printing the page count. Run them in that order,
and always run the second one — the TOC is a Word field and is otherwise stale.

---

## 5. Verifying and testing

### 5.1 The one command that checks the report

```powershell
cd 'C:\Users\user\Desktop\EECE 435L\435L'; .\.venv\Scripts\python.exe -m scripts.sprint2.verify_report
```

It reads the built report and the nine Makefiles and checks:

- the report and PDF exist, and the PDF is not older than the `.docx`;
- figure numbers run 1..N with no gaps, and it prints the count per student;
- every caption names a real team member;
- no `[Missing screenshot ...]` notes;
- no `[... inserts ...]` placeholders left (lists any that remain);
- the table of contents is filled in and mentions every student who has content;
- one embedded image per figure, none wider than the text column or taller than the page body;
- every Makefile quotes the interpreter and uses `ROOT_PYTHON` after a `cd`;
- every service is registered in `profile_services.py` and `compare_profiles.py`.

It exits non-zero if anything failed. **For submission it must report 0 failed and 0 warnings.**

### 5.2 Tests

```powershell
cd 'C:\Users\user\Desktop\EECE 435L\435L'; .\.venv\Scripts\python.exe -m pytest -q
```

Expect **82 passed** (takes about 2.5 minutes).

Then every service's own suite, through its Makefile — this exercises the Makefiles as well as the
tests:

```powershell
cd 'C:\Users\user\Desktop\EECE 435L\435L'; foreach ($d in 'identity','asset_management','incident_management','threat_intelligence','audit_logging','security_reports','vulnerability_management','notification_management','playbook_management') { Write-Host -NoNewline ("{0,-26}" -f $d); Push-Location "services\$d"; (make test 2>&1 | Select-String 'passed|failed|error' | Select-Object -Last 1).Line; Pop-Location }
```

Compare against the baseline counts in section 1. Takes about 2 minutes.

### 5.3 Spot-checking a screenshot or a page

Screenshots are plain PNGs under `evidence/sprint2/screenshots/` — open them and read them; a shot
of a failed command is the main thing to watch for (that is how the broken `make clean` and
`make profile` shots were caught). To re-take one, use the same parameters the original capture
used, which are in `capture_all.ps1`:

```powershell
cd 'C:\Users\user\Desktop\EECE 435L\435L'; .\scripts\sprint2\shoot.ps1 -Name 's4-09-make-profile' -Command 'make profile 2>&1 | Where-Object { $_ -notmatch ''Deprecat|from starlette'' }' -WorkDir 'services\threat_intelligence' -Lines 8 -Cols 175
```

Note there is no `pandoc`, no `pdftoppm` and no LibreOffice on this machine, so the report cannot be
rasterised to images here. Read the `.docx` with `python-docx` (as `verify_report.py` does), or open
the PDF directly.

---

## 6. The 10 placeholders waiting for Joseph

Seven come from `Report.teammate_placeholder(...)` and read
`[Joseph Awaida inserts the <section> evidence for Services 7-9 here.]`, for the sections:
`Sprint II overview`, `PyBuilder and Makefile`, `Pytest`, `Docker`, `Profiling`,
`HTTP status codes`, `Limitations and lessons learned`.

Three come from `teammate_enhancement(r, n)`:
`[Joseph Awaida inserts his first/second/third enhancement here.]`, inside report sections 9, 10
and 11.

---

## 7. Gotchas and troubleshooting

- **`make clean` deletes the report's inputs.** `build_report.py` reads
  `services/<service>/target/reports/pytest.xml` and `coverage.xml`, and `target/` is git-ignored.
  Before running `make clean` for a screenshot, copy `target/`, `htmlcov/` and `.coverage`
  somewhere safe and restore them afterwards — or re-run `make build`. Teammates keep their copies
  in `evidence/sprint2/reports/<profile name>/` instead, which survives `clean`.
- **Never set `w:updateFields`** in the document. It makes Word open with a modal prompt and hangs
  the hidden Word instance that `refresh_report.ps1` drives.
- **If a Word script hangs**, check for a leftover hidden Word process and stop it before retrying.
  Only kill one with no window — a visible one is a document someone has open.
  ```powershell
  Get-Process WINWORD -ErrorAction SilentlyContinue | Select-Object Id, MainWindowTitle, StartTime
  ```
  Run only one Word automation script at a time.
- **`make profile` writes to `evidence/sprint2/profiling/<service>/current/`**, which is git-ignored,
  so it never disturbs the `before/` and `after/` runs the report reads.
- **Line-ending noise:** `generate_service_builds.py` writes LF, and the working tree is CRLF, so
  `git status` can list files that `git diff` shows as unchanged. Trust `git diff --stat`, and run
  `git checkout -- <path>` on the ones with no real change.
- **Profiling numbers must be measured under the same conditions.** Hasan had to discard his first
  runs because Docker was running at the time. Stop the project containers before profiling.

---

## 8. Final submission checklist

1. Joseph's branch merged into `sprint2`.
2. `verify_report.py` reports **0 failed, 0 warnings**.
3. Team tests 82 passed; the nine service suites at or above the baseline counts.
4. `build_report.py` run, then `refresh_report.ps1` run (TOC filled, PDF regenerated).
5. Commit with a plain message (no AI attribution) and push `sprint2`.
6. Upload to Moodle, **not zipped**:
   - `docs/sprint2/Hasan Nasrallah-Mohamad Nasrallah-Joseph Awaida-Sprint2.docx`
   - the Sprint I report `.docx`
   - `docs/sprint2/Sprint2-Group-and-Repository.txt`
   - `evidence/sprint2/screenshots/github-sprint1-history.png`
   - `evidence/sprint2/screenshots/github-sprint2-history.png`

   Staged copies live in `C:\Users\user\Desktop\EECE 435L\Sprint2-Moodle-Submission`; refresh them
   from the repository after the final rebuild.
7. Re-take `github-sprint2-history.png` after the final push so it shows the real final history.
