# Joseph Awaida Sprint II handoff

My assigned work for Services 7, 8 and 9 is complete on `joseph/sprint-2-evidence`, based on the team's `sprint2` snapshot `e4f48575cbf594935301cd5e7adc88ebb72f84bf`. The Sprint I report, main and sprint1-final were not modified.

Send Mohamad the branch link and `docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx`. The Word file has the eight requested sections in order and 126 real evidence figures, each with an identifying caption and adjacent explanation. The common team Word file is preserved; Mohamad can insert these sections and refresh the common table of contents. Nothing has been uploaded to Moodle or sent to a teammate automatically.

## Verified results

| Check | Actual result |
| --- | --- |
| Service 7 suite | 41 passed; 89.4% line, 68.2% branch coverage |
| Service 8 suite | 30 passed; 92.2% line, 79.0% branch coverage |
| Service 9 suite | 19 passed; 89.4% line, 73.3% branch coverage |
| All nine service suites | 345 passed |
| Team tests | 82 passed |
| Targeted legacy/integration regression | 12 passed, included in the team suite |
| Real Docker/Newman runs | 111 requests; 176 assertions; zero failed assertions |
| PyBuilder | All three builds successful; wheels and generated JUnit/coverage XML preserved |
| Docker persistence | 3 vulnerabilities before and after removal/recreation of the service container |
| Status demonstrations | 201, 400, 401, 403, 404, 409, 500 and 503 verified for every assigned service |

The service and team runs report one upstream Starlette TestClient deprecation warning; no test fails. The targeted 102-test run overlaps the service/team suites and should not be added to the 345 + 82 total.

## Measured optimizations

| Service | Same-workload median before | After | Interpretation |
| --- | --- | --- | --- |
| Vulnerabilities | 0.3826 s | 0.0327 s | Search now honors limit/offset; smaller responses account for part of the gain |
| Notifications | 0.2119 s | 0.0310 s | User listing and search now honor limit/offset; smaller responses account for part of the gain |
| Playbooks | 1.3144 s | 0.0628 s | Two action-history indexes avoid repeated full scans; returned results are unchanged |

Raw cProfile/pstats, line_profiler and memory_profiler outputs, fixed datasets and five individual timings per label are under `evidence/sprint2/profiling/{vulnerabilities,notifications,playbooks}/{before,after}`. Coverage reports are under `evidence/sprint2/reports/`. Memory figures are process RSS, not allocation-level claims.

The original v1 vulnerability search and notification list/search now default to 100 rows, maximum 500, and accept offset. Consumers that need all matching records must page. This is a documented bounded-response change, not a claim of equal-payload speedups. Existing v1 resource shapes and writes remain available.

## Files and reproducibility

- `scripts/sprint2/profile_joseph.py`: deterministic datasets and identical before/after request sequences.
- `scripts/sprint2/profile_services.py` and `compare_profiles.py`: additive registration of the three services.
- `scripts/sprint2/postman_joseph_sprint2.py`: reproducible 67-scenario Postman collection and passwordless environment.
- `scripts/sprint2/demo_joseph.py`: live HTTP demonstrations, actual waits for provider backoff/workflow staleness, and sanitized exports. It changes only a deliberately isolated local demo deployment.
- `scripts/sprint2/collect_joseph_builds.py`: preserve generated wheels/XML before make clean. Run the three make builds first.
- `scripts/sprint2/collect_joseph_docker.py`: actual build, lifecycle and retained-volume checks. Run after the API demos.
- `scripts/sprint2/evidence_joseph.py`: read-only browser views of real generated output files. Figures are genuine browser screenshots of these files, not screenshots of the Postman desktop or a simulated terminal. Each API figure shows the executed request, response status/body and assertion outcomes. Complete sanitized exchanges are retained.
- `scripts/sprint2/capture_joseph.ps1 -Resume`: Windows recapture of the same generated output files using the teammate's real-console screenshot helper. This Windows adapter was not executed on the Mac.
- `scripts/sprint2/build_joseph_report.py`: regenerates the standalone sections using the shared Report class; does not rewrite the common report.
- `scripts/sprint2/verify_joseph.py`: validates figure completeness/order, tests, profiles, status coverage and public secret exclusion.

Use the project virtual environment and install `requirements-lock.txt` plus `requirements-sprint2.txt`. The Mac verification checkout shares the parent project's virtual environment through an ignored symlink; the symlink is not part of Git.

To reproduce the *before* profiles, create a separate checkout at the team baseline `e4f4857`, copy only `profile_services.py` and `profile_joseph.py` from this branch into that checkout, and run the three `--label before` commands there. To reproduce after, run the same commands with `--label after` on this branch. Keep both databases temporary and the workload module unchanged. Do not overwrite the preserved measured evidence merely to regenerate screenshots.

The live demos require six containers: identity, vulnerabilities, notifications, playbooks, mock-provider and worker. Generate a fresh provider key into ignored `.env`, use the same key for the provider and notification adapter, enable diagnostics only for the local demo, set WORKFLOW_STALE_MINUTES=1, build/start the six containers, and seed using the setup profile. An isolated Compose override was used on this Mac for `joseph-security-sprint2-data` and `joseph-security-sprint2-net`; those local files and credentials are deliberately not committed. Prepare the private Newman environment from the seeded volume without printing passwords. The public environment leaves every secret blank.

Folder sequencing and deployment conditions are documented in the generated collection. The orchestration waits 31 seconds for real provider retry backoff and twice waits 62 seconds for real workflow staleness. The wrong-key and empty-key tests recreate only notifications and restore the correct secret afterwards. The 503 database demonstration logs in first, takes a real exclusive lock inside identity, executes all three requests and releases the lock. No real email is sent; the provider is an HTTP test double.

## Review and merge

Review `git diff sprint2...origin/joseph/sprint-2-evidence` before merging. Application changes are confined to Joseph's search endpoints and idempotent history indexes. Shared profiling registration is additive. No force push or direct push to sprint2 is required.

The deadline text supplied to Joseph says “Thursday 4 December 2026.” December 4, 2026 is Friday; confirm the actual course deadline and the report handoff time with the course/team. This note does not change the supplied date or claim an extension.
