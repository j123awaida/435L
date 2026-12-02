# Sprint II — what Hasan and Joseph still need to do

Mohamad's Services 4–6 are done and pushed to branch `sprint2`. Hasan (Services 1–3) and Joseph (Services 7–9) must add theirs and push before **Thursday 4 December 2026, 11:59 PM**. Anything later is a zero.

## To do, for each of your three services

1. Branch from `sprint2` (`hasan/sprint-2-services-1-3`, `joseph/sprint-2-services-7-9`), commit in small steps, merge and push before the deadline. Don't touch the Sprint I report.
2. PyBuilder + Makefile, Pytest suite, Dockerfile + Compose, profiling with one before/after optimization, and HTTP 400/401/403/404/500/503 shown in Postman.
3. Three enhancements — not Circuit Breaker, Rate Limiting or Database Indexing (Mohamad's). Ideas: Hasan — MFA, Health checks, Favorites; Joseph — Async messaging, Notification provider, Workflow alerts.
4. Screenshots of real runs only (no code screenshots), captioned: `Figure N: Full Name - Service - Requirement - Operation`.

## Reuse instead of starting from scratch

On branch `sprint2`: copy `services/threat_intelligence/` (build.py, Makefile, Dockerfile, tests), wrap your apps with `app/errors.py`, and use `scripts/sprint2/` for profiling, screenshots and Postman runs.

## Send to Mohamad

Your sections as a Word file using the report's headings, with screenshots beside their explanations. Mohamad pastes them into the report and uploads everything to Moodle. If you missed CREATES in Sprint I, do it this sprint.
