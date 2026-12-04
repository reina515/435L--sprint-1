# Sprint 2 notes (Hamed Bou Saleh: Asset, Security Reports, Vulnerability)

Run everything from inside the service folder (`asset_service`, `report_service` or `vulnerability_service`).

| What | Command |
|---|---|
| list the targets | `make help` |
| PyBuilder build (flake8, pytest, sdist + wheel) | `make build` |
| tests only | `make test` |
| coverage (line + branch) | `make coverage` |
| Docker image of one service | `make docker-build` |
| profiling before / after (cProfile, line_profiler, memory_profiler) | `make profile-baseline`, `make profile`, `make compare` |
| EXPLAIN QUERY PLAN before / after the new indexes | `make plans` |

Whole stack in Docker, from the project root (needs a `.env`, see `.env.example`):

```
docker compose up -d --build
docker compose ps
docker compose down
```

Host ports: users 8001, asset 8002, audit 8005, reports 8006, vulnerability 8007 (they map to the usual 5001, 5002, 5005, 5006, 5007 inside the containers).

## Enhancements
- readiness: `/health` and `/ready` (200, 503 or "degraded" when an optional dependency is down)
- rate limiting: sliding window per user, `RATE_LIMIT_REPORTS` / `RATE_LIMIT_SEARCH` in `.env`, answers 429 with `Retry-After`
- circuit breaker around the calls to the Users and Asset services, state at `/circuit`, `CB_FAILURE_THRESHOLD` and `CB_RECOVERY_SECONDS` in `.env`

## Status codes in Postman
Import `postman/Hamed_Bou_Saleh_Sprint_2_Status_Codes.postman_collection.json`, paste the `SERVICE_API_KEY` from your `.env` into the collection variable, run folder "0 - Setup" first. Set `ENABLE_FAULT_INJECTION=true` in `.env` only for the 500/503 requests.
