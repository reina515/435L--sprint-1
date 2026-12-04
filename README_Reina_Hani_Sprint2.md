# Sprint 2 - Reina Hani

This file explains my Sprint 2 work only. My three services are:

| Service | Folder | Port |
|---|---|---|
| Service 1 - Users and Identity Management | `user_service/` | 5001 |
| Service 5 - Security Audit Logging | `audit_service/` | 5005 |
| Service 8 - Notification and Alert Management | `notification_service/` | 5008 |

The Sprint 1 features of these services did not change. Sprint 2 adds the build, tests, Docker, profiling, HTTP status codes and three enhancements (MFA, a notification provider and database indexing).

## Setup

Run all commands from the project folder unless it says otherwise.

```
pip install -r requirements.txt
pip install -r requirements-dev.txt
python setup_env.py        # creates the .env file with the secret keys
```

The secrets (`JWT_SECRET`, `FERNET_KEY`, `HMAC_KEY`, `SERVICE_API_KEY`) are only in `.env`. They are not in the code and not in the Docker images.

## 1. Build with PyBuilder and Makefile

Each of my service folders has a `build.py` (PyBuilder) and a `Makefile`. Run them from inside the service folder:

```
cd user_service        # or audit_service / notification_service
pyb                    # installs the packages and runs the tests
make help              # shows the targets
make package           # makes target/<service>-2.0.0.zip
```

Makefile targets: `install`, `build`, `test`, `coverage`, `run`, `package`, `clean`, `docker-build`, `docker-run`.
On Windows use Git Bash for `test`, `coverage` and `run`. If `python` is not the right version you can pass it, for example `make package PY="py -3.10"`.

## 2. Tests with pytest

Each service has its own tests folder:

- `user_service/tests/` - `test_users.py` and `test_mfa.py` (32 tests)
- `audit_service/tests/` - `test_audit.py` (18 tests)
- `notification_service/tests/` - `test_notifications.py` and `test_delivery.py` (18 tests)

```
pytest user_service -v
pytest audit_service -v
pytest notification_service -v
```

All 68 tests pass. `conftest.py` in the project folder makes every test use a temporary database, so the tests never change `database/security.db`. It also has fixtures to create users and tokens for each role. The tests cover success cases and error cases (400, 401, 403, 404, 409) and use `pytest.raises` for the validators.

`tests/test_e2e.py` is the end to end test from Sprint 1. It needs the services running, so it is skipped unless `DATABASE_PATH` is set to a test copy of the database (the services must use the same `DATABASE_PATH`). It refuses to run on the real `security.db`.

## 3. Docker

Each service has a `Dockerfile` (python 3.11 slim, only the needed files, runs as user 10001, no secrets inside).

**Whole team (all services):** `docker-compose.yml` is the team file. My three services are `user-service`, `audit-service` and `notification-service` on the `security-network` network, with the `security-data` and `security-logs` volumes.

```
docker compose up --build -d
docker compose ps
docker compose logs --tail=20 audit-service
docker compose stop audit-service
docker compose start audit-service
docker compose down                    # the volumes and the database stay
```

**Only my three services:** `docker-compose.reina.yml` is the file I used for the Docker part of my report (network `sidr_net`, volume `sidr_db`).

```
docker compose -f docker-compose.reina.yml up --build -d
docker compose -f docker-compose.reina.yml ps
docker compose -f docker-compose.reina.yml down
```

The secrets come from `.env` through `env_file` and are not in the images.

## 4. Profiling

The profiling scripts are in `profiling/`. They run the real service code with a fixed workload (`profiling/workload.py`) on a temporary database.

```
py -3.10 profiling/profile_cpu.py users 200                       # cProfile (users / audit / notifications)
py -3.10 profiling/line_profile.py audit 100                      # line_profiler
py -3.10 -m memory_profiler profiling/profile_memory.py users 150 # memory_profiler
py -3.10 -m pytest user_service audit_service notification_service --cov=user_service --cov=audit_service --cov=notification_service --cov-report=term-missing
py -3.10 profiling/optimization_benchmark.py                      # before / after
```

Coverage is 74% for my three services.

Optimizations I made after profiling:

1. **Decryption cache** - the models remember decrypted values (`_decrypt_cached` in each `models.py`), so the same email, log description or message is not decrypted again. 1278.1 ms -> 73.4 ms (17.4x faster).
2. **One connection instead of two** - listing a page and counting the total now use one database connection (`list_with_total` / `_page` in the repositories). 2291.3 ms -> 1325.2 ms (1.7x faster).
3. **Database indexes** on the audit logs (see the indexing part below).

## 5. HTTP status codes

| Code | When my services return it | Example |
|---|---|---|
| 400 | The request is wrong or a field is missing | creating a log with an invalid severity |
| 401 | No token, a bad or expired token, or wrong login | `GET /users` without a token |
| 403 | Logged in, but the role is not allowed | a Regular Employee listing the audit logs |
| 404 | The thing does not exist | `GET /notifications/99999` |
| 500 | Something unexpected failed on the server | a database table is missing |
| 503 | A service it needs is down | creating a notification while the users service is down |

Every error has the same body: `{"status": "error", "message": "..."}`. For a 500 the client only gets a general message; the real error is written in the service log and is never sent back.

Each service also has `GET /status/dependencies`, which checks the database and the other services and returns 503 if one is down.

To show the 500 error in Docker I used `tools/break_tables.py` (renames 3 tables) and then `tools/restore_tables.py` (puts them back). `tools/check_db.py` shows the tables and row counts.

The Postman collections for Sprint 2 are in `postman/` (`Reina Hani- Sprint 2 ...`).

## 6. Enhancements

### MFA - Multi-Factor Authentication (Users service)

Code: `user_service/mfa.py` and the MFA routes in `user_service/routes.py`. Table: `user_mfa`.

1. `POST /users/mfa/setup` - gives a secret and a link for Google Authenticator
2. `POST /users/mfa/verify` - checks the first 6 digit code and turns MFA on
3. `POST /users/login` - if MFA is on, it returns an `mfa_session` (valid 5 minutes) instead of a token
4. `POST /users/mfa/login` - the `mfa_session` and the 6 digit code give the real token
5. `GET /users/mfa/status` - shows if MFA is on
6. `DELETE /users/mfa` - turns MFA off (needs a valid code)

The secret is saved encrypted. Users without MFA log in like in Sprint 1. Wrong codes are saved in the audit logs.

### Third-party notification provider (Notification service)

Code: `notification_service/providers.py` and `notification_service/deliveries.py`. Table: `notification_deliveries`.

- `POST /notifications/<id>/dispatch` sends a notification and saves the result as Sent or Failed
- `GET /notifications/<id>/deliveries` shows all the tries

The provider is chosen in `.env` with `NOTIFICATION_PROVIDER`:

- `mock` (default) - writes the message in `notification_service/outbox/outbox.jsonl`. An address with `fail` in it simulates a failure.
- `console` - prints the message
- `smtp` - sends a real email using `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` and `SMTP_USE_TLS` from `.env`

If sending fails, the service saves it as Failed and does not crash.

### Database indexing (Audit service)

I added indexes in `database/schema.sql` for the columns used by `/logs/search`: `idx_logs_severity`, `idx_logs_related_service`, `idx_logs_actor_username` and `idx_logs_sev_time`. The `action` column is covered by `idx_s2_logs_action`, which Hamed added on the same column, so I did not add a second one.

```
python audit_service/indexing_benchmark.py
```

The benchmark uses a temporary database with 50,000 logs and runs the same searches before and after the indexes. Before, SQLite scans the whole table. After, it uses the index. Searching by user name went from 9.966 ms to 0.329 ms (30x faster). Searching by severity or service barely changed, because those columns only have a few different values, so they still match a large part of the table.

## Files I added or changed in Sprint 2

- Build: `*/build.py`, `*/Makefile`, `tools/package_service.py`
- Tests: `conftest.py`, `*/tests/`, `tests/test_e2e.py` (made safe)
- Docker: `*/Dockerfile`, my blocks in `docker-compose.yml`, `docker-compose.reina.yml`, `.dockerignore`
- Profiling: `profiling/`, `audit_service/indexing_benchmark.py`, `requirements-dev.txt`
- MFA: `user_service/mfa.py`, `user_service/routes.py`
- Notifications: `notification_service/providers.py`, `notification_service/deliveries.py`, `notification_service/routes.py`
- Optimizations: `models.py` and `repository.py` of my three services
- Status checks: `/status/dependencies` in the three `routes.py`
- Database: new indexes and the `user_mfa` and `notification_deliveries` tables in `database/schema.sql`
- `requirements.txt`: added `pyotp` for MFA
- Demo helpers: `tools/break_tables.py`, `tools/restore_tables.py`, `tools/check_db.py`, `tools/seed_demo_users.py`

## Limitations

- The SMTP provider works but was only shown with the mock provider, because a real email needs a mail server and real passwords.
- The services share one SQLite database (like Sprint 1), so they cannot scale to many copies.
- The speed results come from my laptop and a test workload. Real use can give different numbers.
- Some indexes (severity, service) did not make things faster, as explained above.
