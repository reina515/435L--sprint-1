# Security Incident Detection and Response Management System

EECE 435L Final Project, American University of Beirut
Team: **Reina Hani**, **Hayam Itani**, **Hamed Bou Saleh**
Repository: https://github.com/reina515/EECE-435L-Final-Project

| Sprint | Where | Contents |
|--------|-------|----------|
| Sprint 1 | branch `main`, tag `sprint1-final` | the 9 Flask services, the shared security layer, Postman collections |
| Sprint 2 | branch `sprint2` | build automation, pytest suites, Docker, profiling and optimisation, HTTP status codes, and 9 professional enhancements (3 per student) |

## Overview

This project is the backend of a security operations platform. A company uses it to register its users and IT assets, report and investigate security incidents, track vulnerabilities and threat indicators, run response playbooks, alert the right people, and keep a tamper-evident audit trail of everything that happens.

The system is split into **9 Flask microservices**. Each service owns one part of the domain, runs on its own port, and talks to the others through REST calls. All services share one SQLite database with real foreign keys, and the same security layer: JWT authentication, role-based access control (RBAC), input validation, field encryption and audit logging.

**Goals of Sprint 1**

- Build all 9 services with full CRUD, search and validation, following the project specification.
- Enforce the four roles (Security Administrator, Security Analyst, Regular Employee, Auditor) on every endpoint.
- Make services cooperate through API calls, for example checking that a user or asset exists, sending notifications and writing audit logs.
- Apply the Lab 2 security measures (SQL injection prevention, encryption, input limits, backups, HTTPS and so on).
- Document and test every endpoint with Postman.

**Goals of Sprint 2**

- Automate the build of every service with PyBuilder (`build.py`) and a Makefile.
- Test every service with pytest on a temporary database, with coverage.
- Run the whole system in Docker containers from one Docker Compose file, on a private network with persistent volumes.
- Profile the services (cProfile, line_profiler, memory_profiler, coverage), optimise what the profiles show and measure again.
- Return consistent HTTP status codes (400, 401, 403, 404, 500, 503) with JSON error bodies.
- Add three professional enhancements per student.

## Table of contents

1. [Services and ownership](#1-services-and-ownership)
2. [Setup and run](#2-setup-and-run) (including [Docker Compose](#run-everything-with-docker-compose-sprint-2))
3. [Testing (Postman and pytest)](#3-testing-postman-and-pytest)
4. [Build automation (PyBuilder and Makefile)](#4-build-automation-pybuilder-and-makefile)
5. [Profiling and optimisation](#5-profiling-and-optimisation)
6. [HTTP status codes](#6-http-status-codes)
7. [Sprint 2 enhancements](#7-sprint-2-enhancements)
8. [Architecture and service pipeline](#8-architecture-and-service-pipeline)
9. [API reference and permissions](#9-api-reference-and-permissions)
10. [What each service does](#10-what-each-service-does)
11. [Security measures (Lab 2)](#11-security-measures-lab-2)
12. [Project structure](#12-project-structure)
13. [Contributors and workflow](#13-contributors-and-workflow)
14. [Citations and credits](#14-citations-and-credits)

---

## 1. Services and ownership

Each student built three services, and every route starts with that student's name.

| # | Service | Port | Folder | Base path | Student |
|---|---------|------|--------|-----------|---------|
| 1 | Users and Identity Management | 5001 | `user_service/` | `/Reina_Hani/users`, `/Reina_Hani/roles` | Reina Hani |
| 2 | Asset Management | 5002 | `asset_service/` | `/Hamed_Bou_Saleh/assets` | Hamed Bou Saleh |
| 3 | Incident Management | 5003 | `incident_service/` | `/hayam-itani/incidents` | Hayam Itani |
| 4 | Threat Intelligence | 5004 | `threat_service/` | `/hayam-itani/threats` | Hayam Itani |
| 5 | Security Audit Logging | 5005 | `audit_service/` | `/Reina_Hani/logs` | Reina Hani |
| 6 | Security Reports | 5006 | `report_service/` | `/Hamed_Bou_Saleh/reports` | Hamed Bou Saleh |
| 7 | Vulnerability Management | 5007 | `vulnerability_service/` | `/Hamed_Bou_Saleh/vulnerabilities` | Hamed Bou Saleh |
| 8 | Notification and Alert Management | 5008 | `notification_service/` | `/Reina_Hani/notifications` | Reina Hani |
| 9 | Security Playbook and Response Automation | 5009 | `playbook_service/` | `/hayam-itani/playbooks`, `/hayam-itani/actions` | Hayam Itani |

Full endpoint references:

- Users, Audit Logging, Notifications: [`docs/API_DOCUMENTATION.md`](docs/API_DOCUMENTATION.md)
- Incidents, Threat Intelligence, Playbooks: [`docs/API_DOCUMENTATION_Incidents_Threats_Playbooks.md`](docs/API_DOCUMENTATION_Incidents_Threats_Playbooks.md)
- Assets, Vulnerabilities, Reports: [section 9](#assets-vulnerabilities-and-reports-hamed-bou-saleh) of this README and the Postman collection `postman/Hamed_Bou_Saleh_Sprint_1.postman_collection.json`

---

## 2. Setup and run

**Requirements:** Python 3.11 or newer. Everything else is in `requirements.txt` (Flask, PyJWT, bcrypt, cryptography, requests, python-dotenv, pyotp). The Sprint 2 tools are in `requirements-dev.txt` (PyBuilder, pytest, pytest-cov, coverage, line_profiler, memory_profiler). The Makefiles need GNU make (Windows: `winget install ezwinports.make`), and the containers need Docker Desktop or Docker Engine with the Compose plugin.

### Running the Sprint 1 submitted zip (with our data)

The Sprint 1 zip uploaded to Moodle also contains our database (`database/security.db`) and the keys that read it (`env (rename to .env).txt`). These two files are not on GitHub. To run the zip with our data:

1. Rename `env (rename to .env).txt` to `.env` in the project root, **before** running `setup_env.py` (`setup_env.py` then leaves it alone).
2. Create the virtual environment and install the requirements (the `venv` and `pip install` steps below).
3. Skip `database/init_db.py` and `database/seed.py`: `security.db` already holds our data and the sample accounts.
4. Run `python run_all.py`.

If `setup_env.py` runs before step 1, it creates new keys, and the encrypted fields (emails, log descriptions, notification messages) show as `[unable to decrypt]`.

### One-time setup

Windows (PowerShell or CMD):

```powershell
git clone https://github.com/reina515/EECE-435L-Final-Project.git
cd EECE-435L-Final-Project            # or the folder of the extracted zip
py -m venv venv
venv\Scripts\activate                 # PowerShell may need: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
pip install -r requirements-dev.txt   # Sprint 2: build, test and profiling tools
python setup_env.py                   # creates .env with random secrets and asks for your full name
python database\init_db.py            # creates database\security.db with all tables
python database\seed.py               # sample users (one per role)
```

macOS / Linux:

```bash
git clone https://github.com/reina515/EECE-435L-Final-Project.git
cd EECE-435L-Final-Project
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
python setup_env.py
python database/init_db.py
python database/seed.py
```

`setup_env.py` writes a `.env` file with a random `JWT_SECRET`, `FERNET_KEY`, `HMAC_KEY` and `SERVICE_API_KEY`. The `.env` file is never committed. Your full name goes into `STUDENT_NAME` and is returned in the `X-Student-Name` header of every response.

### Every time

```bash
python run_all.py          # starts all 9 services, Ctrl+C stops them
```

You can also start a single service in its own terminal, for example `python asset_service/app.py` or `python incident_service/app.py`.

Check that everything is up by opening `/health` on each port: http://127.0.0.1:5001/health, then `:5002`, `:5003`, `:5004`, `:5005`, `:5006`, `:5007`, `:5008` and `:5009`.

Always stop the services with Ctrl+C before closing the terminal. Otherwise they keep running in the background and the next start fails because the ports are still in use.

### Run everything with Docker Compose (Sprint 2)

The `.env` file must exist first (`python setup_env.py`). Stop `run_all.py` before starting the containers, because both use the same ports. From the project root:

```bash
docker compose up --build -d             # build the images and start the stack
docker compose ps -a                     # volume-init and db-setup: Exited (0); the services: Up
docker compose logs --tail 20 incident-service
docker compose stop threat-service       # stop / start one container
docker compose start threat-service
docker compose down                      # remove the containers; the volumes and the data stay
docker compose down -v                   # also delete the volumes (database and log files)
```

`docker-compose.yml` (project `security-system`) runs:

| Container | Host port | Owner | Notes |
|-----------|-----------|-------|-------|
| `volume-init` | – | team | one-off job: gives the two volumes to user 10001, then exits |
| `db-setup` | – | Hamed Bou Saleh | one-off job: `database/init_db.py` and `database/seed.py` on the volume (the sample accounts below), then exits |
| `user-service`, `audit-service`, `notification-service` | 5001, 5005, 5008 | Reina Hani | |
| `asset-service`, `report-service`, `vulnerability-service` | 5002, 5006, 5007 | Hamed Bou Saleh | health check on `/ready` |
| `incident-service`, `threat-service`, `playbook-service` | 5003, 5004, 5009 | Hayam Itani | |
| `threat-feed` | 5010 | Hayam Itani | mock outside threat-intelligence feed (Enhancement 1), made-up data |

- The nine service containers run as the non-root user 10001 and start only after `volume-init` and `db-setup` have finished. `threat-feed` has no volume and no `user:` line, so it runs as root.
- The containers are on the private network `security-network` and call each other by container name (for example `http://user-service:5001`).
- The SQLite database is on the named volume `security-data` (`/app/data/security.db`) and the service log files are on `security-logs` (`/app/logs`), so both survive `docker compose down`.
- Secrets are passed at run time from `.env` (`env_file`) and are never built into an image. The `.dockerignore` files (the root one, and `<Dockerfile>.dockerignore` next to the incident, threat, playbook and feed Dockerfiles) keep `.env`, the database, the tests and the virtual environment out of the images.
- The ports are the same as with `run_all.py`, so the Postman collections work against the containers unchanged.

`docker-compose.reina.yml` runs Reina Hani's three services on their own (Reina Hani's separate Docker demonstration).

### Sample accounts

Created by `database/seed.py`:

| Username | Password | Role |
|----------|----------|------|
| admin | Admin@12345 | Security Administrator |
| analyst | Analyst@12345 | Security Analyst |
| employee | Employee@12345 | Regular Employee |
| auditor | Auditor@12345 | Auditor |

A second employee is needed to test "own records only" rules. The `register user` request in the Incidents/Threats/Playbooks Postman collection creates `employee2` with the password `Second#Pass2026` (a password may not contain the username).

### Test assets

Incidents and vulnerabilities need an existing asset. With the Asset service running, create them with the **Add asset** request in the Hamed Bou Saleh Postman collection (logged in as admin). If the Asset service is not running, you can insert three test assets directly:

```bash
python -c "from shared.db import get_db; c = get_db(); c.executemany('INSERT INTO assets (asset_name, asset_type, ip_address, operating_system, owner_id, department, location, criticality_level, status) VALUES (?,?,?,?,?,?,?,?,?)', [('Finance laptop 07','Workstation','192.0.2.10','Windows 11',3,'Finance','Beirut HQ','Medium','Active'), ('Mail server','Server','192.0.2.20','Ubuntu 22.04',1,'IT Security','Data centre','High','Active'), ('Customer database','Database','192.0.2.30','PostgreSQL 16',1,'IT Security','Data centre','Critical','Active')]); c.commit()"
```

---

## 3. Testing (Postman and pytest)

### Postman

Import the collections from the `postman/` folder (Postman → Import):

| Collection | Services | How to use it |
|------------|----------|---------------|
| `Reina- Service 1 users`, `Reina- Service 5 Audit Logging`, `Reina- service 8 notifications` | Users, Audit Logging, Notifications (80 requests) | Each collection holds its base URL as a collection variable (for example `users_url = http://127.0.0.1:5001`), and the requests add `/Reina_Hani` to it. |
| `Sprint1 - Incidents, Threats, and Playbooks (Hayam Itani)` + environment `Sprint1 local (Hayam Itani)` | Incidents, Threat Intelligence, Playbooks (135 requests) | Select the `Sprint1 local` environment. On a fresh database with the three test assets, run the folders in order: Login, Incidents, Threats, Playbooks. Every request has a description and a status-code test. |
| `Hamed_Bou_Saleh_Sprint_1` | Assets, Vulnerabilities, Reports (19 requests, 58 saved example responses) | Run **AUTH → Login Request** first. Its test script saves the JWT into the `{{token}}` collection variable, and every other request uses it as a Bearer token. Log in as admin, analyst or auditor to see the different permissions. |

Together the collections cover every API with success cases, validation errors (400), missing or invalid token (401), wrong role (403), not found (404) and conflicts (409). Each request in the Assets/Vulnerabilities/Reports collection keeps its real responses as saved examples, so the expected output can be checked without running anything.

Sprint 2 collections (same `postman/` folder):

| Collection | Services | How to use it |
|------------|----------|---------------|
| `Reina Hani- Sprint 2 Service 1 users`, `... Sprint 2 Service 5 Audit Logging`, `... Sprint 2 service 8 notifications` | Users (MFA), Audit Logging, Notifications (provider) | Status codes and the three enhancements of Reina Hani's services. |
| `Hamed_Bou_Saleh_Sprint_2_Status_Codes` | Assets, Vulnerabilities, Reports | Paste the `SERVICE_API_KEY` from your `.env` into the collection variable and run folder `0 - Setup` first. Set `ENABLE_FAULT_INJECTION=true` in `.env` only for the 500 and 503 requests. |
| `Sprint2 - HTTP status codes (Hayam Itani)` + environment `Sprint1 local (Hayam Itani)` | Incidents, Threat Intelligence, Playbooks | Folder `0 Setup` first, then 400, 401, 403, 404, 503 (stop the Users service first, or the threat feed for the enrich request) and 500 (a test database made read-only). |
| `Sprint2 - Enhancements (Hayam Itani)` + environment `Sprint1 local (Hayam Itani)` | Incidents, Threat Intelligence, Playbooks | Folder `0 - Login` first. The feed folders need `threat-feed` (or `python mock_threat_feed/app.py`) on port 5010, the recommendation folders need assets 1 to 3 (see "Test assets" above) and the Vulnerability service, and the workflow-alert folders are meant for limits of 1 minute (`WORKFLOW_UNASSIGNED_MINUTES=1`, `WORKFLOW_STALLED_MINUTES=1`, `WORKFLOW_PENDING_STEP_MINUTES=1`) with at least one minute between the setup folder and the check. |

The collections can also be run from the command line with Newman, for example `npx newman run "postman\Sprint2 - Enhancements (Hayam Itani).postman_collection.json" -e "postman\Sprint1 local (Hayam Itani).postman_environment.json"`.

### Automated tests (pytest, Sprint 2)

Every suite runs on a temporary database, so the tests never change `database/security.db`. Install `requirements-dev.txt` first. Reina Hani's suites also read `.env`, so run `python setup_env.py` once before them.

| Services | Run | Tests |
|----------|-----|-------|
| Incident Management, Threat Intelligence, Playbooks (Hayam Itani) | in `incident_service/`, `threat_service/` or `playbook_service/`: `python -m pytest` (or `make test`, `make coverage`) | 121, 134 and 134; coverage 97 %, 97 % and 98 % |
| Asset, Security Reports, Vulnerability (Hamed Bou Saleh) | in `asset_service/`, `report_service/` or `vulnerability_service/`: `python -m pytest tests` (or `make test`, `make coverage`) | 94, 52 and 77 |
| Users, Audit Logging, Notifications (Reina Hani) | from the project root: `python -m pytest user_service -v` (and `audit_service`, `notification_service`) | 32, 18 and 18 |

`tests/test_e2e.py` is the Sprint 1 end-to-end test of the Users, Audit Logging and Notification services (32 tests: validation, encryption in the database, the immutability trigger, tamper detection, brute-force alerts and token revocation). It needs those services running and is skipped unless `DATABASE_PATH` points to a test copy of the database that the services also use. It refuses to run on the real `security.db`.

### Looking at the database

Open `database/security.db` with [DB Browser for SQLite](https://sqlitebrowser.org/). `password_hash` holds a bcrypt hash, and `email_encrypted`, log descriptions and notification messages hold encrypted text. The API returns them decrypted.

---

## 4. Build automation (PyBuilder and Makefile)

Every service folder has a PyBuilder descriptor `build.py` and a `Makefile`. Run them from inside the service folder, for example `cd incident_service` then `make help`.

| Target | What it does |
|--------|--------------|
| `make help` | lists the targets |
| `make install` | installs the runtime and development dependencies |
| `make test` | runs the service's pytest suite |
| `make coverage` | runs the tests with a coverage report |
| `make build` | runs `pyb`: installs the dependencies, runs the tests and builds the package |
| `make package` | builds the distributable package in `target/` |
| `make run` | starts the service |
| `make clean` | removes the generated files |

Additions per student:

- **Hayam Itani** (incident, threat, playbook): `make build` runs the PyBuilder lifecycle up to package (with the tests); `make package` also runs publish, which builds the wheel and the source distribution in `target/dist/` and checks them with twine (nothing is uploaded). The wheels include `database/schema.sql`.
- **Hamed Bou Saleh** (asset, report, vulnerability): `make build` runs flake8 and pytest and builds the sdist and wheel, and `make package` lists them; extra targets `lint`, `docker-build`, `profile-baseline`, `profile`, `compare` and `plans` (EXPLAIN QUERY PLAN before and after the indexes).
- **Reina Hani** (users, audit, notifications): `make package` creates `target/<service>-2.0.0.zip` with `tools/package_service.py`; extra targets `docker-build` and `docker-run`. On Windows, use Git Bash for `test`, `coverage` and `run`.

---

## 5. Profiling and optimisation

Each student profiled their services with cProfile, line_profiler, memory_profiler and coverage on a repeatable workload, optimised what the profiles showed, and measured again. The before and after results are in the Sprint 2 report.

| Services | Where | Commands |
|----------|-------|----------|
| Incident, Threat, Playbook (Hayam Itani) | `profiling/incident`, `profiling/threat`, `profiling/playbook` (run inside the folder) | `python -m cProfile -s time profiler.py`, `python profiler_lineprofiler.py`, `python -m memory_profiler profiler_memoryprofiler.py`, `python -m coverage run -m unittest discover` then `python -m coverage report -m` |
| Asset, Reports, Vulnerability (Hamed Bou Saleh) | in the service folder | `make profile-baseline`, `make profile`, `make compare`, `make plans` |
| Users, Audit, Notifications (Reina Hani) | `profiling/` (run from the project root) | `python profiling/profile_cpu.py users 200`, `python profiling/line_profile.py audit 100`, `python -m memory_profiler profiling/profile_memory.py users 150`, `python profiling/optimization_benchmark.py`, `python audit_service/indexing_benchmark.py` |

The profiling scripts run the real service code on a temporary database with synthetic data, never on `database/security.db`.

---

## 6. HTTP status codes

All services share one error layer (`shared/errors.py` and `shared/app_factory.py`), so every error has the same JSON body: `{"status": "error", "message": "..."}`.

| Code | Meaning in this project |
|------|-------------------------|
| 400 Bad Request | the input fails validation (unknown field, wrong type, value not allowed, invalid status transition) |
| 401 Unauthorized | no token, an invalid, expired or revoked token, or a wrong login |
| 403 Forbidden | a valid token, but the role is not allowed (also logged as `UNAUTHORIZED_ACCESS`) |
| 404 Not Found | the record does not exist |
| 409 Conflict | a duplicate, or a record that is still referenced |
| 429 Too Many Requests | rate limit reached (Hamed Bou Saleh's enhancement), with `Retry-After` |
| 500 Internal Server Error | an unexpected server-side error; the client only gets a generic message, the details go to the service log |
| 502 Bad Gateway | the threat feed answered with data that cannot be used (Hayam Itani's Enhancement 1) |
| 503 Service Unavailable | a service it depends on is down (Users, Asset, Notification service or the threat feed) |

The Postman collections in [section 3](#3-testing-postman-and-pytest) demonstrate each code.

---

## 7. Sprint 2 enhancements

### Hayam Itani

| Enhancement | Service | Endpoints and settings |
|-------------|---------|------------------------|
| External Threat-Intelligence Feed | Threat Intelligence | `POST /hayam-itani/threats/{id}/enrich` (Admin, Analyst) asks the feed at `THREAT_FEED_URL` about a stored indicator, converts the answer to the project's format and stores it; `GET /hayam-itani/threats/{id}/enrichment` returns the stored copy. 503 when the feed is down or times out, 502 when its answer is invalid. The mock feed is `mock_threat_feed/` (port 5010, made-up data). |
| Security Response Recommendation | Security Playbook | `GET /hayam-itani/playbooks/recommendations?incident_id={id}` calculates a remediation priority (P1 to P4) from the incident, its asset and open vulnerabilities, and ranks the matching playbooks. The rules are in `playbook_service/recommendation_rules.json` (another file can be set with `RECOMMENDATION_RULES_PATH`). |
| Incomplete Workflow Alerts | Incident Management, Security Playbook | `POST /hayam-itani/incidents/workflow-alerts/run` and `GET /hayam-itani/incidents/workflow-alerts` (unassigned incidents, stalled investigations), `POST /hayam-itani/playbooks/workflow-alerts/run` and `GET /hayam-itani/playbooks/workflow-alerts` (response steps left pending). Limits: `WORKFLOW_UNASSIGNED_MINUTES`, `WORKFLOW_STALLED_MINUTES`, `WORKFLOW_PENDING_STEP_MINUTES`; optional automatic check every `WORKFLOW_CHECK_EVERY_MINUTES` (0 = off). Each item is alerted once. |

### Hamed Bou Saleh

| Enhancement | Services | Endpoints and settings |
|-------------|----------|------------------------|
| Health and readiness checks | Asset, Reports, Vulnerability | `GET /health` (the process is up) and `GET /ready` (200, or 503 when a required dependency is down) |
| Rate limiting | Reports, search routes | sliding window per user, `RATE_LIMIT_REPORTS` and `RATE_LIMIT_SEARCH` in `.env`; answers 429 with `Retry-After` |
| Circuit breaker | Asset → Users, Vulnerability → Asset | state at `GET /circuit`; `CB_FAILURE_THRESHOLD` and `CB_RECOVERY_SECONDS` in `.env` |

### Reina Hani

| Enhancement | Service | Endpoints and settings |
|-------------|---------|------------------------|
| Multi-factor authentication (TOTP) | Users | `POST /Reina_Hani/users/mfa/setup`, `POST /Reina_Hani/users/mfa/verify`, `POST /Reina_Hani/users/mfa/login`, `GET /Reina_Hani/users/mfa/status`, `DELETE /Reina_Hani/users/mfa`. With MFA on, the login returns a short `mfa_session` instead of a token. Users without MFA log in as in Sprint 1. |
| Third-party notification provider | Notifications | `POST /Reina_Hani/notifications/{id}/dispatch`, `GET /Reina_Hani/notifications/{id}/deliveries`; provider chosen with `NOTIFICATION_PROVIDER` (`mock` by default, `console` or `smtp` with the `SMTP_*` settings) |
| Database indexing | Audit Logging | indexes on the columns used by `/logs/search` in `database/schema.sql`; `python audit_service/indexing_benchmark.py` compares the queries before and after on 50,000 rows |

---

## 8. Architecture and service pipeline

Every service has the same layers:

```
routes.py      HTTP, input validation, permission check (@require_permission)
   ↓
repository.py  SQL with parameterized queries only
   ↓
models.py      row → object, decryption, to_dict() that never exposes secrets
```

Shared code lives in `shared/`: configuration, database access, security helpers, JWT and RBAC, error responses, and the HTTP clients that services use to call each other.

### How the services talk to each other

```mermaid
flowchart LR
    Client([Postman / client]) -->|JWT| Users
    Client --> Assets & Incidents & Threats & Vulns & Playbooks & Reports & Audit & Notif

    Assets[Assets 5002] -->|owner exists?| Users[Users 5001]
    Vulns[Vulnerabilities 5007] -->|asset exists?| Assets
    Incidents[Incidents 5003] -->|analyst exists?| Users
    Playbooks[Playbooks 5009] -->|assignee exists?| Users
    Threats[Threats 5004] -->|list analysts| Users
    Notif[Notifications 5008] -->|recipient exists?| Users

    Users -->|welcome, role change, brute force| Notif
    Incidents -->|assignment, critical alert| Notif
    Threats -->|threat alert| Notif
    Playbooks -->|step assigned| Notif
    Audit[Audit Logging 5005] -->|critical log alert| Notif

    Assets & Vulns & Incidents & Threats & Playbooks & Users & Notif -.->|log_event| Audit
    Reports[Reports 5006] -.->|read-only aggregates| DB[(security.db)]
```

- **Audit logging:** every service writes its events by calling `POST /Reina_Hani/logs` (`shared/audit_client.py`).
- **Users:** the notification service calls `GET /Reina_Hani/internal/users/{id}` to check that a recipient exists. The users service calls `POST /Reina_Hani/notifications` for welcome, role change, status change and brute-force alerts.
- **Audit alerts:** the audit service calls `GET /Reina_Hani/internal/users?role=Security Administrator`, then `POST /Reina_Hani/notifications`, to alert every admin about each Critical log.
- **Incidents:** the incident service checks that an incident is assigned to an active Security Analyst (`GET /Reina_Hani/internal/users/{id}`), then sends an Incident Assignment notification. A Critical incident sends a Security Alert to every administrator.
- **Threats:** the threat service calls `GET /Reina_Hani/internal/users?role=Security Analyst` and sends a Threat Alert to every analyst when a High or Critical indicator is added.
- **Playbooks:** the playbook service checks the user a response step is assigned to, then notifies that user.
- **Assets:** the asset service calls `GET /Reina_Hani/internal/users/{id}` to check that the asset owner exists, on create and when the owner changes. If the users service is down it answers 503 instead of saving an unverified owner.
- **Vulnerabilities:** the vulnerability service calls `GET /Hamed_Bou_Saleh/assets/{id}` on the asset service, forwarding the caller's token, before linking a vulnerability to an asset. A missing asset returns 404, and an unreachable asset service returns 503.
- **Reports:** the report service reads the shared tables (users, assets, incidents, threats, vulnerabilities, logs) with read-only aggregate queries.

Service-to-service calls carry an `X-Service-Key` header, which is compared in constant time. `/Reina_Hani/internal/*` endpoints refuse anything else. If a service is down, the caller keeps working and writes the event to its local log file.

### Typical flow

1. An admin logs in (`POST /Reina_Hani/users/login`) and receives a JWT.
2. The admin adds an asset (`POST /Hamed_Bou_Saleh/assets`). The asset service checks the owner with the users service and logs `ASSET_CREATED`.
3. A vulnerability is found on that asset (`POST /Hamed_Bou_Saleh/vulnerabilities`). The vulnerability service checks the asset with the asset service and logs `VULNERABILITY_CREATED`.
4. An employee reports an incident on the asset (`POST /hayam-itani/incidents`). The admin assigns it to an analyst, who gets a notification, and the analyst moves it through its lifecycle.
5. The auditor reviews everything through the logs (`GET /Reina_Hani/logs`) and the reports (`GET /Hamed_Bou_Saleh/reports/summary`).

---

## 9. API reference and permissions

Every protected route uses `@require_permission(...)`, which checks the role against `shared/permissions.py` (permission → role → scope `all` or `own`). A rejected attempt returns `403 {"status":"error","message":"User does not have permission to perform this operation"}` and is stored as an `UNAUTHORIZED_ACCESS` log (Warning). A request with no, invalid or expired token returns 401 and is stored as `UNAUTHENTICATED_ACCESS`.

### Users, Audit Logging, Notifications (Reina Hani)

| API | Admin | Analyst | Employee | Auditor |
|-----|-------|---------|----------|---------|
| POST /Reina_Hani/users/register | Yes, any role | No | Yes (Regular only, also anonymous) | No |
| PUT /Reina_Hani/users/{id} | Yes (+ role, status) | No | own only | No |
| DELETE /Reina_Hani/users/{id} | Yes | No | No | No |
| GET /Reina_Hani/users | Yes | No | No | Yes |
| GET /Reina_Hani/users/{username} | Yes | No | own only | Yes |
| POST /Reina_Hani/logs | Yes | No | No | No |
| GET /Reina_Hani/logs | Yes | No | No | Yes |
| GET /Reina_Hani/logs/{id}, /logs/search | Yes | Yes | No | Yes |
| DELETE /Reina_Hani/logs/{id} | Yes | No | No | No |
| GET /Reina_Hani/logs/user/{id} | Yes | No | No | Yes |
| POST /Reina_Hani/notifications | Yes | No | No | No |
| GET /Reina_Hani/notifications/user/{id}, /{id} | Yes | own | own | Yes |
| PUT /Reina_Hani/notifications/{id}/read | Yes | own | own | No (read-only) |
| GET /Reina_Hani/notifications/search | Yes | own | No | Yes |
| DELETE /Reina_Hani/notifications/{id} | Yes | No | No | No |

### Incidents, Threat Intelligence, Playbooks (Hayam Itani)

| API | Admin | Analyst | Employee | Auditor |
|-----|-------|---------|----------|---------|
| POST /hayam-itani/incidents | Yes | No | Yes | No |
| GET /hayam-itani/incidents, /{id} | Yes | assigned only | reported only | Yes |
| PUT /hayam-itani/incidents/{id}/assign | Yes | No | No | No |
| PUT /hayam-itani/incidents/{id}/status | Yes (only admins close) | assigned only | No | No |
| POST /hayam-itani/incidents/{id}/notes | Yes | assigned only | No | No |
| POST, PUT, DELETE /hayam-itani/threats... | Yes | No | No | No |
| GET /hayam-itani/threats, /{id}, /search | Yes | Yes | No | Yes |
| POST, DELETE /hayam-itani/playbooks... | Yes | No | No | No |
| GET /hayam-itani/playbooks, /{id} | Yes | Yes | No | Yes |
| POST /hayam-itani/playbooks/{id}/actions | Yes | Yes | No | No |
| PUT /hayam-itani/actions/{id}/status | Yes | Yes | No | No |

### Assets, Vulnerabilities and Reports (Hamed Bou Saleh)

| API | Admin | Analyst | Employee | Auditor | Success | Errors |
|-----|-------|---------|----------|---------|---------|--------|
| POST /Hamed_Bou_Saleh/assets | Yes | No | No | No | 201 | 400, 401, 403, 404 owner not found, 503 |
| GET /Hamed_Bou_Saleh/assets | Yes | No | No | Yes | 200 | 401, 403 |
| GET /Hamed_Bou_Saleh/assets/{id} | Yes | Yes | No | Yes | 200 | 400, 401, 403, 404 |
| GET /Hamed_Bou_Saleh/assets/search | Yes | Yes | No | Yes | 200 | 400 unknown parameter, 401, 403 |
| PUT /Hamed_Bou_Saleh/assets/{id} | Yes | No | No | No | 200 | 400, 401, 403, 404 |
| DELETE /Hamed_Bou_Saleh/assets/{id} | Yes | No | No | No | 200 | 401, 403, 404, 409 still referenced |
| POST /Hamed_Bou_Saleh/vulnerabilities | Yes | No | No | No | 201 | 400, 401, 403, 404 asset not found, 503 |
| GET /Hamed_Bou_Saleh/vulnerabilities, /{id} | Yes | Yes | No | Yes | 200 | 400, 401, 403, 404 |
| GET /Hamed_Bou_Saleh/vulnerabilities/search | Yes | Yes | No | Yes | 200 | 400, 401, 403 |
| PUT /Hamed_Bou_Saleh/vulnerabilities/{id} | Yes | Yes | No | No | 200 | 400 invalid transition, 401, 403, 404 |
| DELETE /Hamed_Bou_Saleh/vulnerabilities/{id} | Yes | No | No | No | 200 | 401, 403, 404 |
| GET /Hamed_Bou_Saleh/reports/summary, /incidents, /assets, /threats, /vulnerabilities, /activity | Yes | No | No | Yes | 200 | 401, 403 |

**Search parameters**

- Assets: `name` (partial), `type`, `ip`, `department` (partial), `criticality`, `limit`, `offset`
- Vulnerabilities: `cve`, `severity`, `asset` (asset id), `status`, `limit`, `offset`

Filters are combined with AND, and values are case-insensitive (`?criticality=medium` matches `Medium`). An unknown parameter returns 400. No match returns 200 with an empty list.

**Example: add an asset**

```http
POST http://127.0.0.1:5002/Hamed_Bou_Saleh/assets
Authorization: Bearer <admin token>
Content-Type: application/json

{
  "asset_name": "Web Server Test",
  "asset_type": "Server",
  "ip_address": "10.0.0.5",
  "operating_system": "Ubuntu 22.04",
  "department": "IT",
  "owner_id": 1,
  "location": "Datacenter A",
  "criticality_level": "Low"
}
```

```json
201 Created
{
  "status": "success",
  "message": "Asset created successfully",
  "data": {
    "asset_id": 1,
    "asset_name": "Web Server Test",
    "asset_type": "Server",
    "ip_address": "10.0.0.5",
    "operating_system": "Ubuntu 22.04",
    "owner_id": 1,
    "department": "IT",
    "location": "Datacenter A",
    "criticality_level": "Low",
    "status": "Active",
    "created_at": "2026-10-19 18:04:25"
  }
}
```

**Example: move a vulnerability to the next status**

```http
PUT http://127.0.0.1:5007/Hamed_Bou_Saleh/vulnerabilities/1
Authorization: Bearer <analyst token>
Content-Type: application/json

{ "status": "Under Investigation" }
```

Skipping a step (for example `Open` to `Resolved`) returns `400 Invalid status transition: Open to Resolved. Next allowed status: Under Investigation`.

---

## 10. What each service does

### Users and Identity Management (Reina Hani)

- `POST /Reina_Hani/users/login` checks the username or email and the password with `bcrypt.checkpw`, then returns a JWT signed with `JWT_SECRET` (HS256). The token is valid for 60 minutes and contains the user id, username, role and a unique id (`jti`).
- Every service verifies the signature and expiry, checks the token wasn't revoked (`POST /Reina_Hani/users/logout` stores the `jti` in `revoked_tokens`), and reloads the user from the database. A deleted, suspended or re-roled user is affected immediately.
- Inactive and Suspended users can't log in (403), and their existing tokens stop working.
- Unknown usernames get the same message and the same response time as wrong passwords (a dummy bcrypt check runs), so attackers can't discover valid usernames.
- 5 consecutive failed logins produce a `BRUTE_FORCE_SUSPECTED` Critical log, a Security Alert notification to the user, and a Security Alert to every administrator.

### Asset Management (Hamed Bou Saleh)

- An asset has a name, type (`Server`, `Workstation`, `Database`, `Application`, `Network Device`, `Cloud Resource`), IP address, operating system, owner, department, location, criticality (`Low` to `Critical`) and status (`Active`, `Inactive`, `Under Maintenance`).
- IP addresses are validated with Python's `ipaddress` module (IPv4 and IPv6), so a value like `999.1.1.1` is rejected.
- The owner must be an existing user, checked through the users service.
- Only the name, owner, department, criticality and status can be updated. The type, IP, OS and location are fixed after creation.
- An asset can't be deleted while incidents or vulnerabilities still reference it (409), so no record ever points to a missing asset.
- Name and department search are partial matches, with `%` and `_` escaped so they aren't treated as wildcards.

### Incidents, Threat Intelligence and Playbooks (Hayam Itani)

- **Incident lifecycle:** Open → Under Investigation → Mitigated → Resolved → Closed, one step at a time. Skipping a step or going back returns 400 and is logged as `INVALID_STATUS_TRANSITION`. An incident needs an assigned analyst before it goes Under Investigation, and only an administrator can close it. `resolved_at` is set when it becomes Resolved, and notes can't be added to a closed incident.
- **Own records:** analysts only see and update the incidents assigned to them, and employees only see the incidents they reported.
- **Threat indicators:** the value is checked against its type (IPv4/IPv6 address, domain name, MD5/SHA-1/SHA-256 hash) and normalized to lower case. `UNIQUE (threat_type, threat_value)` prevents duplicates (409). Only the description, severity and source can be updated. Search supports type, value (partial), severity and source (partial), and `%` and `_` in search text are escaped.
- **Playbooks:** response actions are ordered by `step_number`, which is unique per playbook. A step moves Pending → In Progress → Completed, can't start while an earlier step is unfinished, and can't change once completed. Deleting a playbook deletes its actions (`ON DELETE CASCADE`).

### Security Audit Logging (Reina Hani)

- There's no update endpoint, and the `logs_are_immutable` trigger aborts any SQL `UPDATE` on the table.
- When a user is deleted, the foreign key sets `user_id` to NULL (the only change the trigger allows). `original_user_id` and `actor_username` keep the history, so `GET /Reina_Hani/logs/user/{id}` still works.
- Every log carries an HMAC signature, and responses show `"integrity": "verified"` or `"TAMPERED"`.
- Deleting a log (admin only) creates a `LOG_DELETED` log.

### Security Reports (Hamed Bou Saleh)

All reports are read-only, limited to admins and auditors, and include a `generated_at` timestamp.

| Report | Contents |
|--------|----------|
| `/reports/summary` | number of users and assets, open incidents, critical threats, open vulnerabilities |
| `/reports/incidents` | total incidents, counts by severity and by status |
| `/reports/assets` | total assets, critical assets, counts by asset type |
| `/reports/threats` | total threats, counts by severity and type, the 5 most recent indicators |
| `/reports/vulnerabilities` | total vulnerabilities, counts by severity and status, every Critical vulnerability sorted by CVSS score |
| `/reports/activity` | total audit-log entries, login attempts, failed logins, the 5 most performed actions |

Every severity and status is always listed, even when its count is 0, so the reports keep the same shape.

### Vulnerability Management (Hamed Bou Saleh)

- A vulnerability has a title, description, CVE id, CVSS score, severity, affected asset and discovery source, and always starts as `Open`.
- CVE ids must match `CVE-YYYY-NNNN` (4 or more digits at the end), and lower case input is accepted and normalized. CVSS scores must be numbers from 0.0 to 10.0 and are rounded to one decimal.
- The affected asset must exist, checked through the asset service.
- **Lifecycle:** Open → Under Investigation → In Progress → Resolved → Closed, one step at a time. `resolved_at` is filled in automatically when the status becomes Resolved, and it can only be set on Resolved or Closed vulnerabilities.
- Only the description, severity, CVSS score, status and resolution date can be updated.

### Notification and Alert Management (Reina Hani)

- Notifications have a type (Incident Assignment, Security Alert, System Notification, Threat Alert, Vulnerability Alert), a severity and a read status. Messages are encrypted in the database.
- Users see and mark only their own notifications. Admins and auditors can see everyone's.

### Automatically generated logs

`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGIN_BLOCKED`, `BRUTE_FORCE_SUSPECTED`, `LOGOUT`, `USER_CREATED`, `ROLE_ASSIGNED`, `USER_UPDATED`, `ROLE_CHANGED`, `ACCOUNT_STATUS_CHANGED`, `USER_DELETED`, `UNAUTHORIZED_ACCESS`, `UNAUTHENTICATED_ACCESS`, `NOTIFICATION_CREATED`, `NOTIFICATION_READ`, `NOTIFICATION_DELETED`, `LOG_DELETED`, `ASSET_CREATED`, `ASSET_UPDATED`, `ASSET_DELETED`, `VULNERABILITY_CREATED`, `VULNERABILITY_UPDATED`, `VULNERABILITY_DELETED`, `INCIDENT_CREATED`, `INCIDENT_ASSIGNED`, `INCIDENT_STATUS_CHANGED`, `INVALID_STATUS_TRANSITION`, `INCIDENT_NOTE_ADDED`, `THREAT_CREATED`, `THREAT_UPDATED`, `THREAT_DELETED`, `PLAYBOOK_CREATED`, `RESPONSE_ACTION_ADDED`, `RESPONSE_ACTION_UPDATED`, `PLAYBOOK_DELETED`.

---

## 11. Security measures (Lab 2)

| Lab 2 item | Implementation |
|------------|----------------|
| 1. Prevent SQL injection | Only parameterized queries (`?`) in every repository. Search filters use fixed column names. Tested with `' OR '1'='1` and `'; DROP TABLE logs; --` |
| 2. Input validation and sanitization | `shared/security.py`: type checks, `strip()`, required fields, unknown fields rejected, email/username regex, allowed-value lists, control characters and `<`/`>` rejected, empty or invalid JSON rejected, 16 KB body limit |
| 3. Encryption of sensitive data | Fernet (cryptography): user emails, audit-log descriptions and notification messages are encrypted in the database. Passwords are bcrypt-hashed (one-way, as the project requires). Keys live in `.env`, not in the code |
| 4. Database file permissions | `chmod 600` is applied to the database and backups on creation (`shared/db.py`). On Windows, also run `icacls database\security.db /inheritance:r /grant:r "%USERNAME%:F"` |
| 5. Limit DB permissions | A trigger forbids `UPDATE` on audit logs, only admins can delete through the API, and each service only writes to its own tables (the report service only reads) |
| 6. Limit input length | Every text field has a max length (name 100, title 150, description 1000 to 2000, message 2000, and so on) |
| 7. Prepared statements | Same as 1: sqlite3 parameter binding |
| 8. Backups | `python backup_db.py` (SQLite online-backup API, keeps the last 10). Automate with Windows Task Scheduler or cron |
| 9. Logging and monitoring | Audit service in the database, plus local rotating files `logs/<service>.log` |
| 10. Exception handling | Global handlers: database errors and crashes return a generic 500 message, and details only go to the log file |
| 11. HTTPS | Run `python generate_cert.py`, then set `USE_HTTPS=true` in `.env`. All services then serve HTTPS and verify each other's certificate |
| 12. Updates | Pinned versions in `requirements.txt`. Update with `pip install --upgrade -r requirements.txt` |

Extra protections:
- an email "blind index" (HMAC-SHA256) so encrypted emails can still be searched
- an HMAC integrity signature on every audit log
- security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control: no-store`)
- Flask debug mode off by default
- a password policy: 8+ characters, with an uppercase letter, a lowercase letter, a digit and a special character, and not containing the username

---

## 12. Project structure

```
EECE-435L-Final-Project/
├── shared/                     code used by all services
│   ├── config.py               settings and secrets from .env, ports, URLs and route prefixes of every service
│   ├── db.py                   SQLite connection (foreign keys ON), schema creation, chmod 600
│   ├── security.py             bcrypt, Fernet encryption, HMAC, input validation and sanitization
│   ├── auth.py                 JWT tokens, authentication, RBAC decorator, audit of violations
│   ├── permissions.py          RBAC matrix (which role can call which API, ALL or OWN scope)
│   ├── errors.py               uniform {"status": ..., "message": ...} responses
│   ├── app_factory.py          Flask app setup: error handlers, security headers, size limit, logging
│   ├── service_client.py       HTTP client for service-to-service calls (X-Service-Key)
│   ├── audit_client.py         log_event(...)  -> POST /Reina_Hani/logs
│   ├── notification_client.py  notify(...)     -> POST /Reina_Hani/notifications
│   ├── user_client.py          get_user(...)   -> GET /Reina_Hani/internal/users/{id}
│   ├── hardening.py, ratelimit.py, circuit_breaker.py   Sprint 2: /ready, rate limiting, circuit breaker (Hamed Bou Saleh)
│   └── concurrency.py, workflow_alerts.py               Sprint 2: parallel service calls, workflow alerts (Hayam Itani)
├── user_service/               Service 1 (Reina Hani)
├── asset_service/              Service 2 (Hamed Bou Saleh): app, routes, repository, models, validators
├── incident_service/           Service 3 (Hayam Itani)
├── threat_service/             Service 4 (Hayam Itani), Sprint 2: feed_client.py
├── audit_service/              Service 5 (Reina Hani), Sprint 2: indexing_benchmark.py
├── report_service/             Service 6 (Hamed Bou Saleh): app, routes, repository
├── vulnerability_service/      Service 7 (Hamed Bou Saleh): app, routes, repository, models, validators, asset_client
├── notification_service/       Service 8 (Reina Hani), Sprint 2: providers.py, deliveries.py
├── playbook_service/           Service 9 (Hayam Itani), Sprint 2: recommender.py, recommendation_rules.json
│                               Sprint 2, in every service folder: build.py, Makefile, Dockerfile, tests/
├── mock_threat_feed/           Sprint 2: mock outside threat-intelligence feed (port 5010) and its Dockerfile
├── database/                   schema.sql (all tables + immutability trigger), init_db.py, seed.py
├── postman/                    Postman collections and environment (Sprint 1 and Sprint 2)
├── tests/test_e2e.py           Sprint 1 end-to-end tests (only on a test copy of the database)
├── conftest.py                 pytest setup of Reina Hani's suites (temporary database, users and tokens per role)
├── testkit/                    pytest setup of Hayam Itani's suites (temporary database, fixtures, fakes)
├── sprint2_testkit/            pytest setup of Hamed Bou Saleh's suites
├── profiling/                  profiling scripts and before/after results
├── tools/                      Reina Hani's helpers (packaging, 500 demo, database check, demo users)
├── docs/                       API documentation, Sprint 2 notes, evidence screenshots (docs/screenshots)
├── docker-compose.yml          Sprint 2: the whole system in Docker
├── docker-compose.reina.yml    Sprint 2: Reina Hani's three services only
├── Dockerfile.base             Sprint 2: image of the db-setup job
├── .dockerignore, .env.example
├── run_all.py                  starts all 9 services
├── setup_env.py                generates .env with random secrets
├── backup_db.py, generate_cert.py
└── requirements.txt, requirements-dev.txt, .gitignore
```

---

## 13. Contributors and workflow

| Student | Services | Base path | Postman | Docs |
|---------|----------|-----------|---------|------|
| Reina Hani | 1 Users and Identity, 5 Security Audit Logging, 8 Notifications and Alerts | `/Reina_Hani` | 3 collections (80 requests) | `docs/API_DOCUMENTATION.md` |
| Hayam Itani | 3 Incident Management, 4 Threat Intelligence, 9 Playbooks and Response | `/hayam-itani` | 1 collection + environment (135 requests) | `docs/API_DOCUMENTATION_Incidents_Threats_Playbooks.md` |
| Hamed Bou Saleh | 2 Asset Management, 6 Security Reports, 7 Vulnerability Management | `/Hamed_Bou_Saleh` | 1 collection (19 requests, 58 saved examples) | Section 9 of this README |

Shared work: the `shared/` package, the database schema and the security layer were set up first and are used by all 9 services. Each student registered their own permissions in `shared/permissions.py` and their own ports and route prefix in `shared/config.py`.

**Git workflow (Sprint 1):** each student developed on their own branch (`reina-services`, `hayam-services`, `hamed-services`) and merged into `main` through pull requests. Commit messages describe the service and change, so the history shows who built what.

**Git workflow (Sprint 2):** the final Sprint 1 code stays on `main` and is marked with the tag `sprint1-final`. Sprint 2 lives on the branch `sprint2`, created from that tag. Each student worked on a personal branch (`hayam-sprint2`, `hamed-sprint2`, `reina-sprint2`) with separate commits for each step, and merged it into `sprint2` through a pull request (#2, #3 and #4) with "Create a merge commit", so every individual commit stays in the history. All test suites were run again on `sprint2` after the merges.

**For teammates adding code**

- All tables are in `database/schema.sql` (one shared database with real foreign keys).
- To log from your service: `from shared.audit_client import log_event`
- To notify (incident assignment, threat or vulnerability alerts): `from shared.notification_client import notify`
- To protect a route: add your permissions to `shared/permissions.py` and use `@require_permission(...)`.
- To put your name in your URLs: pass `url_prefix="/your-name"` to the Blueprint or to `create_app(...)`.

`.gitignore` excludes `.env`, the database, logs, backups and certificates, so secrets never reach GitHub.

---

## 14. Citations and credits

Libraries used (versions pinned in `requirements.txt`):

- [Flask](https://flask.palletsprojects.com/): web framework for all services
- [PyJWT](https://pyjwt.readthedocs.io/): JWT creation and verification
- [bcrypt](https://pypi.org/project/bcrypt/): password hashing
- [cryptography (Fernet)](https://cryptography.io/en/latest/fernet/): field encryption
- [requests](https://requests.readthedocs.io/): service-to-service HTTP calls
- [python-dotenv](https://pypi.org/project/python-dotenv/): loading secrets from `.env`
- [PyOTP](https://github.com/pyauth/pyotp): time-based one-time passwords for MFA (Sprint 2)
- Python standard library: `sqlite3`, `ipaddress`, `hmac`, `hashlib`, `logging`, `concurrent.futures`

Sprint 2 tools (the Python ones are pinned in `requirements-dev.txt`):

- [PyBuilder](https://pybuilder.io/) and [GNU make](https://www.gnu.org/software/make/manual/): build automation
- [pytest](https://docs.pytest.org/), [pytest-cov](https://pytest-cov.readthedocs.io/) and [coverage.py](https://coverage.readthedocs.io/): tests and coverage
- [cProfile](https://docs.python.org/3/library/profile.html), [line_profiler](https://github.com/pyutils/line_profiler) and [memory_profiler](https://github.com/pythonprofilers/memory_profiler): profiling
- [Docker and Docker Compose](https://docs.docker.com/): containers
- [Postman](https://learning.postman.com/docs/) and [Newman](https://github.com/postmanlabs/newman): API requests from the command line

References:

- EECE 435L Final Project specification (services, roles and required endpoints)
- EECE 435L Lab 2 secure-coding recommendations (section 11)
- [CVE identifier format](https://www.cve.org/About/Process) and [CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document) for vulnerability validation
- [SQLite online backup API](https://www.sqlite.org/backup.html) for `backup_db.py`

- EECE 435L Final Project Sprint II brief (requirements 1 to 6 and the professional enhancements)
- [RFC 9110, HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) for the status codes, and [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) for TOTP

Evidence: the Postman collections keep real responses for every case as saved examples. The Sprint 1 report contains the Postman and database screenshots for each endpoint, and the Sprint 2 report contains the screenshots and results of every Sprint 2 requirement and enhancement for each student.
