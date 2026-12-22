# LFC-Staff-System

LFC-owned internal convention authority for Louisiana Furry Convention, LLC. This repository owns organization, convention, staff authorization and operations; Registration owns transactions/badges/admission, Website is the one unified public/attendee and staff presentation. No separate staff website or direct registration database access.

**Development 0.1.0-dev.2 — Staff 002: organization/event lifecycle and scoped local store.** Foundation 0.1.0-dev.28 pinned to commit `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8`. Actual local health/readiness API, validated configuration and Foundation lifecycle/contract/data integration, plus Staff-owned organizations, conventions, venues, editions and departments with checksummed migrations, event-scoped queries and lifecycle. Mutations are trusted internal test-only code; no real staff identity, protected routes, external listener, production deployment or official release.

- [Build and scope plan](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [002 evidence](docs/transactions/002-ORGANIZATION_EVENT_MODELS.md)
- [Pinned Foundation candidate](src/staff_system/foundation-pin.json)
- [Initial health API contract](src/staff_system/health-contract.json)

## Local build/test/run

Use Python 3.12 compatible runtime. First prepare the **exact** Foundation test candidate from its pinned clean Git checkout following Foundation README (`scripts/release.py candidate`, explicit temporary test key; no publication). Keep artifact directory outside this checkout. Both pinned upstream artifacts are independently verified before the Python package is imported, no automatic download or upgrade. Native/platform/production acceptance separate.

```sh
PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json --port 8080 serve
python tests/smoke.py /path/to/candidate
python scripts/build.py
python dist/lfc-staff-system-0.1.0-dev.2.pyz --foundation-candidate /path/to/candidate doctor
```

Local listener binds literal 127.0.0.1 only, accepts no credentials; `/healthz` and `/readyz` return bounded JSON. No write routes; unknown routes rejected. Stop with Ctrl-C. The zipapp is independent source, no bundled Python runtime/Foundation, verified upstream bytes staged only in a temporary private directory. The test uses actual HTTP, ephemeral port, source/packaged runs, deterministic build and tamper/config denial. No container/production networking. Python standard-library transitional local runtime selected under Rules 1/1.1; no external app framework. No GitHub Actions workflow configured or run.

For a **new isolated test store**, use `PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json --store-root /path/to/private/scratch migrate` (explicit additive migrations only). Run `doctor` or `serve` with the same store root to require domain readiness; opening without store checks scaffold readiness only. Missing/invalid schema fails closed, service startup does not auto-migrate. `python tests/domain.py /path/to/candidate` exercises actual database constraints, event/org isolation, public projection, state transitions/revision conflicts, migration integrity and upgrade. No protected mutation API until Staff 003 authorization. Next 003 Staff identity federation, invitations, MFA/scoped authorization and audit. Final product acceptance stays with Thor.
