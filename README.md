# LFC-Staff-System

LFC-owned internal convention authority for Louisiana Furry Convention, LLC. This repository owns organization, convention, staff authorization and operations; Registration owns transactions/badges/admission, Website is the one unified public/attendee and staff presentation. No separate staff website or direct registration database access.

**Development 0.1.0-dev.8 — Staff 007: program scheduling and published public API.** Foundation 0.1.0-dev.88 pinned to commit `b74d6af2f4ac6a5ff63da4d4f31559f3cb74e9c8`. Actual local health/readiness API, validated configuration and Foundation lifecycle/contract/data integration, plus Staff-owned organizations, conventions, venues, editions and departments with checksummed migrations, event-scoped queries and lifecycle. Staff-owned identity binding/membership and role grants, two-person invitation approval, one-time federated MFA acceptance, event scope, offboarding and transactional audit; scoped staff directory, bounded shifts, capacity/conflict checked assignments and one-step volunteer scheduling approval without new role granting. Protected backend operations use fresh verified proofs; actual issuer and secure public transport remain deployment gates. No external listener, real accounts or official release.

- [Build and scope plan](docs/BUILD_SCOPE_PLAN.md)
- [001 evidence](docs/transactions/001-SCAFFOLD.md)
- [002 evidence](docs/transactions/002-ORGANIZATION_EVENT_MODELS.md)
- [003 evidence](docs/transactions/003-STAFF_IDENTITY_AUTHORITY.md)
- [004 evidence](docs/transactions/004-DIRECTORY_VOLUNTEERS_SHIFTS.md)
- [005.01 event provider evidence](docs/transactions/005.01-EVENT_REFERENCE_PROVIDER.md)
- [005.02 Reg policy integration evidence](docs/transactions/005.02-REGISTRATION_POLICY_ADMIN.md)
- [006 desk integration evidence](docs/transactions/006-REGISTRATION_DESK.md)
- [007 program evidence](docs/transactions/007-PROGRAM_SCHEDULING.md)
- [Public program contract](src/staff_system/program/public-program-v1.json)
- [Reg staff desk pin](src/staff_system/integration/reg-desk-pin.json)
- [Reg policy provider pin](src/staff_system/integration/reg-provider-pin.json)
- [Event reference API contract](src/staff_system/integration/event-reference-v1.json)
- [Pinned Foundation candidate](src/staff_system/foundation-pin.json)
- [Initial health API contract](src/staff_system/health-contract.json)

## Local build/test/run

Use Python 3.12 compatible runtime. First prepare the **exact** Foundation test candidate from its pinned clean Git checkout following Foundation README (`scripts/release.py candidate`, explicit temporary test key; no publication). Keep artifact directory outside this checkout. Both pinned upstream artifacts are independently verified before the Python package is imported, no automatic download or upgrade. Native/platform/production acceptance separate.

```sh
PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json --port 8080 serve
python tests/smoke.py /path/to/candidate
python scripts/build.py
python dist/lfc-staff-system-0.1.0-dev.8.pyz --foundation-candidate /path/to/candidate doctor
```

Local listener binds literal 127.0.0.1 only, accepts no credentials; `/healthz` and `/readyz` return bounded JSON. No write routes; unknown routes rejected. Stop with Ctrl-C. The zipapp is independent source, no bundled Python runtime/Foundation, verified upstream bytes staged only in a temporary private directory. The test uses actual HTTP, ephemeral port, source/packaged runs, deterministic build and tamper/config denial. No container/production networking. Python standard-library transitional local runtime selected under Rules 1/1.1; no external app framework. No GitHub Actions workflow configured or run.

For a **new isolated test store**, use `PYTHONPATH=src python -m staff_system --foundation-candidate /path/to/candidate --config config/example.json --store-root /path/to/private/scratch migrate` (explicit additive migrations only). Run `doctor` or `serve` with the same store root to require domain readiness; opening without store checks scaffold readiness only. Missing/invalid schema fails closed, service startup does not auto-migrate. `python tests/domain.py /path/to/candidate` exercises actual database constraints, event/org isolation, public projection, state transitions/revision conflicts, migration integrity and upgrade. Run `python tests/identity.py /path/to/candidate` for actual persisted test-profile invitation/approval/accept, offboarding, scope checks, publication authorization/audit and real loopback TLS introspection (requires nonbundled OpenSSL command for temporary test cert). The backend authority uses Foundation trusted proof validation and persisted role grants, never client role assertions; test bootstrap is not exposed to HTTP and never a production account issuer. The existing cleartext loopback diagnostic listener still accepts no credentials. Real issuer setup, owner-approved role/invitation expiration policy and protected TLS API deployment remain open. Run `python tests/operations.py /path/to/candidate` for scoped directory, shift creation, event/department relationships, volunteer shift request/review and idempotent result, assignment overlap/capacity including concurrent race, self/permission and cross-event denial, and offboarding. Volunteer role grants only shift-read after approved Staff invitation; public unauthenticated applicants and minor/retention policy remain pending. Scheduling approval does not grant roles. Run `python tests/reference.py /path/to/candidate` for actual local TLS authoritative event reference API using explicit scoped service identity/evidence, no direct consumer store access, closed revision projection and denied wrong scope/untrusted cert. Listener is explicit test-only service adapter, not yet production CLI or a real deployed issuer. Run `python tests/reg_policy.py /path/to/foundation-candidate /path/to/pinned-reg-dev.5.pyz` for actual bidirectional Staff/Reg local TLS reference + registration policy integration. Staff event privilege, separate verified Reg proof for same actor, Reg owning policy action grant; exact policy request digest/receipt and unknown/retry audit retained in Staff only. No duplicate catalog DB, role, or payment data. Only immutable initial policy creation; future order allocation and retirement policy remain separate. Run `python tests/desk.py /path/to/foundation-candidate /path/to/pinned-reg-dev.10.pyz` for actual Staff role plus separate audience proof, verified Reg TLS lookup, corrections, badge reissue/online check-in, refunds and finance, own receipt/digest audit without private response persistence. Website presentation and full end-to-end user acceptance remain later. Run `python tests/program.py /path/to/candidate` for scoped rooms, approved panel application, same-room and presenter conflict, revisioned publish/cancel, actual TLS public projection hiding drafts, unapproved event and private metadata. Public unauthenticated applicant intake and actual UI remain later. Next 008 dealer/vendor applications and allocation/payment linkage. Final product acceptance stays with Thor.
