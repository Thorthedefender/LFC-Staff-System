# LFC Rebirth — Build and Scope Plan
Status: Reconciled draft for owner approval | Baseline: 0.0.0 | Transaction 000
Revision: 2026-12-22

## Authority and charter
This plan incorporates [Owner Architecture Directives](ARCHITECTURE_DIRECTIVES.md), [Rule 1 and Rule 1.1](RULE_001_OWNERSHIP.md), and [Unified Website Directive](UNIFIED_WEBSITE_DIRECTIVE.md). Those documents remain authoritative; this revision reconciles their requirements with the original numbered build scope. Transaction 000 remains active; this is planning, not implementation or release approval.

- **Rule 1:** If LFC can own it, we own it.
- **Rule 1.1:** If it has not been built, then we adapt an existing outside item UNTIL one can be built to serve its purpose by us.
- Clean-room implementation; historical artifacts are reference only. Louisiana Furry Convention, LLC is the proposed organization boundary. Support multiple conventions and editions without hardcoded event IDs.
- One unified browser-facing website, with an attendee/public side and an authenticated staff side. Three independent interconnected repositories: Thorthedefender/LFC-Reg-System, LFC-Staff-System, and LFC-Website. Reg and Staff are authoritative backend services; Website owns browser presentation. Backend authorization is mandatory on every privileged operation; hidden navigation is not a security boundary.
- Future Android, iPhone/iPad, Windows EXE and distant-future Linux distribution are separate planned API clients; additional repositories TBD. No future client or OS implementation in this scope.
- Application frameworks and payment platform shall be custom-built and LFC-owned. Languages/technologies include but are not limited to Java, HTML, Python, C, C+, C++, JavaScript, EJS, CSS and Node.js; C+ retains the owner's wording pending clarification. No mandatory single-language stack. Document component-level interoperability, build and test decisions.

## Ownership and transitional dependencies
Prefer LFC-owned implementations where feasible, lawful and safe. When necessary, adapt an existing external component until an LFC-owned replacement is operationally validated. Record the capability, existing component, license, security/update responsibility, interface, replacement criteria, migration plan and rollback path. Use audited cryptography/TLS implementations, established OS interfaces, language standard libraries and database drivers rather than inventing security primitives. PostgreSQL, REST/JSON, OpenAPI, OIDC/OAuth2, container tooling and optional Redis remain provisional implementation candidates, not mandatory third-party dependencies or settled stack decisions. No unlicensed reuse or implied ownership of external regulated infrastructure.

The LFC-owned payment platform owns checkout, orchestration, transaction ledger, refunds, reconciliation and administration in Registration. Staff consumes scoped financial APIs; Website renders the attendee checkout and authorized staff views while delegating the underlying payment operation to Registration. No mandatory Clover/Stripe integration. Use synthetic payment and settlement simulations first. Real card authorization, clearing and settlement require appropriate acquiring/network arrangements and legal/security/compliance validation. Do not store CVV or expose real card data in source, logs or fixtures. Keep live card acceptance disabled until separately approved and verified; no real funds in development.

## Deployment and network
Self-host on the existing server initially, then distribute across physical hosts as needed. Final network configuration, URL paths, hostnames, certificate management, public reachability, port assignments and session architecture remain TBD as requirements arise. Prefer direct authenticated encrypted service connections without reverse proxies or VPN dependencies where practical; do not prescribe a fixed port/topology or assume a single public IPv4 can route standard HTTPS independently to multiple backends. Website integrates backend APIs as application logic; no requirement for a shared reverse proxy or gateway. Only intended public endpoints may be exposed; keep databases, queues and management interfaces private. Verify ISP, DNS, TLS renewal, IPv6 and venue-network constraints before production. Separate service networks, firewall allowlists, TLS, least privilege, runtime secrets, encrypted backups and restore drills remain baseline requirements. All three repos are public: only synthetic fixtures and sample configurations in source, tests and CI; never production credentials, real attendee or staff information, card data or private incident records.

## Integration contract and authority
| System | Authoritative responsibility | Interfaces |
|---|---|---|
| LFC-Reg-System | Attendee identities and registration domain: tickets, orders, payment ledger, refunds, badges and check-in status. | Attendee-facing domain APIs; scoped staff registration and financial APIs; public catalog projection. |
| LFC-Staff-System | Staff identities, roles and authorization; organization, event editions, operational schedules, departments and staff operations. | Staff operations APIs; approved public event/program projections; authorized calls to Reg. |
| LFC-Website | Unified attendee/public AND staff presentation, editorial content, navigation and browser interactions. | Both sides integrate authoritative backend APIs; no duplicate registration, payment, staff or event ledger. |

Proposed shared identity federation via standards-based OIDC/OAuth2 or a compatible LFC-owned implementation; exact issuer deployment, account linking and session architecture TBD. Distinct attendee/staff privileges, staff MFA, short-lived scoped credentials, explicit event authorization and backend checks even when called via Website or native clients. Staff can operate on registered attendees only via authorized Reg APIs; no direct cross-service database access. Public projections exclude private fields. Use stable opaque IDs, UTC timestamps, explicit currency/minor units, versioned contracts (OpenAPI provisional), pagination, structured errors, idempotency keys, signed replay-protected events where needed, and contract tests. Each service publishes and versions its own contract; consumers pin compatible versions. Use bounded retries, durable outbox/inbox where needed, reconciliation and documented degraded modes. Future native clients should use secure authorization and OS credential storage; authorization code + PKCE is a provisional standards-based approach.

## Build governance
Transaction 000: reconcile owner directives and approve architecture, data ownership, threat model, preliminary stack and deployment choices as needed. Remaining decisions stay explicitly TBD until required. Transaction 001 in each repo establishes its independently runnable foundation and common contract/health conventions; foundation smoke tests are not proof of completed registration, payment or staff workflows. Each subsequent transaction delivers working code, migrations where needed, tests, docs and rollback notes; no placeholder features counted complete. Use independent semantic versions, reviewed PRs, reproducible builds, dependency pinning, CI unit/integration/contract/security checks and release artifacts. Coordinate cross-repo changes with linked PRs and backward-compatible rollout (provider before consumer); destructive migrations require backup and tested recovery. No production deployment without owner approval.

## Shared release gates
Clean checkout builds; automated tests pass; authorization and cross-event isolation tested; secrets/dependency scanning; accessibility checks; load targets agreed and measured; backup/restore verified; TLS renewal tested; outage and recovery exercised; deployment and rollback documented. Record unresolved risks, dependency decisions and actual evidence for each transaction. No live payments or real PII in development.

Proposed integration milestone after the relevant feature transactions: using synthetic fixtures on a local/LAN deployment, Staff publishes a demo event; its Website attendee side displays the approved event and creates one fake registration through Reg; the same Website staff side allows a properly authorized operator to check in that attendee through Reg. A duplicate check-in is rejected or returns an idempotent already-checked-in result; an operator authorized only for another event and an attendee attempting staff actions are denied. Verify consistent IDs and authoritative records, no direct cross-repo database access, no real payments or public deployment. This is a cross-repo test, not a new transaction or a substitute for existing transaction gates.

## Mission and scope
Own internal convention operations, event configuration and staff authorization. Expose role-scoped backend operations for leadership, directors, departments, volunteers and on-site personnel; the single Website staff side renders them. Consume Registration APIs rather than copying or editing its database; publish approved event and schedule projections to Website.

## Build sequence
| Transaction | Deliverable and acceptance |
|---|---|
| 001 | Repository scaffold, container deployment or approved transitional runtime, validated configuration, health/readiness, initial API contract and smoke tests. Identify LFC framework capabilities and any transitional dependencies. |
| 002 | Organization, convention, edition, venue, department and event lifecycle models; migrations and event isolation tests. |
| 003 | Staff identity federation, invitations, MFA enforcement, roles, scoped permissions, offboarding and audit; deny-by-default and cross-event tests through backend regardless of client. |
| 004 | Staff directory, assignments, volunteer applications/approval and shift scheduling; conflict detection and access controls. |
| 005 | Event configuration and registration policy administration through Registration API; audited changes and compatibility tests. |
| 006 | Registration desk domain operations: attendee lookup, badge/check-in, authorized adjustments and refunds through Reg; end-to-end tests with Reg and Website staff presentation once available. |
| 007 | Program scheduling, rooms, panel applications, approval and public publication; room/time conflict tests. |
| 008 | Dealer/vendor applications, allocation, approvals and payment linkage through Reg; capacity and privacy tests. |
| 009 | Incident reporting, restricted safety workflows, escalation and audit; sensitive records isolated from general staff. |
| 010 | Inventory, equipment checkout, task management, announcements and operational-dashboard APIs for Website staff presentation; permission and lifecycle tests. |
| 011 | Finance reporting and reconciliation through LFC-owned Registration payment APIs, scoped exports, approvals and audit; no duplicate financial ledger authority or direct card handling. |
| 012 | Offline venue operations, encrypted device data, queued changes and conflict resolution; outage and recovery drill. |
| 013 | Unified Website staff and public publication integration, native-client contract tests, security/load hardening and production runbooks. |

## Data and API boundaries
Organization, event edition, venue, room, staff membership, role, department, shift, program item, vendor application, incident, inventory, task, publication and audit event. Proposed contracts cover events, staff, shifts, programs, approved public events and incidents; exact paths TBD. Public projections explicitly approved and stripped of private data. Registration remains sole authority for orders, payments and admission records. Incident and personnel access must be separately scoped and audited. Actor and event authorization must be enforced by the authoritative backend independently of the Website's session and navigation.

## Exclusions and decisions
No separate public staff website, payroll engine, medical record system, direct payment card handling, native clients or OS. Decide department hierarchy, approval chains, incident retention, emergency escalation, volunteer/minor policy and finance permissions before implementation.
