# LFC Rebirth — Build and Scope Plan
Status: Draft for owner approval | Baseline: 0.0.0 | Transaction 000
Date: 2026-12-21

## Charter and shared constraints
Clean-room implementation; historical artifacts are reference only. Louisiana Furry Convention, LLC is the proposed organization boundary; support multiple conventions and editions without hardcoded event IDs. Three independent repositories: Thorthedefender/LFC-Reg-System, LFC-Staff-System, LFC-Website. Future Android, iPhone/iPad, Windows EXE and distant-future Linux distribution are API clients; additional repositories TBD. No future client implementation in this scope.
Self-host on existing server initially, then distribute across physical hosts. Prefer direct TLS endpoints without reverse proxies or VPN dependency. With one public IPv4 use distinct HTTPS ports if reachable; standard 443 per service requires separate routable addresses or a routing intermediary. Confirm ISP, DNS, certificate issuance/renewal, IPv6 and venue network constraints before production. Never expose databases, queues or admin management ports. Separate private service networks, firewall allowlists, TLS, least privilege, encrypted backups and restore drills. Do not assume public IPv6 alone provides universal client reachability.
All repositories are public: no credentials, real attendee records, production configuration or private incident data in source, fixtures, logs or CI. Use synthetic fixtures and runtime secrets. External payment processor handles card data; no PAN/CVV storage. 
## Integration contract
Proposed ownership: Registration owns attendee identities, tickets, orders, payments and badge/check-in records; Staff owns staff identities/roles, events/editions, operational schedules and departments; Website owns editorial content and public presentation. Shared identity federation via standards-based OIDC/OAuth2 (issuer deployment and account-linking design TBD); distinct staff and attendee privileges, staff MFA, short-lived scoped tokens, service credentials and explicit event authorization. No direct cross-service database access. Stable opaque IDs, UTC timestamps, explicit currency/minor units, versioned OpenAPI contracts, pagination, structured errors, idempotency keys, signed replay-protected webhooks and contract tests. Each service publishes its own contract; consumers pin compatible versions. Public projections must exclude private fields. Use retries with bounded backoff, durable outbox/inbox where needed, reconciliation and documented degraded modes. No shared gateway required. Native clients use authorization code + PKCE and secure OS credential storage.
## Build governance
Transaction 000: approve architecture, ownership, threat model, stack and deployment choices across all three repositories. Proposed stack: PostgreSQL, containerized services, REST/JSON, OpenAPI, optional Redis only when justified; languages/frameworks TBD. Each subsequent transaction must deliver working code, migrations where needed, tests, docs and rollback notes; no placeholder features counted as complete. Use independent semantic versions, reviewed PRs, reproducible builds, dependency pinning, CI unit/integration/contract/security checks and release artifacts. No production deployment without owner approval. Cross-repo changes use linked PRs and backwards-compatible rollout order (provider before consumer); destructive migrations require backup and tested recovery.
## Shared release gates
Clean checkout builds; automated tests pass; authorization and cross-event isolation tested; secrets/dependency scanning; accessibility checks; load targets agreed and measured; backup/restore verified; TLS renewal tested; outage and recovery exercised; deployment and rollback documented. Record unresolved risks and evidence in each transaction. No live payments or real PII in development.

## Mission and scope
Own internal convention operations, event configuration and staff authorization. Provide role-scoped tools for leadership, directors, departments, volunteers and on-site personnel. Consume Registration APIs rather than copying or editing its database; publish approved event and schedule projections to Website.
## Build sequence
| Transaction | Deliverable and acceptance |
|---|---|
| 001 | Repository scaffold, container deployment, validated configuration, health/readiness and smoke tests. |
| 002 | Organization, convention, edition, venue, department and event lifecycle models; migrations and event isolation tests. |
| 003 | Staff identity federation, invitations, MFA enforcement, roles, scoped permissions, offboarding and audit; deny-by-default tests. |
| 004 | Staff directory, assignments, volunteer applications/approval and shift scheduling; conflict detection and access controls. |
| 005 | Event configuration and registration policy administration through Registration API; audited changes and compatibility tests. |
| 006 | Registration desk tools: attendee lookup, badge/check-in operations, authorized adjustments and refunds; end-to-end tests with Registration. |
| 007 | Program scheduling, rooms, panel applications, approval and public publication; room/time conflict tests. |
| 008 | Dealer/vendor applications, allocation, approvals and payment linkage; capacity and privacy tests. |
| 009 | Incident reporting, restricted safety workflows, escalation and audit; sensitive records isolated from general staff. |
| 010 | Inventory, equipment checkout, task management, announcements and operational dashboard; permission and lifecycle tests. |
| 011 | Finance reporting and reconciliation against Registration, scoped exports, approvals and audit; no duplicate financial ledger authority. |
| 012 | Offline venue operations, encrypted device data, queued changes and conflict resolution; outage and recovery drill. |
| 013 | Website publication integration, native-client contract tests, security/load hardening and production runbooks. |
## Data and API boundaries
Organization, event edition, venue, room, staff membership, role, department, shift, program item, vendor application, incident, inventory, task, publication and audit event. Proposed endpoints /v1/events, /v1/staff, /v1/shifts, /v1/program, /v1/public/events, /v1/incidents. Public projections explicitly approved and stripped of private data. Registration remains authority for orders, payments and admission records. Incident and personnel access must be separately scoped and audited.
## Exclusions and decisions
No payroll engine, medical record system, direct payment card handling, native clients or OS. Decide department hierarchy, approval chains, incident retention, emergency escalation, volunteer/minor policy and finance permissions before implementation.
