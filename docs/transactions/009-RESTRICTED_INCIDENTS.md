# Staff Transaction 009 — Restricted incidents

Engineering increment (test profile only). Staff owns records and their restricted workflow; Registration, Website and native clients do not own incident data. Foundation dev.18 remains the exact verified pin.

## Implemented
- Additive migration 9 stores scoped incident metadata, encrypted narrative, immutable transition history and a bounded restricted queue. All active scoped staff may report; neither reporting nor ordinary/admin membership grants read authority.
- Real two-person invitation for the Foundation safety-handler role grants the scoped read/manage actions only. Fresh identity and current grant checks precede each restricted query/mutation; successful reads and mutations have transactional provider audit entries. Submission is recorded in restricted history, not misrepresented as a privileged manage action.
- Narrative AES-256-GCM uses the audited Foundation envelope adapter and a caller-supplied event-specific secret. Associated data binds schema, event, incident, reporting actor, severity, and creation time. No narrative in database plaintext, audit, public projection, or error text. Missing/invalid keys and authenticity failures fail closed. Metadata and history remain protected by provider-local store permissions; whole-database/backups encryption and OS secret custody are still deployment requirements.
- Revisioned reported → triaged → escalated → resolved workflow. Routine reports may resolve after triage; urgent/critical fixtures require escalation first. Escalation is an internal queue state, not an emergency notification or approved emergency protocol. No live external communications, production listener, or real incident input.

## Evidence and gates
Run `python tests/incidents.py /path/to/foundation-candidate`; verifies actual role invitation, scope, report-only volunteers, admin denial, escalation, stale revision, signed proof/offboarding, read and committed-action audit, encrypted storage, wrong key and altered ciphertext. Existing domain migration/upgrade, vendor, program, operations, identity, Staff/Reg TLS and packaged smoke suites remain required. Use only synthetic test records and ephemeral independent per-event keys.
Owner needs to approve actual incident classification, visibility, emergency workflow, retention, evidence handling, key rotation/backup/restore and deployment before any operational use. Restricted HTTPS/Website session adapter remains a separate integration gate.

## Rollback
No destructive migration. Back up isolated prior store before migration; restore verified migration-8 snapshot and prior dev.9 artifact together if rollback required. Never use test fixtures or keys in production.
