"""Staff-owned additive schema; composite foreign keys enforce organization/event isolation."""
import re
from lfc_foundation.diagnostic import SqliteAudit
from lfc_foundation.data import LocalStore, Migration, MigrationRunner
from .model import DomainError

MIGRATIONS = (
    Migration(1, "Organization and convention hierarchy", (
        "CREATE TABLE organizations(id TEXT PRIMARY KEY, name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100))",
        "CREATE TABLE conventions(id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100), UNIQUE(org_id,id), UNIQUE(org_id,name))",
        "CREATE TABLE venues(id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100), UNIQUE(org_id,id), UNIQUE(org_id,name))",
    )),
    Migration(2, "Edition lifecycle and scoped departments", (
        "CREATE TABLE editions(id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), convention_id TEXT NOT NULL, venue_id TEXT NOT NULL, name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100), starts_at TEXT NOT NULL, ends_at TEXT NOT NULL CHECK(ends_at>starts_at), state TEXT NOT NULL CHECK(state IN ('draft','published','closed','cancelled')), revision INTEGER NOT NULL CHECK(revision>=0), UNIQUE(org_id,id), FOREIGN KEY(org_id,convention_id) REFERENCES conventions(org_id,id), FOREIGN KEY(org_id,venue_id) REFERENCES venues(org_id,id))",
        "CREATE TABLE departments(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100), UNIQUE(org_id,edition_id,name), FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE INDEX editions_scope ON editions(org_id,state)",
        "CREATE INDEX departments_scope ON departments(org_id,edition_id)",
    )),
    Migration(3, "Staff identities, memberships, scoped grants and invitations", (
        "CREATE TABLE staff_identities(actor_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)), UNIQUE(issuer,subject))",
        "CREATE TABLE staff_memberships(id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id), org_id TEXT NOT NULL, edition_id TEXT NOT NULL, role TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','active','offboarded')), UNIQUE(actor_id,org_id,edition_id), FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE staff_grants(membership_id TEXT NOT NULL REFERENCES staff_memberships(id), action TEXT NOT NULL, effect TEXT NOT NULL CHECK(effect IN ('allow','deny')), expires_at INTEGER NOT NULL CHECK(expires_at>=0), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), PRIMARY KEY(membership_id,action,effect))",
        "CREATE TABLE staff_invites(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, requester_id TEXT NOT NULL REFERENCES staff_identities(actor_id), subject TEXT NOT NULL, actor_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','approved','issued','accepted')), approver_id TEXT REFERENCES staff_identities(actor_id), approval_id TEXT UNIQUE, secret_hash TEXT UNIQUE, FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE staff_identity_events(id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('requested','approved','issued','accepted')), actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id), org_id TEXT NOT NULL, edition_id TEXT NOT NULL, invite_id TEXT NOT NULL REFERENCES staff_invites(id), timestamp INTEGER NOT NULL, FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE INDEX staff_memberships_scope ON staff_memberships(org_id,edition_id,actor_id)",
    )),
    Migration(4, "Scoped shifts, assignments and volunteer applications", (
        "CREATE UNIQUE INDEX departments_scope_id ON departments(org_id,edition_id,id)",
        "CREATE UNIQUE INDEX memberships_scope_id ON staff_memberships(org_id,edition_id,id)",
        "CREATE TABLE staff_shifts(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, department_id TEXT NOT NULL, name TEXT NOT NULL, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL CHECK(ends_at>starts_at), capacity INTEGER NOT NULL CHECK(capacity BETWEEN 1 AND 100), UNIQUE(org_id,edition_id,id), FOREIGN KEY(org_id,edition_id,department_id) REFERENCES departments(org_id,edition_id,id))",
        "CREATE TABLE staff_shift_assignments(shift_id TEXT NOT NULL, membership_id TEXT NOT NULL, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, PRIMARY KEY(shift_id,membership_id), FOREIGN KEY(org_id,edition_id,shift_id) REFERENCES staff_shifts(org_id,edition_id,id), FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE TABLE staff_volunteer_requests(id TEXT PRIMARY KEY, shift_id TEXT NOT NULL, membership_id TEXT NOT NULL, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected')), reviewer TEXT REFERENCES staff_identities(actor_id), UNIQUE(shift_id,membership_id), FOREIGN KEY(org_id,edition_id,shift_id) REFERENCES staff_shifts(org_id,edition_id,id), FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE TABLE staff_shift_events(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id), shift_id TEXT NOT NULL, request_id TEXT REFERENCES staff_volunteer_requests(id), kind TEXT NOT NULL CHECK(kind IN ('requested','approved','rejected')), timestamp INTEGER NOT NULL, FOREIGN KEY(org_id,edition_id,shift_id) REFERENCES staff_shifts(org_id,edition_id,id))",
        "CREATE INDEX shifts_scope_time ON staff_shifts(org_id,edition_id,starts_at)",
    )),
    Migration(5, "Registration policy administration receipts", (
        "CREATE TABLE staff_reg_policy_receipts(resource_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, edition_id TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id), kind TEXT NOT NULL CHECK(kind IN ('pools','tiers','discounts')), request_sha256 TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','confirmed','rejected','unknown')), updated_at INTEGER NOT NULL, FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE staff_reg_policy_events(id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES staff_reg_policy_receipts(resource_id), state TEXT NOT NULL CHECK(state IN ('pending','confirmed','rejected','unknown')), occurred_at INTEGER NOT NULL)",
        "CREATE INDEX staff_reg_receipts_scope ON staff_reg_policy_receipts(org_id,edition_id,state)",
    )),
    Migration(6, "Staff desk consumer receipt and audit evidence", (
        "CREATE TABLE staff_desk_receipts(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),action TEXT NOT NULL,resource_id TEXT NOT NULL,request_sha256 TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','responded','rejected','unknown')),updated_at INTEGER NOT NULL,FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE staff_desk_events(id TEXT PRIMARY KEY,receipt_id TEXT NOT NULL REFERENCES staff_desk_receipts(id),state TEXT NOT NULL,occurred_at INTEGER NOT NULL)",
        "CREATE INDEX staff_desk_scope ON staff_desk_receipts(org_id,edition_id,state)",
    )),
    Migration(7, "Program rooms panel applications and schedule", (
        "CREATE TABLE program_rooms(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,name TEXT NOT NULL,capacity INTEGER NOT NULL CHECK(capacity>0),UNIQUE(org_id,edition_id,id),UNIQUE(org_id,edition_id,name),FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE panel_applications(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,applicant TEXT NOT NULL REFERENCES staff_identities(actor_id),title TEXT NOT NULL,summary TEXT NOT NULL,minutes INTEGER NOT NULL CHECK(minutes BETWEEN 15 AND 180),state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected')),reviewer TEXT REFERENCES staff_identities(actor_id),UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE program_items(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,application_id TEXT UNIQUE NOT NULL,room_id TEXT NOT NULL,starts_at TEXT NOT NULL,ends_at TEXT NOT NULL CHECK(ends_at>starts_at),state TEXT NOT NULL CHECK(state IN ('scheduled','published','cancelled')),revision INTEGER NOT NULL,FOREIGN KEY(org_id,edition_id,application_id) REFERENCES panel_applications(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,room_id) REFERENCES program_rooms(org_id,edition_id,id))",
        "CREATE INDEX program_room_time ON program_items(room_id,starts_at,ends_at)",
    )),
    Migration(8, "Vendor applications booth capacity and external Reg order references", (
        "CREATE TABLE vendor_pools(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,name TEXT NOT NULL,capacity INTEGER NOT NULL CHECK(capacity>0),fee_minor INTEGER NOT NULL CHECK(fee_minor>=0),UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE vendor_applications(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,pool_id TEXT NOT NULL,applicant TEXT NOT NULL REFERENCES staff_identities(actor_id),name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('dealer','artist')),booths INTEGER NOT NULL CHECK(booths>0),state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected')),reviewer TEXT REFERENCES staff_identities(actor_id),UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,pool_id) REFERENCES vendor_pools(org_id,edition_id,id))",
        "CREATE TABLE vendor_allocations(application_id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,pool_id TEXT NOT NULL,booths INTEGER NOT NULL,fee_minor INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('allocated','published','cancelled')),reg_attendee_id TEXT,reg_order_id TEXT UNIQUE,FOREIGN KEY(org_id,edition_id,application_id) REFERENCES vendor_applications(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,pool_id) REFERENCES vendor_pools(org_id,edition_id,id))",
        "CREATE INDEX vendor_capacity ON vendor_allocations(pool_id,state)",
    )),
    Migration(9, "Restricted encrypted incident narratives and history", (
        "CREATE TABLE staff_incidents(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,reporter TEXT NOT NULL REFERENCES staff_identities(actor_id),severity TEXT NOT NULL CHECK(severity IN ('routine','urgent','critical')),created_at INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('reported','triaged','escalated','resolved')),revision INTEGER NOT NULL CHECK(revision>=0),narrative BLOB NOT NULL,UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE TABLE staff_incident_history(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,incident_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),state TEXT NOT NULL CHECK(state IN ('reported','triaged','escalated','resolved')),revision INTEGER NOT NULL,occurred_at INTEGER NOT NULL,UNIQUE(incident_id,revision),FOREIGN KEY(org_id,edition_id,incident_id) REFERENCES staff_incidents(org_id,edition_id,id))",
        "CREATE INDEX staff_incidents_queue ON staff_incidents(org_id,edition_id,state,created_at)",
    )),
    Migration(10, "Inventory, equipment checkout, workboard and announcements", (
        "CREATE TABLE logistics_items(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,department_id TEXT NOT NULL,name TEXT NOT NULL,total INTEGER NOT NULL CHECK(total>0),UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,department_id) REFERENCES departments(org_id,edition_id,id))",
        "CREATE TABLE logistics_loans(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,item_id TEXT NOT NULL,membership_id TEXT NOT NULL,quantity INTEGER NOT NULL CHECK(quantity>0),state TEXT NOT NULL CHECK(state IN ('checked-out','returned')),checked_at INTEGER NOT NULL,returned_at INTEGER,FOREIGN KEY(org_id,edition_id,item_id) REFERENCES logistics_items(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE TABLE logistics_tasks(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,department_id TEXT NOT NULL,assignee_id TEXT NOT NULL,title TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('assigned','in-progress','completed','cancelled')),revision INTEGER NOT NULL CHECK(revision>=0),UNIQUE(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,department_id) REFERENCES departments(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,assignee_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE TABLE logistics_task_history(task_id TEXT NOT NULL,revision INTEGER NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),state TEXT NOT NULL,occurred_at INTEGER NOT NULL,PRIMARY KEY(task_id,revision),FOREIGN KEY(org_id,edition_id,task_id) REFERENCES logistics_tasks(org_id,edition_id,id))",
        "CREATE TABLE logistics_announcements(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,author TEXT NOT NULL REFERENCES staff_identities(actor_id),state TEXT NOT NULL CHECK(state IN ('published','retracted')),occurred_at INTEGER NOT NULL,FOREIGN KEY(org_id,edition_id) REFERENCES editions(org_id,id))",
        "CREATE INDEX logistics_loans_item ON logistics_loans(item_id,state)",
        "CREATE INDEX logistics_tasks_scope ON logistics_tasks(org_id,edition_id,assignee_id)",
        "CREATE INDEX logistics_announcements_scope ON logistics_announcements(org_id,edition_id,state)",
    )),
    Migration(11, "Vendor verified payment review receipts", (
        "CREATE TABLE vendor_settlement_checks(id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,application_id TEXT NOT NULL,order_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),state TEXT NOT NULL CHECK(state IN ('eligible-review','denied','unknown')),proof_sha256 TEXT,as_of TEXT,checked_at INTEGER NOT NULL,FOREIGN KEY(org_id,edition_id,application_id) REFERENCES vendor_applications(org_id,edition_id,id),FOREIGN KEY(id) REFERENCES staff_desk_receipts(id))",
        "CREATE INDEX vendor_settlement_scope ON vendor_settlement_checks(org_id,edition_id,application_id,checked_at)",
    )),
    Migration(12, "Scoped HR personnel labels", (
        "CREATE TABLE staff_personnel_labels(membership_id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 100),revision INTEGER NOT NULL CHECK(revision>0),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
    )),
    Migration(13, "Scoped named invitation labels", (
        "CREATE TABLE staff_invite_labels(invite_id TEXT PRIMARY KEY REFERENCES staff_invites(id),display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 100))",
    )),
    Migration(14, "Scoped assigned shift attendance", (
        "CREATE TABLE staff_shift_attendance(shift_id TEXT NOT NULL,membership_id TEXT NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('present','checked-out','no-show')),revision INTEGER NOT NULL CHECK(revision>0),updated_at INTEGER NOT NULL CHECK(updated_at>=0),updated_by TEXT NOT NULL REFERENCES staff_identities(actor_id),PRIMARY KEY(shift_id,membership_id),FOREIGN KEY(shift_id,membership_id) REFERENCES staff_shift_assignments(shift_id,membership_id),FOREIGN KEY(org_id,edition_id,shift_id) REFERENCES staff_shifts(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE TABLE staff_shift_attendance_events(id TEXT PRIMARY KEY,shift_id TEXT NOT NULL,membership_id TEXT NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),revision INTEGER NOT NULL CHECK(revision>0),from_state TEXT NOT NULL CHECK(from_state IN ('scheduled','present')),to_state TEXT NOT NULL CHECK(to_state IN ('present','checked-out','no-show')),timestamp INTEGER NOT NULL CHECK(timestamp>=0),UNIQUE(shift_id,membership_id,revision),FOREIGN KEY(shift_id,membership_id) REFERENCES staff_shift_assignments(shift_id,membership_id),FOREIGN KEY(org_id,edition_id,shift_id) REFERENCES staff_shifts(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
    )),
    Migration(15, "Scoped primary operational department affiliation", (
        "CREATE TABLE staff_department_affiliations(membership_id TEXT PRIMARY KEY,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,department_id TEXT,revision INTEGER NOT NULL CHECK(revision>0),updated_at INTEGER NOT NULL CHECK(updated_at>=0),updated_by TEXT NOT NULL REFERENCES staff_identities(actor_id),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,department_id) REFERENCES departments(org_id,edition_id,id))",
        "CREATE TABLE staff_department_affiliation_events(id TEXT PRIMARY KEY,membership_id TEXT NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES staff_identities(actor_id),revision INTEGER NOT NULL CHECK(revision>0),before_department_id TEXT,after_department_id TEXT,timestamp INTEGER NOT NULL CHECK(timestamp>=0),UNIQUE(membership_id,revision),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,before_department_id) REFERENCES departments(org_id,edition_id,id),FOREIGN KEY(org_id,edition_id,after_department_id) REFERENCES departments(org_id,edition_id,id))",
    )),
    Migration(16, "Reviewed restricted existing staff role changes", (
        "CREATE TABLE staff_role_change_requests(id TEXT PRIMARY KEY,membership_id TEXT NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,requester_id TEXT NOT NULL REFERENCES staff_identities(actor_id),approver_id TEXT REFERENCES staff_identities(actor_id),approval_id TEXT UNIQUE,from_role TEXT NOT NULL,to_role TEXT NOT NULL,target_sha256 TEXT NOT NULL,requester_sha256 TEXT NOT NULL,approver_sha256 TEXT,grant_expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,approved_at INTEGER,state TEXT NOT NULL CHECK(state IN ('pending','approved','consumed','expired')),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
        "CREATE INDEX staff_role_requests_scope ON staff_role_change_requests(org_id,edition_id,membership_id,state)",
        "CREATE TABLE staff_role_change_events(request_id TEXT PRIMARY KEY REFERENCES staff_role_change_requests(id),membership_id TEXT NOT NULL,org_id TEXT NOT NULL,edition_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),from_role TEXT NOT NULL,to_role TEXT NOT NULL,grant_expires_at INTEGER NOT NULL,timestamp INTEGER NOT NULL CHECK(timestamp>=0),UNIQUE(membership_id,revision),FOREIGN KEY(org_id,edition_id,membership_id) REFERENCES staff_memberships(org_id,edition_id,id))",
    )),
    Migration(17, "Private synthetic Staff password and MFA credentials", (
        "CREATE TABLE staff_local_credentials(actor_id TEXT PRIMARY KEY REFERENCES staff_identities(actor_id),invite_id TEXT NOT NULL UNIQUE REFERENCES staff_invites(id),handle TEXT NOT NULL UNIQUE,scheme TEXT NOT NULL,salt BLOB NOT NULL CHECK(length(salt)=16),verifier BLOB NOT NULL CHECK(length(verifier)=32),mfa_cipher BLOB NOT NULL CHECK(length(mfa_cipher)=60),failures INTEGER NOT NULL CHECK(failures BETWEEN 0 AND 5),locked_until INTEGER NOT NULL CHECK(locked_until>=0),last_step INTEGER NOT NULL CHECK(last_step>=0),last_clock INTEGER NOT NULL CHECK(last_clock>=0))",
        "CREATE TABLE staff_local_access(digest TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES staff_local_credentials(actor_id),client TEXT NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),scopes TEXT NOT NULL,revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))",
        "CREATE INDEX staff_local_access_actor ON staff_local_access(actor_id,client,expires_at)",
        "CREATE TABLE staff_local_budget(id INTEGER PRIMARY KEY CHECK(id=1),started_at INTEGER NOT NULL,attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 20))",
        "CREATE TABLE staff_local_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES staff_local_credentials(actor_id),kind TEXT NOT NULL CHECK(kind IN ('enrolled','login','logout')),timestamp INTEGER NOT NULL CHECK(timestamp>=0))",
    )),
    Migration(18, "Private Staff password rotation audit", (
        "CREATE TABLE staff_local_password_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES staff_local_credentials(actor_id),timestamp INTEGER NOT NULL CHECK(timestamp>=0),kind TEXT NOT NULL CHECK(kind='password-changed'))",
    )),
    Migration(19, "Private Staff one-use recovery with retained MFA", (
        "CREATE TABLE staff_local_recovery_codes(actor_id TEXT PRIMARY KEY REFERENCES staff_local_credentials(actor_id),client TEXT NOT NULL,digest TEXT NOT NULL UNIQUE CHECK(length(digest)=64),issued_at INTEGER NOT NULL CHECK(issued_at>=0),expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),consumed INTEGER NOT NULL CHECK(consumed IN (0,1)))",
        "CREATE TABLE staff_local_recovery_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES staff_local_credentials(actor_id),client TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('issued','recovered')),timestamp INTEGER NOT NULL CHECK(timestamp>=0))",
    )),
)


def _require_store(store):
    if type(store) is not LocalStore or store.config.owner != "LFC-Staff-System" or store.config.profile != "test":
        raise DomainError("STAFF_TEST_STORE_REQUIRED")


def migrate(store):
    _require_store(store)
    result = MigrationRunner(store).apply(MIGRATIONS)
    SqliteAudit(store.connection, "LFC-Staff-System").create_schema()
    return result


def verify_schema(store):
    _require_store(store)
    try:
        rows = store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        expect = [(migration.number, migration.checksum()) for migration in MIGRATIONS]
        required = {re.match(r"CREATE (?:TABLE|(?:UNIQUE )?INDEX) ([A-Za-z0-9_]+)", ddl).group(1): ddl
                    for migration in MIGRATIONS for ddl in migration.statements}
        actual = dict(store.connection.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'lfc_%'").fetchall())
        audit = store.connection.execute("SELECT sql FROM sqlite_schema WHERE name='lfc_audit_v1'").fetchone()
        return (rows == expect and actual == required and audit == ('CREATE TABLE lfc_audit_v1(id TEXT PRIMARY KEY, provider TEXT NOT NULL, payload BLOB NOT NULL)',) and
                store.connection.execute("PRAGMA foreign_key_check").fetchone() is None and
                store.connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    except Exception:
        return False
