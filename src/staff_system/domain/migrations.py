"""Staff-owned additive schema; composite foreign keys enforce organization/event isolation."""
import re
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
)


def _require_store(store):
    if type(store) is not LocalStore or store.config.owner != "LFC-Staff-System" or store.config.profile != "test":
        raise DomainError("STAFF_TEST_STORE_REQUIRED")


def migrate(store):
    _require_store(store)
    return MigrationRunner(store).apply(MIGRATIONS)


def verify_schema(store):
    _require_store(store)
    try:
        rows = store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        expect = [(migration.number, migration.checksum()) for migration in MIGRATIONS]
        required = {re.match(r"CREATE (?:TABLE|INDEX) ([A-Za-z0-9_]+)", ddl).group(1): ddl
                    for migration in MIGRATIONS for ddl in migration.statements}
        actual = dict(store.connection.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'lfc_%'").fetchall())
        return (rows == expect and actual == required and
                store.connection.execute("PRAGMA foreign_key_check").fetchone() is None and
                store.connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    except Exception:
        return False
