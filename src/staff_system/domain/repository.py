"""Scoped Staff domain repository. Trusted internal test calls only; no client authorization."""
from lfc_foundation.data import LocalStore
from .model import DomainError, EventScope, identifier, label, dates
from .migrations import verify_schema

_TRANSITIONS = {"draft": frozenset({"published", "cancelled"}), "published": frozenset({"closed", "cancelled"}),
                "closed": frozenset(), "cancelled": frozenset()}


class StaffRepository:
    def __init__(self, store: LocalStore):
        if not verify_schema(store):
            raise DomainError("SCHEMA_NOT_READY")
        self._store = store

    def create_organization(self, org_id, name):
        identifier(org_id); label(name)
        with self._store.transaction() as db:
            db.execute("INSERT INTO organizations VALUES(?,?)", (org_id, name))

    def create_convention(self, org_id, convention_id, name):
        identifier(org_id); identifier(convention_id); label(name)
        with self._store.transaction() as db:
            db.execute("INSERT INTO conventions VALUES(?,?,?)", (convention_id, org_id, name))

    def create_venue(self, org_id, venue_id, name):
        identifier(org_id); identifier(venue_id); label(name)
        with self._store.transaction() as db:
            db.execute("INSERT INTO venues VALUES(?,?,?)", (venue_id, org_id, name))

    def create_edition(self, scope, convention_id, venue_id, name, starts_at, ends_at):
        self._scope(scope); identifier(convention_id); identifier(venue_id); label(name); dates(starts_at, ends_at)
        with self._store.transaction() as db:
            db.execute("INSERT INTO editions VALUES(?,?,?,?,?,?,?,?,?)",
                (scope.edition_id, scope.org_id, convention_id, venue_id, name, starts_at, ends_at, "draft", 0))

    @staticmethod
    def _scope(scope):
        if type(scope) is not EventScope:
            raise DomainError("INVALID_SCOPE")

    def edition(self, scope):
        self._scope(scope)
        row = self._store.connection.execute("SELECT id,org_id,convention_id,venue_id,name,starts_at,ends_at,state,revision FROM editions WHERE org_id=? AND id=?",
                                              (scope.org_id, scope.edition_id)).fetchone()
        if row is None:
            return None
        keys = ("id", "org_id", "convention_id", "venue_id", "name", "starts_at", "ends_at", "state", "revision")
        return dict(zip(keys, row, strict=True))

    def transition(self, scope, revision, new_state):
        self._scope(scope)
        if type(revision) is not int or revision < 0 or type(new_state) is not str or new_state not in _TRANSITIONS:
            raise DomainError("INVALID_TRANSITION")
        # Read and compare inside one owning transaction; no stale update.
        with self._store.transaction() as db:
            current = db.execute("SELECT state,revision FROM editions WHERE org_id=? AND id=?",
                                 (scope.org_id, scope.edition_id)).fetchone()
            if current is None:
                return "not-found"
            if current[1] != revision:
                return "revision-conflict"
            if new_state not in _TRANSITIONS[current[0]]:
                return "transition-denied"
            changed = db.execute("UPDATE editions SET state=?,revision=revision+1 WHERE org_id=? AND id=? AND revision=?",
                                (new_state, scope.org_id, scope.edition_id, revision))
            if changed.rowcount != 1:
                return "revision-conflict"
            return "updated"

    def create_department(self, scope, department_id, name):
        self._scope(scope); identifier(department_id); label(name)
        with self._store.transaction() as db:
            state = db.execute("SELECT state FROM editions WHERE org_id=? AND id=?", (scope.org_id, scope.edition_id)).fetchone()
            if state is None:
                return "not-found"
            if state[0] not in ("draft", "published"):
                return "edition-closed"
            db.execute("INSERT INTO departments VALUES(?,?,?,?)", (department_id, scope.org_id, scope.edition_id, name))
            return "created"

    def departments(self, scope):
        self._scope(scope)
        rows = self._store.connection.execute("SELECT id,name FROM departments WHERE org_id=? AND edition_id=? ORDER BY name,id",
                                              (scope.org_id, scope.edition_id)).fetchall()
        return [{"id": item[0], "name": item[1]} for item in rows]

    def public_projection(self, edition_id):
        identifier(edition_id)
        row = self._store.connection.execute("SELECT id,name,starts_at,ends_at FROM editions WHERE id=? AND state='published'", (edition_id,)).fetchone()
        return dict(zip(("id", "name", "starts_at", "ends_at"), row, strict=True)) if row else None
