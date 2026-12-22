"""Owning Staff incident workflow; encrypted narrative, no external dispatch."""
from contextlib import contextmanager
from datetime import datetime, timezone
from lfc_foundation.data import DataError
from lfc_foundation.diagnostic import AuditRecord, SqliteAudit
from lfc_foundation.offline.crypto import EnvelopeCipher
from lfc_foundation.offline.errors import OfflineError
from lfc_foundation.values import new_id, parse_id, encode_canonical, decode_canonical, format_timestamp
from ..domain import DomainError, EventScope

READ = "staff.incident.read"
MANAGE = "staff.incident.manage"
PROVIDER = "LFC-Staff-System"
STATES = {"reported": {"triaged"}, "triaged": {"escalated", "resolved"},
          "escalated": {"resolved"}, "resolved": set()}


class Incidents:
    def __init__(self, authority, scope, key):
        if type(scope) is not EventScope:
            raise DomainError("INVALID_SCOPE")
        self.authority, self.store, self.scope = authority, authority.store, scope
        self.cipher = EnvelopeCipher(key)

    @contextmanager
    def _transaction(self):
        try:
            with self.store.transaction() as db:
                yield db
        except DataError as exc:
            if isinstance(exc.__cause__, DomainError):
                raise DomainError(str(exc.__cause__)) from None
            raise

    def _scope(self):
        return self.scope.org_id, self.scope.edition_id

    def _aad(self, incident, reporter, severity, created):
        return encode_canonical(["staff-incident-v1", *self._scope(), incident, reporter, severity, created])

    def _history(self, db, incident, actor, state, revision):
        db.execute("INSERT INTO staff_incident_history VALUES(?,?,?,?,?,?,?,?)",
                   (new_id(), *self._scope(), incident, actor, state, revision, self.authority.now()))

    def _read_audit(self, db, principal, incident):
        stamp = format_timestamp(datetime.fromtimestamp(self.authority.now(), tz=timezone.utc))
        SqliteAudit(db, PROVIDER).append(AuditRecord(
            new_id(), PROVIDER, READ, principal.actor_id, *self._scope(), incident,
            new_id(), stamp, "allowed", "AUTHORIZED"))

    def _row(self, db, incident):
        return db.execute(
            "SELECT reporter,severity,created_at,state,revision,narrative FROM staff_incidents "
            "WHERE id=? AND org_id=? AND edition_id=?", (incident, *self._scope())).fetchone()

    def _open(self, incident, row):
        try:
            return decode_canonical(self.cipher.decrypt(row[5], self._aad(incident, *row[:3])))
        except (OfflineError, ValueError) as exc:
            raise DomainError("INCIDENT_INTEGRITY") from exc

    def report(self, token, incident, severity, summary, detail):
        """Any current scoped Staff member may submit; no read grant is conferred."""
        principal = self.authority.authenticate(token)
        parse_id(incident)
        if severity not in ("routine", "urgent", "critical"):
            raise DomainError("INVALID_INCIDENT")
        if any(type(text) is not str or not 1 <= len(text) <= limit or not text.strip()
               for text, limit in ((summary, 200), (detail, 4000))):
            raise DomainError("INVALID_INCIDENT")
        payload = {"summary": summary, "detail": detail}
        with self._transaction() as db:
            active = db.execute(
                "SELECT 1 FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
                "WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1",
                (principal.actor_id, *self._scope())).fetchone()
            if not active:
                raise DomainError("STAFF_PERMISSION_DENIED")
            event = db.execute("SELECT 1 FROM editions WHERE org_id=? AND id=? AND state IN ('draft','published')",
                               self._scope()).fetchone()
            if not event:
                return "unavailable"
            # Replays disclose no private incident information or lifecycle state.
            if db.execute("SELECT 1 FROM staff_incidents WHERE id=?", (incident,)).fetchone():
                return "conflict"
            now = self.authority.now()
            envelope = self.cipher.encrypt(encode_canonical(payload), self._aad(incident, principal.actor_id, severity, now))
            db.execute("INSERT INTO staff_incidents VALUES(?,?,?,?,?,?,?,?,?)",
                       (incident, *self._scope(), principal.actor_id, severity, now, "reported", 0, envelope))
            self._history(db, incident, principal.actor_id, "reported", 0)
        return "reported"

    def read(self, token, incident):
        principal = self.authority.authenticate(token)
        parse_id(incident)
        with self._transaction() as db:
            self.authority.require(principal, self.scope, READ, incident, "incident")
            row = self._row(db, incident)
            if not row:
                return None
            narrative = self._open(incident, row)
            self._read_audit(db, principal, incident)
            return {"id": incident, "severity": row[1], "created_at": row[2],
                    "state": row[3], "revision": row[4], **narrative}

    def queue(self, token, *, limit=50):
        """Restricted escalation/work queue; bounded and does not return narrative."""
        principal = self.authority.authenticate(token)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise DomainError("INVALID_LIMIT")
        with self._transaction() as db:
            self.authority.require(principal, self.scope, READ, self.scope.edition_id, "incident")
            rows = db.execute(
                "SELECT id,severity,state,revision FROM staff_incidents WHERE org_id=? AND edition_id=? "
                "AND state != 'resolved' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'urgent' THEN 1 ELSE 2 END,"
                "created_at,id LIMIT ?", (*self._scope(), limit)).fetchall()
            self._read_audit(db, principal, self.scope.edition_id)
            return [dict(zip(("id", "severity", "state", "revision"), row)) for row in rows]

    def transition(self, token, incident, revision, target):
        principal = self.authority.authenticate(token)
        parse_id(incident)
        if type(revision) is not int or revision < 0 or target not in STATES:
            raise DomainError("INVALID_TRANSITION")
        with self._transaction() as db:
            self.authority.require(principal, self.scope, MANAGE, incident, "incident")
            row = self._row(db, incident)
            if not row or row[4] != revision or target not in STATES[row[3]]:
                return "conflict"
            # Do not mutate an incident with a failed narrative integrity check.
            self._open(incident, row)
            if row[1] in ("urgent", "critical") and target == "resolved" and row[3] != "escalated":
                return "escalation-required"
            db.execute("UPDATE staff_incidents SET state=?,revision=revision+1 WHERE id=?", (target, incident))
            self._history(db, incident, principal.actor_id, target, revision + 1)
            self.authority.audit(db, principal, self.scope, MANAGE, incident)
        return target
