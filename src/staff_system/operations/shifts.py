"""Scoped shifts, capacity, overlap checks and volunteer request approval."""
from lfc_foundation.values import new_id
from ..domain import DomainError
from ..domain.model import identifier, label, dates

READ = "staff.shift.read"
MANAGE = "staff.shift.manage"


def overlapping_assignments(db, actor, starts, ends):
    """Current conflicts across events; never expose another event to clients.

    A cancelled convention cannot consume an unused shift slot forever.
    Preserve checked-in commitments until operational reconciliation, and
    keep all underlying assignment and attendance history intact. Closed
    (rather than cancelled) editions retain the existing overlap policy.
    Both the owning write and HR review use exactly the same observation.
    """
    return db.execute(
        "SELECT s.id FROM staff_shift_assignments a "
        "JOIN staff_shifts s ON s.id=a.shift_id AND s.org_id=a.org_id AND s.edition_id=a.edition_id "
        "JOIN staff_memberships m ON m.id=a.membership_id AND m.org_id=a.org_id AND m.edition_id=a.edition_id "
        "JOIN editions e ON e.id=s.edition_id AND e.org_id=s.org_id "
        "WHERE m.actor_id=? AND m.state='active' AND s.starts_at<? AND s.ends_at>? "
        "AND (e.state!='cancelled' OR EXISTS(SELECT 1 FROM staff_shift_attendance t "
        "WHERE t.shift_id=a.shift_id AND t.membership_id=a.membership_id "
        "AND t.org_id=a.org_id AND t.edition_id=a.edition_id AND t.state='present')) "
        "ORDER BY s.id", (actor, ends, starts)).fetchall()


class Shifts:
    def __init__(self, authority):
        self.authority = authority
        self.store = authority.store

    def _shift(self, db, scope, shift_id):
        return db.execute("SELECT id,department_id,name,starts_at,ends_at,capacity FROM staff_shifts WHERE id=? AND org_id=? AND edition_id=?",
                          (shift_id, scope.org_id, scope.edition_id)).fetchone()

    def _member(self, db, scope, membership):
        return db.execute("SELECT actor_id FROM staff_memberships WHERE id=? AND org_id=? AND edition_id=? AND state='active'",
                          (membership, scope.org_id, scope.edition_id)).fetchone()

    def _event(self, db, scope, actor, shift, application, kind):
        db.execute("INSERT INTO staff_shift_events VALUES(?,?,?,?,?,?,?,?)",
                   (new_id(), scope.org_id, scope.edition_id, actor, shift, application, kind, self.authority.now()))

    def create(self, token, scope, shift_id, department, name, starts, ends, capacity):
        for value in (shift_id, department):
            identifier(value)
        label(name); dates(starts, ends)
        if type(capacity) is not int or not 1 <= capacity <= 100:
            raise DomainError("INVALID_CAPACITY")
        principal = self.authority.authenticate(token)
        self.authority.require(principal, scope, MANAGE, shift_id, "shift")
        with self.store.transaction() as db:
            self.authority.require(principal, scope, MANAGE, shift_id, "shift")
            # A lost acknowledgement can be reconciled with the exact scoped
            # record even after the edition closes. Never recreate the shift.
            existing = self._shift(db, scope, shift_id)
            if existing and tuple(existing) == (shift_id, department, name, starts, ends, capacity):
                return "created"
            event = db.execute("SELECT starts_at,ends_at,state FROM editions WHERE id=? AND org_id=?",
                               (scope.edition_id, scope.org_id)).fetchone()
            if not event or event[2] not in ("draft", "published") or starts < event[0] or ends > event[1]:
                return "event-unavailable"
            dept = db.execute("SELECT 1 FROM departments WHERE id=? AND org_id=? AND edition_id=?",
                              (department, scope.org_id, scope.edition_id)).fetchone()
            if not dept:
                return "department-unavailable"
            if existing or db.execute("SELECT 1 FROM staff_shifts WHERE id=?", (shift_id,)).fetchone():
                return "conflict"
            db.execute("INSERT INTO staff_shifts VALUES(?,?,?,?,?,?,?,?)",
                       (shift_id, scope.org_id, scope.edition_id, department, name, starts, ends, capacity))
            self.authority.audit(db, principal, scope, MANAGE, shift_id)
            return "created"

    def list_shifts(self, token, scope):
        principal = self.authority.authenticate(token)
        rows = self.store.connection.execute("SELECT id,department_id,name,starts_at,ends_at,capacity FROM staff_shifts WHERE org_id=? AND edition_id=? ORDER BY starts_at,id",
                                             (scope.org_id, scope.edition_id)).fetchall()
        result=[]
        for row in rows:
            if self.authority.decision(principal, scope, READ, row[0], "shift").allowed:
                result.append(dict(zip(("id","department_id","name","starts_at","ends_at","capacity"),row,strict=True)))
        return result

    def _assign(self, db, scope, shift, member, *, acknowledge_existing=False):
        row = self._shift(db, scope, shift)
        actor = self._member(db, scope, member)
        if not row or actor is None:
            return "not-found"
        existing=db.execute("SELECT 1 FROM staff_shift_assignments WHERE shift_id=? AND membership_id=? AND org_id=? AND edition_id=?",
                            (shift,member,scope.org_id,scope.edition_id)).fetchone()
        # Only a direct authorized assignment retry may observe an existing
        # active member's assignment after closure. Volunteer approval must
        # still pass the edition guard because it changes a separate record.
        if acknowledge_existing and existing:
            return "already-assigned"
        if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state IN ('draft','published')", (scope.edition_id,scope.org_id)).fetchone():
            return "edition-closed"
        if existing:
            return "already-assigned"
        count = db.execute("SELECT count(*) FROM staff_shift_assignments a JOIN staff_memberships m ON m.id=a.membership_id WHERE a.shift_id=? AND m.state='active'", (shift,)).fetchone()[0]
        if count >= row[5]:
            return "full"
        # Cross-event conflicts are checked internally, without revealing another event or assignment.
        overlap = overlapping_assignments(db, actor[0], row[3], row[4])
        if overlap:
            return "conflict"
        db.execute("INSERT INTO staff_shift_assignments VALUES(?,?,?,?)", (shift, member, scope.org_id, scope.edition_id))
        return "assigned"

    def assign(self, token, scope, shift, member):
        principal = self.authority.authenticate(token)
        self.authority.require(principal, scope, MANAGE, shift, "shift")
        with self.store.transaction() as db:
            self.authority.require(principal, scope, MANAGE, shift, "shift")
            result = self._assign(db, scope, shift, member, acknowledge_existing=True)
            if result == "assigned":
                self.authority.audit(db, principal, scope, MANAGE, shift)
            return result

    def apply(self, token, scope, shift):
        principal = self.authority.authenticate(token)
        self.authority.require(principal, scope, READ, shift, "shift")
        with self.store.transaction() as db:
            self.authority.require(principal, scope, READ, shift, "shift")
            if not self._shift(db, scope, shift):
                return None
            member = db.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=? AND state='active'",
                                (principal.actor_id, scope.org_id, scope.edition_id)).fetchone()
            if not member:
                return None
            existing = db.execute("SELECT id,state FROM staff_volunteer_requests WHERE shift_id=? AND membership_id=?", (shift,member[0])).fetchone()
            if existing:
                return {"id":existing[0],"state":existing[1]}
            if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state IN ('draft','published')",(scope.edition_id,scope.org_id)).fetchone():
                return None
            request_id=new_id()
            db.execute("INSERT INTO staff_volunteer_requests VALUES(?,?,?,?,?,?,NULL)",
                       (request_id,shift,member[0],scope.org_id,scope.edition_id,"pending"))
            self._event(db,scope,principal.actor_id,shift,request_id,"requested")
            return {"id":request_id,"state":"pending"}

    def review(self, token, scope, request_id, approve: bool):
        if type(approve) is not bool:
            raise DomainError("INVALID_REVIEW")
        principal = self.authority.authenticate(token)
        # Only the owning scoped request determines the shift permission resource.
        row = self.store.connection.execute("SELECT shift_id FROM staff_volunteer_requests WHERE id=? AND org_id=? AND edition_id=?",
                                            (request_id,scope.org_id,scope.edition_id)).fetchone()
        if row is None:
            raise DomainError("STAFF_PERMISSION_DENIED")
        shift = row[0]
        self.authority.require(principal, scope, MANAGE, shift, "shift")
        with self.store.transaction() as db:
            self.authority.require(principal, scope, MANAGE, shift, "shift")
            return self._review(db, principal, scope, shift, request_id, approve)

    def _review(self, db, principal, scope, shift, request_id, approve):
        self.authority.require(principal, scope, MANAGE, shift, "shift")
        item = db.execute("SELECT r.membership_id,r.state,m.actor_id FROM staff_volunteer_requests r JOIN staff_memberships m ON m.id=r.membership_id WHERE r.id=? AND r.org_id=? AND r.edition_id=? AND r.shift_id=?",
                          (request_id,scope.org_id,scope.edition_id,shift)).fetchone()
        if not item or item[2] == principal.actor_id:
            return "denied"
        if item[1] != "pending":
            return item[1]
        # Both approval and rejection are owning decisions. Freeze new
        # decisions once the edition closes, under the same transaction
        # as the request update; settled requests still reconcile above.
        if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state IN ('draft','published')",
                          (scope.edition_id,scope.org_id)).fetchone():
            return "edition-closed"
        if approve:
            assigned = self._assign(db,scope,shift,item[0])
            if assigned not in ("assigned","already-assigned"):
                return assigned
        state = "approved" if approve else "rejected"
        db.execute("UPDATE staff_volunteer_requests SET state=?,reviewer=? WHERE id=? AND state='pending'",(state,principal.actor_id,request_id))
        self._event(db,scope,principal.actor_id,shift,request_id,state)
        self.authority.audit(db,principal,scope,MANAGE,shift)
        return state
