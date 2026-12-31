"""Manager-scoped roster and exact volunteer review; no external identity or sensitive HR data."""
from hashlib import sha256
from hmac import compare_digest
from lfc_foundation.values import encode_canonical
from ..domain import DomainError
from ..domain.model import identifier, label
from .shifts import Shifts, MANAGE

READ = "staff.membership.read"
LIMIT = 100


class Personnel:
    def __init__(self, authority):
        self.authority = authority
        self.store = authority.store
        self.shifts = Shifts(authority)

    def _require(self, principal, scope):
        self.authority.require(principal, scope, READ, scope.edition_id, "membership")
        self.authority.require(principal, scope, MANAGE, scope.edition_id, "shift")

    def _member(self, row):
        membership, role, state, name, revision = row
        return {"membership_id": membership, "role": role, "state": state,
                "display_name": name or f"Unlabeled {role} ({membership[:8]})", "revision": revision or 0}

    def _request(self, db, principal, scope, request):
        row = db.execute(
            "SELECT r.id,s.id,s.name,d.name,s.starts_at,s.ends_at,s.capacity,r.state,m.id,m.role,m.state,l.display_name,l.revision,m.actor_id,e.revision,e.state "
            "FROM staff_volunteer_requests r JOIN staff_shifts s ON s.id=r.shift_id JOIN departments d ON d.id=s.department_id "
            "JOIN staff_memberships m ON m.id=r.membership_id JOIN editions e ON e.id=r.edition_id "
            "LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id WHERE r.id=? AND r.org_id=? AND r.edition_id=?",
            (request,scope.org_id,scope.edition_id)).fetchone()
        if not row or row[13] == principal.actor_id or row[7] != "pending" or row[10] != "active":
            return None
        self.authority.require(principal,scope,MANAGE,row[1],"shift")
        self.authority.require(principal,scope,READ,row[8],"membership")
        assigned = db.execute(
            "SELECT a.membership_id FROM staff_shift_assignments a JOIN staff_memberships m ON m.id=a.membership_id "
            "WHERE a.shift_id=? AND m.state='active' ORDER BY a.membership_id", (row[1],)).fetchall()
        conflicts = db.execute(
            "SELECT s.id FROM staff_shift_assignments a JOIN staff_shifts s ON s.id=a.shift_id "
            "JOIN staff_memberships m ON m.id=a.membership_id WHERE m.actor_id=? AND m.state='active' "
            "AND s.starts_at<? AND s.ends_at>? ORDER BY s.id", (row[13],row[5],row[4])).fetchall()
        # Exact owning snapshot includes current eligibility determinants, scoped label and reviewer identity.
        digest = sha256(encode_canonical([principal.actor_id,scope.org_id,scope.edition_id,list(row),
                                           [list(a) for a in assigned],[list(a) for a in conflicts]])).hexdigest()
        member = self._member(row[8:13])
        return {"request_id":row[0],"shift_id":row[1],"shift_name":row[2],"department":row[3],
                "starts_at":row[4],"ends_at":row[5],"capacity":row[6],"assigned":len(assigned),
                "member":member["display_name"],"role":member["role"],"review":digest,
                "can_approve":row[15] in ("draft","published") and (any(a[0]==row[8] for a in assigned)
                    or len(assigned)<row[6] and not conflicts)}

    def roster(self, token, scope):
        principal = self.authority.authenticate(token)
        self._require(principal,scope)
        with self.store.transaction() as db:
            self._require(principal,scope)
            members = db.execute("SELECT m.id,m.role,m.state,l.display_name,l.revision FROM staff_memberships m "
                                 "LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id "
                                 "WHERE m.org_id=? AND m.edition_id=? "
                                 "ORDER BY CASE m.state WHEN 'active' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,"
                                 "coalesce(l.display_name,m.role),m.id LIMIT ?",
                                 (scope.org_id,scope.edition_id,LIMIT+1)).fetchall()
            departments = db.execute("SELECT id,name FROM departments WHERE org_id=? AND edition_id=? ORDER BY name,id LIMIT ?",
                                     (scope.org_id,scope.edition_id,LIMIT+1)).fetchall()
            # Match the existing review snapshot's self/active exclusions before
            # the bounded probe. Prioritize earlier shifts, not random request IDs.
            requests = db.execute(
                "SELECT r.id FROM staff_volunteer_requests r JOIN staff_shifts s ON s.id=r.shift_id "
                "JOIN staff_memberships m ON m.id=r.membership_id "
                "WHERE r.org_id=? AND r.edition_id=? AND r.state='pending' "
                "AND m.state='active' AND m.actor_id!=? "
                "ORDER BY s.starts_at,r.id LIMIT ?",
                (scope.org_id,scope.edition_id,principal.actor_id,LIMIT+1)).fetchall()
            limited = any(len(rows)>LIMIT for rows in (members,departments,requests))
            return {"limited":limited,"personnel":[self._member(row) for row in members[:LIMIT]
                     if self.authority.decision(principal,scope,READ,row[0],"membership").allowed],
                    "departments":[{"id":row[0],"name":row[1]} for row in departments[:LIMIT]],
                    "pending":[item for request in requests[:LIMIT]
                               if (item:=self._request(db,principal,scope,request[0])) is not None]}

    def set_label(self,token,scope,membership_id,revision,display_name):
        identifier(membership_id);label(display_name)
        if type(revision) is not int or revision<0:
            raise DomainError("INVALID_REVISION")
        principal=self.authority.authenticate(token)
        self._require(principal,scope)
        with self.store.transaction() as db:
            self._require(principal,scope)
            self.authority.require(principal,scope,READ,membership_id,"membership")
            row=db.execute("SELECT m.state,l.revision FROM staff_memberships m LEFT JOIN staff_personnel_labels l "
                           "ON l.membership_id=m.id WHERE m.id=? AND m.org_id=? AND m.edition_id=?",
                           (membership_id,scope.org_id,scope.edition_id)).fetchone()
            if not row or row[0]!="active":
                return "denied"
            if (row[1] or 0)!=revision:
                return "conflict"
            db.execute("INSERT INTO staff_personnel_labels VALUES(?,?,?,?,?) ON CONFLICT(membership_id) DO UPDATE SET display_name=excluded.display_name,revision=excluded.revision",
                       (membership_id,scope.org_id,scope.edition_id,display_name,revision+1))
            self.authority.audit(db,principal,scope,MANAGE,membership_id)
            return "updated"

    def review(self,token,scope,request_id,review,approve):
        identifier(request_id)
        if type(review) is not str or len(review)!=64 or any(c not in "0123456789abcdef" for c in review) or type(approve) is not bool:
            raise DomainError("INVALID_REVIEW")
        principal=self.authority.authenticate(token)
        self._require(principal,scope)
        with self.store.transaction() as db:
            self._require(principal,scope)
            item=self._request(db,principal,scope,request_id)
            if item is None:
                return "denied"
            if not compare_digest(review,item["review"]):
                return "conflict"
            if approve and not item["can_approve"]:
                return "conflict"
            return self.shifts._review(db,principal,scope,item["shift_id"],request_id,approve)
