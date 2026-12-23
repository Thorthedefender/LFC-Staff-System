"""Reviewed operational primary department affiliation; never grants access."""
from hashlib import sha256
from hmac import compare_digest
from lfc_foundation.values import encode_canonical,new_id
from ..domain import DomainError
from ..domain.model import identifier
from .shifts import MANAGE
from .hr import READ,LIMIT


class DepartmentAffiliations:
    def __init__(self,authority):
        self.authority=authority
        self.store=authority.store

    def _require(self,p,scope):
        self.authority.require(p,scope,READ,scope.edition_id,"membership")
        self.authority.require(p,scope,MANAGE,scope.edition_id,"shift")

    def _context(self,db,scope):
        event=db.execute("SELECT state,revision FROM editions WHERE org_id=? AND id=?",
                         (scope.org_id,scope.edition_id)).fetchone()
        if event is None:raise DomainError("STAFF_PERMISSION_DENIED")
        departments=db.execute("SELECT id,name FROM departments WHERE org_id=? AND edition_id=? ORDER BY name,id LIMIT ?",
                               (scope.org_id,scope.edition_id,LIMIT+1)).fetchall()
        personnel=db.execute(
            "SELECT m.id,m.actor_id,m.role,l.display_name,l.revision,a.department_id,d.name,a.revision,a.updated_at "
            "FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
            "LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id "
            "LEFT JOIN staff_department_affiliations a ON a.membership_id=m.id AND a.org_id=m.org_id AND a.edition_id=m.edition_id "
            "LEFT JOIN departments d ON d.id=a.department_id AND d.org_id=m.org_id AND d.edition_id=m.edition_id "
            "WHERE m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1 "
            "ORDER BY coalesce(l.display_name,m.role),m.id LIMIT ?",
            (scope.org_id,scope.edition_id,LIMIT+1)).fetchall()
        return event,departments,personnel,len(departments)>LIMIT or len(personnel)>LIMIT

    @staticmethod
    def _department(row):
        return None if row is None else {"id":row[0],"name":row[1]}

    def _person(self,p,row,event,limited):
        member,actor,role,name,label_revision,department_id,department_name,revision,updated_at=row
        return {"membership_id":member,"display_name":name or f"Unlabeled {role} ({member[:8]})",
                "role":role,"department":self._department((department_id,department_name)) if department_id else None,
                "revision":revision or 0,"updated_at":updated_at,
                "can_change":not limited and event[0] in ("draft","published") and actor!=p.actor_id}

    def roster(self,token,scope):
        p=self.authority.authenticate(token);self._require(p,scope)
        with self.store.transaction() as db:
            self._require(p,scope)
            event,depts,rows,limited=self._context(db,scope)
            return {"limited":limited,"departments":[self._department(row) for row in depts[:LIMIT]],
                    "personnel":[self._person(p,row,event,limited) for row in rows[:LIMIT]
                        if self.authority.decision(p,scope,READ,row[0],"membership").allowed]}

    @staticmethod
    def _validate_target(member,department):
        identifier(member)
        if department is not None:identifier(department)

    def _review(self,db,p,scope,member,department):
        self._require(p,scope)
        self.authority.require(p,scope,READ,member,"membership")
        event,depts,rows,limited=self._context(db,scope)
        row=next((row for row in rows if row[0]==member),None)
        target=next((d for d in depts if d[0]==department),None)
        if limited or row is None or row[1]==p.actor_id or event[0] not in ("draft","published"):
            return None
        if department is not None and target is None:return None
        if row[5]==department:return None
        digest=sha256(encode_canonical(["department-affiliation",p.actor_id,scope.org_id,scope.edition_id,
            list(event),list(row),list(target) if target else None])).hexdigest()
        person=self._person(p,row,event,limited)
        return {"membership_id":member,"display_name":person["display_name"],"role":person["role"],
                "before":person["department"],"after":self._department(target),
                "revision":person["revision"],"review":digest}

    def preview(self,token,scope,membership_id,department_id):
        self._validate_target(membership_id,department_id)
        p=self.authority.authenticate(token);self._require(p,scope)
        with self.store.transaction() as db:
            return self._review(db,p,scope,membership_id,department_id) or "denied"

    def confirm(self,token,scope,membership_id,department_id,review):
        self._validate_target(membership_id,department_id)
        if type(review) is not str or len(review)!=64 or any(c not in "0123456789abcdef" for c in review):
            raise DomainError("INVALID_REVIEW")
        p=self.authority.authenticate(token);self._require(p,scope)
        with self.store.transaction() as db:
            item=self._review(db,p,scope,membership_id,department_id)
            # No-op, disappeared target or ineligible member cannot mutate.
            if item is None:return "conflict"
            if not compare_digest(review,item["review"]):return "conflict"
            revision=item["revision"];now=self.authority.now()
            if revision==0:
                db.execute("INSERT INTO staff_department_affiliations VALUES(?,?,?,?,?,?,?)",
                           (membership_id,scope.org_id,scope.edition_id,department_id,1,now,p.actor_id))
            else:
                changed=db.execute("UPDATE staff_department_affiliations SET department_id=?,revision=revision+1,updated_at=?,updated_by=? WHERE membership_id=? AND org_id=? AND edition_id=? AND revision=?",
                    (department_id,now,p.actor_id,membership_id,scope.org_id,scope.edition_id,revision))
                if changed.rowcount!=1:return "conflict"
            before=item["before"]["id"] if item["before"] else None
            db.execute("INSERT INTO staff_department_affiliation_events VALUES(?,?,?,?,?,?,?,?,?)",
                (new_id(),membership_id,scope.org_id,scope.edition_id,p.actor_id,revision+1,before,department_id,now))
            self.authority.audit(db,p,scope,MANAGE,membership_id)
            return "updated"
