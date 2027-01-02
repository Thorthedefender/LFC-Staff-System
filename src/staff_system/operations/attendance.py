"""Owning, reviewed operational attendance for active assigned staff only.

No payroll calculation, retroactive correction, self-grant or external data.
"""
from datetime import datetime,timezone
from hashlib import sha256
from hmac import compare_digest
from lfc_foundation.values import encode_canonical,new_id,parse_timestamp
from ..domain import DomainError
from ..domain.model import identifier
from .shifts import MANAGE
from .hr import READ,LIMIT


class Attendance:
    def __init__(self,authority):
        self.authority=authority
        self.store=authority.store

    def _shift(self,db,scope,shift):
        row=db.execute(
            "SELECT s.id,s.name,d.id,d.name,s.starts_at,s.ends_at,e.state,e.revision FROM staff_shifts s "
            "JOIN departments d ON d.id=s.department_id AND d.org_id=s.org_id AND d.edition_id=s.edition_id "
            "JOIN editions e ON e.id=s.edition_id AND e.org_id=s.org_id "
            "WHERE s.id=? AND s.org_id=? AND s.edition_id=?",
            (shift,scope.org_id,scope.edition_id)).fetchone()
        if row is None:raise DomainError("STAFF_PERMISSION_DENIED")
        return row

    def _members(self,db,scope,shift):
        return db.execute(
            "SELECT m.id,m.actor_id,m.role,l.display_name,l.revision,t.state,t.revision,t.updated_at "
            "FROM staff_shift_assignments a JOIN staff_memberships m ON m.id=a.membership_id "
            "AND m.org_id=a.org_id AND m.edition_id=a.edition_id "
            "JOIN staff_identities i ON i.actor_id=m.actor_id "
            "LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id "
            "LEFT JOIN staff_shift_attendance t ON t.shift_id=a.shift_id AND t.membership_id=m.id "
            "AND t.org_id=a.org_id AND t.edition_id=a.edition_id "
            "WHERE a.shift_id=? AND a.org_id=? AND a.edition_id=? AND m.state='active' AND i.active=1 "
            "ORDER BY coalesce(l.display_name,m.role),m.id LIMIT ?",
            (shift,scope.org_id,scope.edition_id,LIMIT+1)).fetchall()

    @staticmethod
    def _eligible(shift,row,now,actor):
        member,subject,role,name,label_revision,state,revision,updated=row
        if subject==actor:return []
        current=state or "scheduled"
        start,end=(parse_timestamp(x) for x in shift[4:6])
        moment=datetime.fromtimestamp(now,timezone.utc)
        if shift[6]=="published" and current=="scheduled" and start<=moment<end:return ["present"]
        if shift[6] in ("published","closed") and current=="scheduled" and moment>=end:return ["no-show"]
        # Cancellation prevents new attendance, not an authorized checkout
        # of a person already present. Keep the existing exact review,
        # membership, time and audit requirements for that terminal transition.
        if shift[6] in ("published","closed","cancelled") and current=="present" and now>=updated:return ["checked-out"]
        return []

    def _projection(self,principal,scope,shift,row,now,limited):
        member,actor,role,name,label_rev,state,revision,updated=row
        eligible=[] if limited else self._eligible(shift,row,now,principal.actor_id)
        digest=sha256(encode_canonical([principal.actor_id,scope.org_id,scope.edition_id,list(shift),list(row),eligible])).hexdigest()
        return {"membership_id":member,"display_name":name or f"Unlabeled {role} ({member[:8]})",
            "role":role,"state":state or "scheduled","revision":revision or 0,"updated_at":updated,
            "eligible":eligible,"review":digest}

    def _require(self,principal,scope,shift):
        self.authority.require(principal,scope,MANAGE,shift,"shift")
        self.authority.require(principal,scope,READ,scope.edition_id,"membership")

    def roster(self,token,scope,shift_id):
        identifier(shift_id)
        principal=self.authority.authenticate(token)
        self._require(principal,scope,shift_id)
        with self.store.transaction() as db:
            self._require(principal,scope,shift_id)
            shift=self._shift(db,scope,shift_id);rows=self._members(db,scope,shift_id)
            limited=len(rows)>LIMIT;now=self.authority.now()
            return {"shift_id":shift[0],"shift_name":shift[1],"department":shift[3],"starts_at":shift[4],"ends_at":shift[5],
                "limited":limited,"personnel":[self._projection(principal,scope,shift,row,now,limited) for row in rows[:LIMIT]
                    if self.authority.decision(principal,scope,READ,row[0],"membership").allowed]}

    def transition(self,token,scope,shift_id,membership_id,review,target):
        identifier(shift_id);identifier(membership_id)
        if (type(review) is not str or len(review)!=64 or any(c not in "0123456789abcdef" for c in review)
                or type(target) is not str or target not in ("present","checked-out","no-show")):
            raise DomainError("INVALID_REVIEW")
        principal=self.authority.authenticate(token);self._require(principal,scope,shift_id)
        with self.store.transaction() as db:
            self._require(principal,scope,shift_id)
            self.authority.require(principal,scope,READ,membership_id,"membership")
            shift=self._shift(db,scope,shift_id);rows=self._members(db,scope,shift_id)
            row=next((r for r in rows if r[0]==membership_id),None)
            if row is None or len(rows)>LIMIT or row[1]==principal.actor_id:return "denied"
            now=self.authority.now();item=self._projection(principal,scope,shift,row,now,False)
            if not compare_digest(review,item["review"]):return "conflict"
            if target not in item["eligible"]:return "denied"
            revision=item["revision"];current=item["state"]
            if revision==0:
                db.execute("INSERT INTO staff_shift_attendance VALUES(?,?,?,?,?,?,?,?)",
                    (shift_id,membership_id,scope.org_id,scope.edition_id,target,1,now,principal.actor_id))
            else:
                changed=db.execute("UPDATE staff_shift_attendance SET state=?,revision=revision+1,updated_at=?,updated_by=? "
                    "WHERE shift_id=? AND membership_id=? AND org_id=? AND edition_id=? AND revision=? AND state=?",
                    (target,now,principal.actor_id,shift_id,membership_id,scope.org_id,scope.edition_id,revision,current))
                if changed.rowcount!=1:return "conflict"
            db.execute("INSERT INTO staff_shift_attendance_events VALUES(?,?,?,?,?,?,?,?,?,?)",
                (new_id(),shift_id,membership_id,scope.org_id,scope.edition_id,principal.actor_id,revision+1,current,target,now))
            self.authority.audit(db,principal,scope,MANAGE,shift_id)
            return target
