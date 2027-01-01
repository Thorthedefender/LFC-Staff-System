"""Scoped room/program scheduling with real overlap and publication constraints."""
from lfc_foundation.values import parse_id,parse_timestamp
from ..domain import DomainError
from ..domain.model import label,dates

ACTION="staff.program.manage"


def summary(value):
    if type(value) is not str or not 1<=len(value)<=500 or value!=value.strip() or any(ord(c)<32 for c in value):
        raise DomainError("INVALID_SUMMARY")
    return value


class Programs:
    def __init__(self,authority):
        self.authority,self.store=authority,authority.store

    def room(self,token,scope,room_id,name,capacity):
        p=self.authority.authenticate(token);parse_id(room_id);label(name)
        if type(capacity) is not int or not 1<=capacity<=10000:raise DomainError("INVALID_CAPACITY")
        self.authority.require(p,scope,ACTION,room_id,"program")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,room_id,"program")
            # A retry with the same scoped identity observes the original
            # creation without a duplicate row or audit, even after closure.
            existing=db.execute("SELECT name,capacity FROM program_rooms WHERE id=? AND org_id=? AND edition_id=?",
                                (room_id,scope.org_id,scope.edition_id)).fetchone()
            if existing==(name,capacity):return "created"
            event=db.execute("SELECT state FROM editions WHERE org_id=? AND id=?",(scope.org_id,scope.edition_id)).fetchone()
            if not event or event[0] not in ("draft","published"):return "unavailable"
            if existing or db.execute("SELECT 1 FROM program_rooms WHERE id=? OR (org_id=? AND edition_id=? AND name=?)",
                                      (room_id,scope.org_id,scope.edition_id,name)).fetchone():return "conflict"
            db.execute("INSERT INTO program_rooms VALUES(?,?,?,?,?)",(room_id,scope.org_id,scope.edition_id,name,capacity))
            self.authority.audit(db,p,scope,ACTION,room_id)
            return "created"

    def apply(self,token,scope,application,title,description,minutes):
        p=self.authority.authenticate(token);parse_id(application);label(title);summary(description)
        if type(minutes) is not int or not 15<=minutes<=180:raise DomainError("INVALID_DURATION")
        # Explicit test intake for already invited active Staff member; public applicant policy later.
        with self.store.transaction() as db:
            member=db.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=? AND state='active'",
                              (p.actor_id,scope.org_id,scope.edition_id)).fetchone()
            if not member:return "denied"
            # An active applicant can reconcile the exact prior submission,
            # even if the convention now refuses new applications. No
            # history, review or submission state is modified on this path.
            prior=db.execute("SELECT org_id,edition_id,applicant,title,summary,minutes,state FROM panel_applications WHERE id=?",(application,)).fetchone()
            if prior and tuple(prior[:6])==(scope.org_id,scope.edition_id,p.actor_id,title,description,minutes):return prior[6]
            if not db.execute("SELECT 1 FROM editions WHERE org_id=? AND id=? AND state IN ('draft','published')",(scope.org_id,scope.edition_id)).fetchone():return "denied"
            if prior:return "conflict"
            db.execute("INSERT INTO panel_applications VALUES(?,?,?,?,?,?,?,?,NULL)",(application,scope.org_id,scope.edition_id,p.actor_id,title,description,minutes,"pending"))
            return "pending"

    def review(self,token,scope,application,approve):
        if type(approve) is not bool:raise DomainError("INVALID_REVIEW")
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,application,"program")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,application,"program")
            row=db.execute("SELECT applicant,state FROM panel_applications WHERE id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            if not row or row[0]==p.actor_id:return "denied"
            if row[1]!="pending":return row[1]
            # A closed convention keeps existing decisions readable, but
            # no new application decision can be committed after closure.
            # Check the owning edition under the same lock as the review.
            if not db.execute("SELECT 1 FROM editions WHERE org_id=? AND id=? AND state IN ('draft','published')",
                              (scope.org_id,scope.edition_id)).fetchone():return "unavailable"
            state="approved" if approve else "rejected"
            db.execute("UPDATE panel_applications SET state=?,reviewer=? WHERE id=?",(state,p.actor_id,application))
            self.authority.audit(db,p,scope,ACTION,application);return state

    def schedule(self,token,scope,item_id,application,room,starts,ends):
        for value in (item_id,application,room):parse_id(value)
        dates(starts,ends)
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,item_id,"program")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,item_id,"program")
            existing=db.execute("SELECT application_id,room_id,starts_at,ends_at,state FROM program_items "
                                "WHERE id=? AND org_id=? AND edition_id=?",(item_id,scope.org_id,scope.edition_id)).fetchone()
            if existing and tuple(existing[:4])==(application,room,starts,ends):return existing[4]
            app=db.execute("SELECT applicant,minutes,state FROM panel_applications WHERE id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            event=db.execute("SELECT starts_at,ends_at,state FROM editions WHERE org_id=? AND id=?",(scope.org_id,scope.edition_id)).fetchone()
            if not app or app[2]!="approved" or not event or event[2] not in ("draft","published") or starts<event[0] or ends>event[1]:return "unavailable"
            if (parse_timestamp(ends)-parse_timestamp(starts)).total_seconds()!=app[1]*60:return "duration-conflict"
            if not db.execute("SELECT 1 FROM program_rooms WHERE id=? AND org_id=? AND edition_id=?",(room,scope.org_id,scope.edition_id)).fetchone():return "room-unavailable"
            if existing or db.execute("SELECT 1 FROM program_items WHERE id=?",(item_id,)).fetchone():return "conflict"
            if db.execute("SELECT 1 FROM program_items WHERE application_id=?",(application,)).fetchone():return "already-scheduled"
            conflict=db.execute("SELECT 1 FROM program_items i JOIN panel_applications a ON a.id=i.application_id WHERE i.org_id=? AND i.edition_id=? AND i.state IN ('scheduled','published') AND (i.room_id=? OR a.applicant=?) AND i.starts_at<? AND i.ends_at>? LIMIT 1",(scope.org_id,scope.edition_id,room,app[0],ends,starts)).fetchone()
            if conflict:return "time-conflict"
            db.execute("INSERT INTO program_items VALUES(?,?,?,?,?,?,?,?,0)",(item_id,scope.org_id,scope.edition_id,application,room,starts,ends,"scheduled"))
            self.authority.audit(db,p,scope,ACTION,item_id);return "scheduled"

    def publish(self,token,scope,item_id,revision):
        if type(revision) is not int or revision<0:raise DomainError("INVALID_REVISION")
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,item_id,"program")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,item_id,"program")
            if not db.execute("SELECT 1 FROM editions WHERE org_id=? AND id=? AND state='published'",(scope.org_id,scope.edition_id)).fetchone():return "event-unpublished"
            changed=db.execute("UPDATE program_items SET state='published',revision=revision+1 WHERE id=? AND org_id=? AND edition_id=? AND state='scheduled' AND revision=?",(item_id,scope.org_id,scope.edition_id,revision))
            if changed.rowcount!=1:return "conflict"
            self.authority.audit(db,p,scope,ACTION,item_id);return "published"

    def cancel(self,token,scope,item_id,revision):
        if type(revision) is not int or revision<0:raise DomainError("INVALID_REVISION")
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,item_id,"program")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,item_id,"program")
            result=db.execute("UPDATE program_items SET state='cancelled',revision=revision+1 WHERE id=? AND org_id=? AND edition_id=? AND state IN ('scheduled','published') AND revision=?",(item_id,scope.org_id,scope.edition_id,revision))
            if result.rowcount!=1:return "conflict"
            self.authority.audit(db,p,scope,ACTION,item_id);return "cancelled"
