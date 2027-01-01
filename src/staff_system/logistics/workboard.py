"""Event-scoped staff tasks and internal announcements."""
from lfc_foundation.values import parse_id
from ..domain import DomainError
from ..domain.model import label
from .common import active_edition, department, member, revision

MANAGE = "staff.shift.manage"
READ = "staff.shift.read"


class Workboard:
    def __init__(self,authority):
        self.authority,self.store=authority,authority.store

    def create_task(self, token, scope, task, dept, assignee, title):
        parse_id(task);label(title)
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,MANAGE,task,"shift")
        with self.store.transaction() as db:
            self.authority.require(p,scope,MANAGE,task,"shift")
            vals=(scope.org_id,scope.edition_id,dept,assignee,title)
            old=db.execute("SELECT org_id,edition_id,department_id,assignee_id,title,state FROM logistics_tasks WHERE id=?",(task,)).fetchone()
            # Exact authorized retries observe the already committed task, not
            # a new assignment. A later closure/offboarding cannot undo it.
            if old and tuple(old[:-1])==vals:return old[-1]
            if not active_edition(db,scope) or not department(db,scope,dept) or not member(db,scope,assignee):
                return "unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO logistics_tasks VALUES(?,?,?,?,?,?,?,0)",(task,*vals,"assigned"))
            self.authority.audit(db,p,scope,MANAGE,task)
            return "assigned"

    def advance(self,token,scope,task,expected,target):
        parse_id(task);revision(expected)
        if target not in ("in-progress","completed","cancelled"):raise DomainError("INVALID_TASK_STATE")
        p=self.authority.authenticate(token)
        # Assignees may update their own work using only current shift-read grants.
        self.authority.require(p,scope,READ,task,"shift")
        with self.store.transaction() as db:
            self.authority.require(p,scope,READ,task,"shift")
            manager=self.authority.decision(p,scope,MANAGE,task,"shift").allowed
            row=db.execute("SELECT assignee_id,state,revision FROM logistics_tasks WHERE id=? AND org_id=? AND edition_id=?",(task,scope.org_id,scope.edition_id)).fetchone()
            if not row:return "unavailable"
            owner=member(db,scope,row[0])
            if not manager and (not owner or owner[0]!=p.actor_id or target=="cancelled"):return "denied"
            # A lost acknowledgement may be recovered only while the exact
            # same actor's committed transition is still the current revision.
            # An older historical transition must not masquerade as current state.
            # Current scope and assignee/manager authority were checked above.
            if row[2]==expected+1 and row[1]==target:
                receipt=db.execute("SELECT actor_id,state FROM logistics_task_history WHERE task_id=? AND revision=? AND org_id=? AND edition_id=?",
                                   (task,row[2],scope.org_id,scope.edition_id)).fetchone()
                if receipt==(p.actor_id,target):return target
            if row[2]!=expected or row[1] not in ("assigned","in-progress") or not active_edition(db,scope):return "conflict"
            if target=="in-progress" and row[1]!="assigned":return "conflict"
            if target=="completed" and row[1]!="in-progress":return "conflict"
            db.execute("UPDATE logistics_tasks SET state=?,revision=revision+1 WHERE id=?",(target,task))
            # Read-scoped assignees are limited by explicit owner check; history records their action separately.
            db.execute("INSERT INTO logistics_task_history VALUES(?,?,?,?,?,?,?)",(task,expected+1,scope.org_id,scope.edition_id,p.actor_id,target,self.authority.now()))
            if manager:self.authority.audit(db,p,scope,MANAGE,task)
            return target

    def announce(self,token,scope,announcement,title,body):
        parse_id(announcement);label(title)
        if type(body) is not str or not 1<=len(body)<=1000 or not body.strip():raise DomainError("INVALID_ANNOUNCEMENT")
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,MANAGE,announcement,"shift")
        with self.store.transaction() as db:
            self.authority.require(p,scope,MANAGE,announcement,"shift")
            vals=(scope.org_id,scope.edition_id,title,body,p.actor_id)
            old=db.execute("SELECT org_id,edition_id,title,body,author,state FROM logistics_announcements WHERE id=?",(announcement,)).fetchone()
            # Acknowledge only the exact authorized publication, even after
            # event closure or withdrawal. Never publish it a second time.
            if old and tuple(old[:-1])==vals:return old[-1]
            if not active_edition(db,scope):return "unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO logistics_announcements VALUES(?,?,?,?,?,?,?,?)",(announcement,*vals,"published",self.authority.now()))
            self.authority.audit(db,p,scope,MANAGE,announcement)
            return "published"

    def retract(self,token,scope,announcement):
        parse_id(announcement)
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,MANAGE,announcement,"shift")
        with self.store.transaction() as db:
            self.authority.require(p,scope,MANAGE,announcement,"shift")
            row=db.execute("SELECT state FROM logistics_announcements WHERE id=? AND org_id=? AND edition_id=?",(announcement,scope.org_id,scope.edition_id)).fetchone()
            if not row:return "unavailable"
            if row[0]=="retracted":return "retracted"
            db.execute("UPDATE logistics_announcements SET state='retracted' WHERE id=?",(announcement,))
            self.authority.audit(db,p,scope,MANAGE,announcement)
            return "retracted"
