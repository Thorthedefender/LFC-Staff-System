"""Staff-owned vendor allocation; Reg alone owns order and settlement."""
from lfc_foundation.values import parse_id
from ..domain import DomainError
from ..domain.model import label
from ..integration.desk_client import StaffDesk

ACTION="staff.vendor.manage"


class Vendors:
    def __init__(self,authority):
        self.authority,self.store=authority,authority.store

    def pool(self,token,scope,pool,name,capacity,fee):
        p=self.authority.authenticate(token);parse_id(pool);label(name)
        if type(capacity) is not int or not 1<=capacity<=1000 or type(fee) is not int or not 0<=fee<=10000000:
            raise DomainError("INVALID_VENDOR_POOL")
        self.authority.require(p,scope,ACTION,pool,"vendor")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,pool,"vendor")
            # A committed exact creation can be acknowledged without
            # changing allocation capacity or fees, even after closure.
            existing=db.execute("SELECT name,capacity,fee_minor FROM vendor_pools WHERE id=? AND org_id=? AND edition_id=?",
                                (pool,scope.org_id,scope.edition_id)).fetchone()
            if existing==(name,capacity,fee):return "created"
            if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state IN ('draft','published')",(scope.edition_id,scope.org_id)).fetchone():return "unavailable"
            if existing or db.execute("SELECT 1 FROM vendor_pools WHERE id=?",(pool,)).fetchone():return "conflict"
            db.execute("INSERT INTO vendor_pools VALUES(?,?,?,?,?,?)",(pool,scope.org_id,scope.edition_id,name,capacity,fee))
            self.authority.audit(db,p,scope,ACTION,pool)
            return "created"

    def apply(self,token,scope,application,pool,name,kind,booths):
        p=self.authority.authenticate(token);parse_id(application);parse_id(pool);label(name)
        if kind not in ("dealer","artist") or type(booths) is not int or not 1<=booths<=10:
            raise DomainError("INVALID_VENDOR_APPLICATION")
        # Approved scoped Staff subject/test applicant. Public intake and business policy remain separate.
        with self.store.transaction() as db:
            if not db.execute("SELECT 1 FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=? AND state='active'",(p.actor_id,scope.org_id,scope.edition_id)).fetchone():return "denied"
            # Reconcile the exact active applicant's previously committed
            # request without allocating booths, changing fees or reopening
            # a closed convention. New submissions retain the original gate.
            old=db.execute("SELECT org_id,edition_id,pool_id,applicant,name,kind,booths,state FROM vendor_applications WHERE id=?",(application,)).fetchone()
            values=(scope.org_id,scope.edition_id,pool,p.actor_id,name,kind,booths)
            if old and tuple(old[:7])==values:return old[7]
            if not db.execute("SELECT 1 FROM vendor_pools p JOIN editions e ON e.id=p.edition_id AND e.org_id=p.org_id WHERE p.id=? AND p.org_id=? AND p.edition_id=? AND e.state IN ('draft','published')",(pool,scope.org_id,scope.edition_id)).fetchone():return "unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO vendor_applications VALUES(?,?,?,?,?,?,?,?,?,NULL)",(application,*values,"pending"))
            return "pending"

    def review(self,token,scope,application,approve):
        if type(approve) is not bool:raise DomainError("INVALID_APPROVAL")
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,application,"vendor")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,application,"vendor")
            row=db.execute("SELECT pool_id,applicant,booths,state FROM vendor_applications WHERE id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            if not row or row[1]==p.actor_id:return "denied"
            # A settled decision is an observation, not a new approval.
            # Preserve the actual outcome when a client retries after the
            # edition closes. Check closure before any new allocation or audit.
            if row[3]!="pending":return row[3]
            if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state IN ('draft','published')",(scope.edition_id,scope.org_id)).fetchone():return "unavailable"
            if approve:
                pool=db.execute("SELECT capacity,fee_minor FROM vendor_pools WHERE id=?",(row[0],)).fetchone()
                used=db.execute("SELECT coalesce(sum(booths),0) FROM vendor_allocations WHERE pool_id=? AND state IN ('allocated','published')",(row[0],)).fetchone()[0]
                if used+row[2]>pool[0]:return "full"
                db.execute("INSERT INTO vendor_allocations VALUES(?,?,?,?,?,?,?,NULL,NULL)",(application,scope.org_id,scope.edition_id,row[0],row[2],pool[1]*row[2],"allocated"))
            state="approved" if approve else "rejected"
            db.execute("UPDATE vendor_applications SET state=?,reviewer=? WHERE id=?",(state,p.actor_id,application))
            self.authority.audit(db,p,scope,ACTION,application);return state

    def link_order(self,desk:StaffDesk,staff_token,reg_token,scope,application,attendee,order,operation):
        """Verify actual Reg order reference and amount; never infer settlement or duplicate ledger."""
        if type(desk) is not StaffDesk:raise DomainError("REG_DESK_REQUIRED")
        p=self.authority.authenticate(staff_token.reveal_text());self.authority.require(p,scope,ACTION,application,"vendor")
        for v in (application,attendee,order,operation):parse_id(v)
        result=desk.invoke(staff_token,reg_token,scope,"lookup",attendee,{},operation)
        if result.get("delivery")!="responded" or type(result.get("result")) is not dict:return "reference-unavailable"
        match=next((item for item in result["result"]["orders"] if item["order_id"]==order),None)
        if match is None:return "reference-denied"
        with self.store.transaction() as db:
            row=db.execute("SELECT fee_minor,state,reg_attendee_id,reg_order_id FROM vendor_allocations WHERE application_id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            if not row or row[1] not in ("allocated","published") or match["total_minor"]!=row[0]:return "reference-conflict"
            if row[3] is not None:return "reference-linked" if tuple(row[2:])==(attendee,order) else "reference-conflict"
            if db.execute("SELECT 1 FROM vendor_allocations WHERE reg_order_id=?",(order,)).fetchone():return "reference-conflict"
            db.execute("UPDATE vendor_allocations SET reg_attendee_id=?,reg_order_id=? WHERE application_id=?",(attendee,order,application))
            self.authority.audit(db,p,scope,ACTION,application)
            return "reference-linked"

    def publish(self,token,scope,application):
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,application,"vendor")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,application,"vendor")
            row=db.execute("SELECT fee_minor,state FROM vendor_allocations WHERE application_id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            # The exact existing allocation state is a read-only receipt,
            # not a claim that its public directory is still open. Closure
            # prevents new publications without erasing recorded ones.
            if row and row[1]=="published":return "published"
            if not db.execute("SELECT 1 FROM editions WHERE id=? AND org_id=? AND state='published'",(scope.edition_id,scope.org_id)).fetchone():return "event-unpublished"
            if not row:return "not-found"
            # A confirmed order reference does not establish non-refunded settlement.
            if row[0]>0:return "settlement-verification-required"
            if row[1]!="allocated":return "denied"
            db.execute("UPDATE vendor_allocations SET state='published' WHERE application_id=?",(application,))
            self.authority.audit(db,p,scope,ACTION,application);return "published"

    def cancel(self,token,scope,application):
        p=self.authority.authenticate(token);self.authority.require(p,scope,ACTION,application,"vendor")
        with self.store.transaction() as db:
            row=db.execute("SELECT reg_order_id,state FROM vendor_allocations WHERE application_id=? AND org_id=? AND edition_id=?",(application,scope.org_id,scope.edition_id)).fetchone()
            if not row:return "not-found"
            if row[0] is not None:return "reg-reconciliation-required"
            if row[1]=="cancelled":return "cancelled"
            db.execute("UPDATE vendor_allocations SET state='cancelled' WHERE application_id=?",(application,))
            self.authority.audit(db,p,scope,ACTION,application);return "cancelled"
