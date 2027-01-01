"""Staff-owned scoped quantity and equipment checkout/return ledger."""
from lfc_foundation.values import parse_id
from ..domain import DomainError
from ..domain.model import label
from .common import active_edition, department, member, quantity

ACTION = "staff.inventory.manage"


class Inventory:
    def __init__(self, authority):
        self.authority,self.store = authority,authority.store

    def create(self, token, scope, item, dept, name, amount):
        parse_id(item); label(name); quantity(amount)
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,ACTION,item,"inventory")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,item,"inventory")
            old=db.execute("SELECT org_id,edition_id,department_id,name,total FROM logistics_items WHERE id=?",(item,)).fetchone()
            values=(scope.org_id,scope.edition_id,dept,name,amount)
            # A global ID collision must not disclose another edition's stock.
            if old and tuple(old[:2])!=values[:2]:return "unavailable"
            # An exact committed retry acknowledges the same stock record.
            # Event closure still prohibits new inventory or changed facts.
            if old and tuple(old)==values:return "created"
            if not active_edition(db,scope) or not department(db,scope,dept):
                return "unavailable"
            if old:return "conflict"
            db.execute("INSERT INTO logistics_items VALUES(?,?,?,?,?,?)",(item,*values))
            self.authority.audit(db,p,scope,ACTION,item)
            return "created"

    def checkout(self, token, scope, loan, item, membership, amount):
        parse_id(loan);parse_id(item);quantity(amount)
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,ACTION,item,"inventory")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,item,"inventory")
            values=(scope.org_id,scope.edition_id,item,membership,amount)
            old=db.execute("SELECT org_id,edition_id,item_id,membership_id,quantity,state FROM logistics_loans WHERE id=?",(loan,)).fetchone()
            if old:
                if tuple(old[:2])!=values[:2]:return "unavailable"
                return old[-1] if tuple(old[:-1])==values else "conflict"
            if not active_edition(db,scope) or not member(db,scope,membership):return "unavailable"
            row=db.execute("SELECT total FROM logistics_items WHERE id=? AND org_id=? AND edition_id=?",(item,scope.org_id,scope.edition_id)).fetchone()
            if not row:return "unavailable"
            used=db.execute("SELECT coalesce(sum(quantity),0) FROM logistics_loans WHERE item_id=? AND state='checked-out'",(item,)).fetchone()[0]
            if used+amount>row[0]:return "insufficient"
            db.execute("INSERT INTO logistics_loans VALUES(?,?,?,?,?,?,?, ?,NULL)",(loan,*values,"checked-out",self.authority.now()))
            self.authority.audit(db,p,scope,ACTION,loan)
            return "checked-out"

    def return_loan(self, token, scope, loan):
        parse_id(loan)
        p=self.authority.authenticate(token)
        self.authority.require(p,scope,ACTION,loan,"inventory")
        with self.store.transaction() as db:
            self.authority.require(p,scope,ACTION,loan,"inventory")
            row=db.execute("SELECT state FROM logistics_loans WHERE id=? AND org_id=? AND edition_id=?",(loan,scope.org_id,scope.edition_id)).fetchone()
            if not row:return "unavailable"
            if row[0]=="returned":return "returned"
            db.execute("UPDATE logistics_loans SET state='returned',returned_at=? WHERE id=?",(self.authority.now(),loan))
            self.authority.audit(db,p,scope,ACTION,loan)
            return "returned"
