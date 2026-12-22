"""Fresh, exact Reg settlement/report calls and reference-only vendor review receipts."""
from hashlib import sha256
from datetime import datetime,timezone
from lfc_foundation.values import new_id,parse_id,parse_timestamp,encode_canonical
from lfc_foundation.security import SecretValue
from ..domain import DomainError
from ..integration.desk_client import StaffDesk


class StaffFinance:
    def __init__(self,desk):
        if type(desk) is not StaffDesk or desk.client.api_version not in ("1.1.0","1.2.0"):
            raise DomainError("REG_FINANCE_CONTRACT_REQUIRED")
        self.desk,self.authority,self.store=desk,desk.authority,desk.store

    def reconciliation(self,staff,reg,scope):
        result=self.desk.invoke(staff,reg,scope,"reconciliation",scope.edition_id,{},new_id())
        if result.get("delivery")!="responded" or type(result.get("result")) is not dict:return {"state":"unavailable"}
        report=result["result"]
        if not self._fresh(report["as_of"]):return {"state":"unavailable"}
        return {"state":"current","report":report}

    def _fresh(self,stamp):
        now=datetime.fromtimestamp(self.authority.now(),tz=timezone.utc)
        age=(now-parse_timestamp(stamp)).total_seconds()
        return 0<=age<=5

    def verify_vendor(self,staff,reg,scope,application):
        """No paid publication based on an order-state inference or stale snapshot."""
        if type(staff) is not SecretValue or type(reg) is not SecretValue:raise DomainError("FINANCE_PROOFS_REQUIRED")
        parse_id(application)
        p=self.authority.authenticate(staff.reveal_text())
        self.authority.require(p,scope,"staff.vendor.manage",application,"vendor")
        row=self.store.connection.execute("SELECT fee_minor,reg_order_id,state FROM vendor_allocations WHERE application_id=? AND org_id=? AND edition_id=?",
                                          (application,scope.org_id,scope.edition_id)).fetchone()
        if not row or row[0]<=0 or row[1] is None or row[2]!="allocated":return "unavailable"
        fee,order,_=row;operation=new_id()
        result=self.desk.invoke(staff,reg,scope,"settlement-status",order,{},operation)
        proof=result.get("result");state="unknown";digest=stamp=None
        if result.get("delivery")=="responded" and type(proof) is dict and proof["order_id"]==order and self._fresh(proof["as_of"]):
            digest=sha256(encode_canonical(proof)).hexdigest();stamp=proof["as_of"]
            eligible=(proof["verified"] is True and proof["nonrefunded_settlement"] is True and proof["currency"]=="USD"
                      and proof["total_minor"]==fee==proof["captured_minor"] and proof["refunded_minor"]==0
                      and proof["refund_pending"] is False and proof["payment_state"]=="captured" and proof["order_state"]=="confirmed")
            state="eligible-review" if eligible else "denied"
        with self.store.transaction() as db:
            self.authority.require(p,scope,"staff.vendor.manage",application,"vendor")
            current=db.execute("SELECT fee_minor,reg_order_id,state FROM vendor_allocations WHERE application_id=? AND org_id=? AND edition_id=?",
                               (application,scope.org_id,scope.edition_id)).fetchone()
            if current!=row:return "conflict"
            db.execute("INSERT INTO vendor_settlement_checks VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (operation,scope.org_id,scope.edition_id,application,order,p.actor_id,state,digest,stamp,self.authority.now()))
            self.authority.audit(db,p,scope,"staff.vendor.manage",application)
        return state
