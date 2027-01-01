"""Scoped Staff aggregate; never exposes identities, narratives, applications or raw records."""
from datetime import datetime,timezone
from importlib.resources import files
import json
from pathlib import Path
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.diagnostic import SqliteAudit,AuditRecord
from lfc_foundation.identity import IdentityError
from lfc_foundation.permissions import OwnerSummaryAuthority
from lfc_foundation.values import format_timestamp,new_id
from ..domain import verify_schema
from .. import VERSION


class OwnerSummaryProvider:
    def __init__(self,root,authority,*,profile):
        if profile!="test" or type(authority) is not OwnerSummaryAuthority or authority.provider!="LFC-Staff-System" or not isinstance(root,Path) or not root.is_absolute():
            raise ValueError("Explicit owning test summary required")
        self.root,self.authority=root,authority
        self.contract=compile_contract(json.loads(files("staff_system.summary").joinpath("owner-summary-v1.json").read_text()))

    def summary(self,token,org,event):
        try:p=self.authority.require(token,org,event)
        except IdentityError:return 403,{"code":"DENIED"}
        if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                with store.transaction() as db:
                    row=db.execute("SELECT state,revision FROM editions WHERE org_id=? AND id=?",(org,event)).fetchone()
                    if not row:return 404,{"code":"NOT_FOUND"}
                    def count(sql):return db.execute(sql,(org,event)).fetchone()[0]
                    stamp=format_timestamp(datetime.fromtimestamp(int(self.authority.clock()),timezone.utc))
                    result={"provider":"LFC-Staff-System","provider_version":VERSION,"contract_version":"1.0.0","org_id":org,"event_id":event,"as_of":stamp,"event_state":row[0],"event_revision":row[1],
                        "active_staff":count("SELECT count(*) FROM staff_memberships WHERE org_id=? AND edition_id=? AND state='active'"),
                        "shift_count":count("SELECT count(*) FROM staff_shifts WHERE org_id=? AND edition_id=?"),
                        # Match the owning attendance roster's active-member
                        # boundary. Historical offboarded assignments remain
                        # stored but cannot fill current staffing coverage.
                        "shift_assignments":count("SELECT count(*) FROM staff_shift_assignments a "
                            "JOIN staff_memberships m ON m.id=a.membership_id AND m.org_id=a.org_id AND m.edition_id=a.edition_id "
                            "JOIN staff_identities i ON i.actor_id=m.actor_id "
                            "WHERE a.org_id=? AND a.edition_id=? AND m.state='active' AND i.active=1"),
                        # Match the owning review queue's active-membership
                        # boundary. An offboarded person's request remains in
                        # history but is not pending operational work.
                        "volunteer_pending":count("SELECT count(*) FROM staff_volunteer_requests r "
                            "JOIN staff_memberships m ON m.id=r.membership_id AND m.org_id=r.org_id AND m.edition_id=r.edition_id "
                            "WHERE r.org_id=? AND r.edition_id=? AND r.state='pending' AND m.state='active'"),
                        "panel_pending":count("SELECT count(*) FROM panel_applications WHERE org_id=? AND edition_id=? AND state='pending'"),
                        "panel_approved":count("SELECT count(*) FROM panel_applications WHERE org_id=? AND edition_id=? AND state='approved'"),
                        "vendor_pending":count("SELECT count(*) FROM vendor_applications WHERE org_id=? AND edition_id=? AND state='pending'"),
                        "vendor_approved":count("SELECT count(*) FROM vendor_applications WHERE org_id=? AND edition_id=? AND state='approved'"),
                        "program_published":count("SELECT count(*) FROM program_items WHERE org_id=? AND edition_id=? AND state='published'")}
                    validate_payload(self.contract.operation("getOwnerSummary").responses["200"],result)
                    SqliteAudit(db,"LFC-Staff-System").append(AuditRecord(new_id(),"LFC-Staff-System",self.authority.action,p.actor_id,org,event,event,new_id(),stamp,"allowed","AUTHORIZED"))
                    return 200,result
        except Exception:return 503,{"code":"UNAVAILABLE"}
