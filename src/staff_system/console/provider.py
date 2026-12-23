"""Actual Staff owning console API; fresh provider action checks remain mandatory."""
from pathlib import Path
from time import time
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import SecretValue
from ..domain import DomainError,EventScope,verify_schema
from ..identity import StaffAuthority
from ..identity.native_staff import STAFF_ANDROID,REG_ANDROID,ANDROID_ROUTE,LEGACY_ROUTE,ScopedAudienceProof
from ..incidents import Incidents
from ..integration.desk_client import RegDeskClient,StaffDesk,OPERATIONS
from ..finance import StaffFinance
from .commands import LOCAL,FIELDS,ANDROID_COMMANDS,ANDROID_ONLY_FIELDS,ROLE_COMMANDS
from ..logistics.dashboard import Dashboard
from ..logistics.workboard import Workboard
from .views import program_admin,vendor_admin
from .session import session_context


class ConsoleProvider:
    def __init__(self,root:Path,trust,introspector,*,profile,clock=time,reg_trust=None,reg_introspector=None,reg_client=None,incident_keys=None):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute() or trust.realm!="staff":
            raise DomainError("TEST_CONSOLE_REQUIRED")
        if reg_client is not None and (type(reg_client) is not RegDeskClient or reg_client.api_version not in ("1.1.0","1.2.0") or reg_trust is None or reg_introspector is None):
            raise DomainError("REG_CONSOLE_CONFIG_INVALID")
        self.route=ANDROID_ROUTE if trust.audience==STAFF_ANDROID else LEGACY_ROUTE
        native=self.route==ANDROID_ROUTE
        if reg_client is not None and (reg_client.native!=native or (reg_trust.audience==REG_ANDROID)!=native):raise DomainError("REG_CONSOLE_CLIENT_LANE_DENIED")
        self.root,self.trust,self.introspector,self.clock=root,trust,ScopedAudienceProof(trust,introspector,STAFF_ANDROID),clock
        self.reg_trust,self.reg_introspector,self.reg_client=reg_trust,ScopedAudienceProof(reg_trust,reg_introspector,REG_ANDROID) if reg_trust is not None else None,reg_client
        self.keys=incident_keys or {}

    def invoke(self,token,reg_token,org,event,command,body):
        if self.route==ANDROID_ROUTE and command not in ANDROID_COMMANDS:return 404,{"code":"NOT_FOUND"}
        if command in ROLE_COMMANDS and reg_token is not None:return 403,{"code":"DENIED"}
        expected=ANDROID_ONLY_FIELDS.get(command) if self.route==ANDROID_ROUTE and command in ANDROID_ONLY_FIELDS else FIELDS.get(command)
        if expected is None or type(body) is not dict or set(body)!=set(expected):
            return 400,{"code":"INVALID_REQUEST"}
        if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            scope=EventScope(org,event)
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                authority=StaffAuthority(store,self.trust,self.introspector,clock=self.clock)
                if command in LOCAL:
                    cls,method,fields=LOCAL[command]
                    result=getattr(cls(authority),method)(token,scope,*(body[k] for k in fields))
                    if command in ("invite-request","hr-invite-request") and type(result) is str and len(result)==36:
                        result={"request_id":result,"state":"pending"}
                    if command in ("invite-issue","hr-invite-issue") and result is not None and type(result) is not str:
                        # Protected test receipt only, no external notification.
                        result={"membership_id":result.membership_id,"invitation":result.secret}
                elif command=="session-info":result=session_context(authority,token,scope)
                elif command=="operations-dashboard":result=Dashboard(authority).view(token,scope)
                elif command=="task-advance":
                    result=Workboard(authority).advance(token,scope,body["task"],body["expected"],body["target"])
                    if result in ("unavailable","conflict"):return 409,{"code":result}
                elif command=="event-publish":result=authority.publish_edition(token,scope,body["revision"])
                elif command=="offboard":result=authority.offboard(token,scope,body["membership_id"])
                elif command=="program-admin":result=program_admin(authority,token,scope)
                elif command=="vendor-admin":result=vendor_admin(authority,token,scope)
                elif command.startswith("incident-"):
                    key=self.keys.get((org,event))
                    if type(key) is not SecretValue:return 503,{"code":"UNAVAILABLE"}
                    incidents=Incidents(authority,scope,key)
                    if command=="incident-report":result=incidents.report(token,body["incident"],body["severity"],body["summary"],body["detail"])
                    elif command=="incident-read":result=incidents.read(token,body["incident"])
                    elif command=="incident-queue":result={"incidents":incidents.queue(token,limit=body["limit"])}
                    else:result=incidents.transition(token,body["incident"],body["revision"],body["target"])
                else:
                    if self.reg_client is None:return 503,{"code":"REG_UNAVAILABLE"}
                    if type(reg_token) is not str or not reg_token:return 403,{"code":"REG_PROOF_REQUIRED"}
                    st,rt=SecretValue(token.encode()),SecretValue(reg_token.encode())
                    desk=StaffDesk(authority,self.reg_trust,self.reg_introspector,self.reg_client)
                    if command=="desk":
                        if body["action"] not in OPERATIONS or (self.route==ANDROID_ROUTE and body["action"] not in ("lookup","checkin","reissue")):return 400,{"code":"INVALID_REQUEST"}
                        result=desk.invoke(st,rt,scope,body["action"],body["resource"],body["body"],body["operation_id"])
                    elif command=="finance":result=StaffFinance(desk).reconciliation(st,rt,scope)
                    else:result=StaffFinance(desk).verify_vendor(st,rt,scope,body["application"])
                if command.startswith("hr-") and result=="conflict":return 409,{"code":"conflict"}
                if result is None:return 404,{"code":"NOT_FOUND"}
                if result=="denied":return 403,{"code":"DENIED"}
                if type(result) is list:result={"items":result}
                if type(result) is str:result={"state":result}
                return 200,result
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if ("DENIED" in str(exc) or "PROOF_MISMATCH" in str(exc)) else (400,{"code":"INVALID_REQUEST"})
        except DataError as exc:
            if isinstance(exc.__cause__,DomainError) and "DENIED" in str(exc.__cause__):return 403,{"code":"DENIED"}
            return 503,{"code":"UNAVAILABLE"}
        except (ValueError,TypeError,KeyError):return 400,{"code":"INVALID_REQUEST"}
