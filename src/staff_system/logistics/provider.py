"""Owning authenticated operations API; no cross-service database access."""
from pathlib import Path
from time import time
from lfc_foundation.data import LocalStore, StoreConfig, DataError
from ..domain import DomainError, EventScope, verify_schema
from ..identity import StaffAuthority
from .inventory import Inventory
from .workboard import Workboard
from .dashboard import Dashboard

COMMANDS = {
    "item-create": (Inventory,"create",("item","dept","name","amount")),
    "equipment-checkout": (Inventory,"checkout",("loan","item","membership","amount")),
    "equipment-return": (Inventory,"return_loan",("loan",)),
    "task-create": (Workboard,"create_task",("task","dept","assignee","title")),
    "task-advance": (Workboard,"advance",("task","expected","target")),
    "announcement-publish": (Workboard,"announce",("announcement","title","body")),
    "announcement-retract": (Workboard,"retract",("announcement",)),
}


class LogisticsProvider:
    def __init__(self,root:Path,trust,introspector,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute():
            raise DomainError("TEST_LOGISTICS_REQUIRED")
        self.root,self.trust,self.introspector,self.clock=root,trust,introspector,clock

    def invoke(self,token,org,event,command=None,payload=None):
        if command is not None:
            spec=COMMANDS.get(command)
            if not spec or type(payload) is not dict or set(payload)!=set(spec[2]):
                return 400,{"code":"INVALID_REQUEST"}
        try:
            scope=EventScope(org,event)
            if not (self.root/"staff.sqlite3").is_file():
                return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                auth=StaffAuthority(store,self.trust,self.introspector,clock=self.clock)
                if command is None:
                    return 200,Dashboard(auth).view(token,scope)
                cls,method,fields=spec
                result=getattr(cls(auth),method)(token,scope,*(payload[k] for k in fields))
                if result=="denied":return 403,{"code":"DENIED"}
                if result in ("unavailable","conflict","insufficient"):return 409,{"code":result}
                return 200,{"state":result}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if "DENIED" in str(exc) else (400,{"code":"INVALID_REQUEST"})
        except DataError as exc:
            if isinstance(exc.__cause__,DomainError) and "DENIED" in str(exc.__cause__):
                return 403,{"code":"DENIED"}
            return 503,{"code":"UNAVAILABLE"}
        except (ValueError,TypeError):
            return 400,{"code":"INVALID_REQUEST"}
