"""Fresh, self-only, event-scoped grant projection for Website editorial authority."""
from pathlib import Path
from time import time
from lfc_foundation.data import LocalStore,StoreConfig
from ..domain import DomainError,EventScope,verify_schema
from ..identity import StaffAuthority

ACTIONS=frozenset(("website.content.edit","website.content.publish"))


class WebsiteGrantProvider:
    def __init__(self,root:Path,trust,introspector,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute() or trust.realm!="staff":
            raise DomainError("TEST_WEBSITE_GRANTS_REQUIRED")
        self.root,self.trust,self.introspector,self.clock=root,trust,introspector,clock

    def get(self,token,org,event):
        try:
            scope=EventScope(org,event)
            if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                auth=StaffAuthority(store,self.trust,self.introspector,clock=self.clock)
                p=auth.authenticate(token);now=int(self.clock())
                grants=[g for g in auth.directory.grants(p,scope) if g.action in ACTIONS and g.action in p.scopes
                        and not g.revoked and g.expires_at>now]
                if not grants:return 403,{"code":"DENIED"}
                return 200,{"org_id":org,"event_id":event,"actor_id":p.actor_id,"issuer":p.issuer,"subject":p.subject,
                            "as_of_epoch":now,"expires_at_epoch":p.expires_at,
                            "grants":[{"action":g.action,"effect":g.effect,"expires_at":min(g.expires_at,p.expires_at)}
                                      for g in sorted(grants,key=lambda g:(g.action,g.effect))]}
        except DomainError:return 403,{"code":"DENIED"}
        except Exception:return 503,{"code":"UNAVAILABLE"}
