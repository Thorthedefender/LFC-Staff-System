"""Account-only owning Staff browser proof, never native/operations authority."""
from time import time
from .local_credentials import (
    LocalStaffCredentials, BROWSER_CLIENT, BROWSER_AUDIENCE, BROWSER_SCOPE, ROLES, _deny,
)
from ..domain import EventScope


class BrowserStaffCredentials:
    def __init__(self,store,key,*,clock=time):
        self.core=LocalStaffCredentials(store,key,clock=clock)

    def login(self,handle,password,code):
        return self.core._login(handle,password,code,BROWSER_CLIENT)

    def account(self,token):
        core=self.core;now=core._now();result=None
        # One owning transaction observes the token, current membership,
        # role epoch and nonexpired ordinary grants together. No caller scope.
        with core.store.transaction() as db:
            row=core._live(db,token,BROWSER_CLIENT,now)
            if row is not None and row[4]==BROWSER_SCOPE:
                actor,_,_,expires,_=row
                own=db.execute("""SELECT c.handle,m.id,m.org_id,m.edition_id,m.role
                    FROM staff_local_credentials c JOIN staff_memberships m
                    ON m.id=c.invite_id AND m.actor_id=c.actor_id
                    WHERE c.actor_id=? AND m.state='active'""",(actor,)).fetchone()
                if own is not None:
                    handle,member,org,event,role=own
                    if role in ROLES and core._scopes(db,member,role,now):
                        scope=EventScope(org,event)
                        result={"actor_id":actor,"handle":handle,"client":BROWSER_CLIENT,"audience":BROWSER_AUDIENCE,
                                "org_id":scope.org_id,"event_id":scope.edition_id,"role":role,"expires_at":expires}
        if result is None:_deny()
        return result

    def logout(self,token):
        return self.core._logout(token,BROWSER_CLIENT)

    def change_password(self,token,current,new,code):
        return self.core._change_password(token,BROWSER_CLIENT,current,new,code)
