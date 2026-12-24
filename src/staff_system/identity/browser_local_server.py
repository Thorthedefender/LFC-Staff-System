"""Separate verified loopback Staff account-only browser upstream.

The Website server, not the public browser, holds the owning bearer.
No browser Origin or cookie may reach this provider.
"""
from importlib.resources import files
from pathlib import Path
from time import time
import json
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import SecretValue
from ..domain import DomainError
from .local_credentials import ISSUER,ACR,ACCESS_SECONDS,BROWSER_CLIENT,BROWSER_AUDIENCE,BROWSER_SCOPE
from .browser_credentials import BrowserStaffCredentials
from .local_server import LocalCredentialServer,Handler,_secret,MAX_BODY

PREFIX="/local-staff-browser/v1/"
FIELDS={"login":{"handle","password","otp"},"account":set(),"logout":set(),
        "change-password":{"current_password","new_password","otp"}}
ACCOUNT_FIELDS={"actor_id","handle","client","audience","org_id","event_id","role","expires_at"}
UNAUTHENTICATED={"login"}


class BrowserCredentialProvider:
    def __init__(self,root:Path,key,*,profile,clock=time):
        if (profile!="test" or not isinstance(root,Path) or not root.is_absolute()
                or type(key) is not SecretValue or len(key.reveal_bytes())!=32):
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        self.root,self.key,self.clock=root,key,clock
        contract=json.loads(files("staff_system.identity").joinpath("browser-local-credentials-v1.json").read_text())
        if contract!={"version":"1.0.0","provider":"LFC-Staff-System","profile":"test","path":PREFIX+"{command}",
                "issuer":ISSUER,"mfa_acr":ACR,"client":BROWSER_CLIENT,"audience":BROWSER_AUDIENCE,
                "scope":BROWSER_SCOPE,"access_seconds":ACCESS_SECONDS,
                "commands":{name:sorted(fields) for name,fields in FIELDS.items()},
                "account_fields":sorted(ACCOUNT_FIELDS),"body_max_bytes":MAX_BODY,"enrollment_exposed":False,
                "operations_authorized":False,"production_authorized":False}:
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        if not (root/"staff.sqlite3").is_file():raise DomainError("STAFF_TEST_STORE_REQUIRED")
        with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
            BrowserStaffCredentials(store,key,clock=clock)

    def invoke(self,command,body,token):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:
            return 400,{"code":"INVALID_REQUEST"}
        if (command in UNAUTHENTICATED)!=(token is None):return 403,{"code":"DENIED"}
        try:
            if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                local=BrowserStaffCredentials(store,self.key,clock=self.clock)
                if command=="login":
                    grant=local.login(body["handle"],_secret(body["password"]),_secret(body["otp"]))
                    return 200,{"access_token":grant.token,"client":grant.client,"expires_at_epoch":grant.expires_at}
                if command=="account":return 200,local.account(token)
                if command=="logout":
                    local.logout(token);return 200,{"state":"closed"}
                if command=="change-password":
                    local.change_password(token,_secret(body["current_password"]),_secret(body["new_password"]),_secret(body["otp"]))
                    return 200,{"state":"password-changed","login_required":True}
                return 404,{"code":"NOT_FOUND"}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="LOCAL_CREDENTIAL_DENIED" else (503,{"code":"UNAVAILABLE"})
        except (DataError,ValueError,TypeError,RuntimeError,OSError):
            return 503,{"code":"UNAVAILABLE"}


class BrowserHandler(Handler):
    prefix,fields,unauthenticated=PREFIX,FIELDS,UNAUTHENTICATED


class BrowserCredentialServer(LocalCredentialServer):
    provider_type=BrowserCredentialProvider

    def handler_type(self):return BrowserHandler
