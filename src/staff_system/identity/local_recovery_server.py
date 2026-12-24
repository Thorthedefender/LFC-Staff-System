"""Optional distinct private loopback recovery providers for ordinary Staff.

Native and account-only browser use independent listener types. Default
credential listeners do not mount either recovery route.
"""
from pathlib import Path
from importlib.resources import files
from time import time
import json
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import SecretValue
from ..domain import DomainError
from .local_credentials import LocalStaffCredentials,AUDIENCES,BROWSER_CLIENT,ISSUER,ACR
from .local_recovery import LocalStaffRecovery,RECOVERY_SECONDS
from .local_server import LocalCredentialServer,Handler,_secret,MAX_BODY

NATIVE_PREFIX="/local-staff-recovery/v1/"
BROWSER_PREFIX="/local-staff-browser-recovery/v1/"
FIELDS={"issue":{"client","current_password","otp"},
        "recover":{"client","handle","recovery_code","new_password","otp"}}
UNAUTHENTICATED={"recover"}


def _contract():
    return {"version":"1.0.0","provider":"LFC-Staff-System","profile":"test","issuer":ISSUER,"mfa_acr":ACR,
            "native":{"path":NATIVE_PREFIX+"{command}","clients":sorted(AUDIENCES)},
            "browser":{"path":BROWSER_PREFIX+"{command}","clients":[BROWSER_CLIENT]},
            "commands":{name:{"authentication":("exact-client-bearer-current-password-fresh-existing-totp" if name=="issue"
                       else "exact-client-one-use-recovery-code-fresh-existing-totp"),"fields":sorted(fields),"success":200}
                       for name,fields in FIELDS.items()},"code_seconds":RECOVERY_SECONDS,"code_bits":256,
            "one_active_code_per_account":True,"body_max_bytes":MAX_BODY,"mfa_reset":False,
            "role_management":False,"revoke_all_account_sessions_on_recovery":True,"production_authorized":False}


class _RecoveryProvider:
    clients=()

    def __init__(self,root:Path,key,*,profile,clock=time):
        if (profile!="test" or not isinstance(root,Path) or not root.is_absolute()
                or type(key) is not SecretValue or len(key.reveal_bytes())!=32):
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        if json.loads(files("staff_system.identity").joinpath("local-recovery-v1.json").read_text())!=_contract():
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        if not (root/"staff.sqlite3").is_file():raise DomainError("STAFF_TEST_STORE_REQUIRED")
        with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
            LocalStaffCredentials(store,key,clock=clock)
        self.root,self.key,self.clock=root,key,clock

    def invoke(self,command,body,token):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:
            return 400,{"code":"INVALID_REQUEST"}
        if (command in UNAUTHENTICATED)!=(token is None) or body["client"] not in self.clients:
            return 403,{"code":"DENIED"}
        try:
            if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                recovery=LocalStaffRecovery(store,self.key,clock=self.clock)
                if command=="issue":
                    result=recovery.issue(token,body["client"],_secret(body["current_password"]),_secret(body["otp"]))
                    return 200,{"client":result.client,"recovery_code":result.code.reveal_text(),"expires_at_epoch":result.expires_at}
                recovery.recover(body["handle"],body["client"],_secret(body["recovery_code"]),_secret(body["new_password"]),_secret(body["otp"]))
                return 200,{"state":"password-recovered","login_required":True}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="LOCAL_CREDENTIAL_DENIED" else (503,{"code":"UNAVAILABLE"})
        except (DataError,ValueError,TypeError,RuntimeError,OSError):return 503,{"code":"UNAVAILABLE"}


class NativeRecoveryProvider(_RecoveryProvider):
    clients=tuple(AUDIENCES)


class BrowserRecoveryProvider(_RecoveryProvider):
    clients=(BROWSER_CLIENT,)


class _NativeHandler(Handler):
    prefix,fields,unauthenticated=NATIVE_PREFIX,FIELDS,UNAUTHENTICATED


class _BrowserHandler(Handler):
    prefix,fields,unauthenticated=BROWSER_PREFIX,FIELDS,UNAUTHENTICATED


class NativeRecoveryServer(LocalCredentialServer):
    provider_type=NativeRecoveryProvider
    def handler_type(self):return _NativeHandler


class BrowserRecoveryServer(LocalCredentialServer):
    provider_type=BrowserRecoveryProvider
    def handler_type(self):return _BrowserHandler
