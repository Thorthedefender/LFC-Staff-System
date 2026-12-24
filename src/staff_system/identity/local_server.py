"""Explicit private loopback HTTPS login for invited synthetic Staff accounts.

Never expose this issuer as a public listener, allow browser cross-origin
credential submission, or auto-initialize owning databases.
"""
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from time import time
import re
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import TlsServerPolicy,SecretValue
from lfc_foundation.values import decode_canonical,encode_canonical
from ..domain import DomainError
from .local_credentials import LocalStaffCredentials,ISSUER,ACR,AUDIENCES,ACCESS_SECONDS
from importlib.resources import files
import json

PREFIX="/local-staff/v1/"
FIELDS={
    "login":{"handle","password","otp","client"},
    "account":{"client"},
    "logout":{"client"},
    "change-password":{"client","current_password","new_password","otp"},
}
UNAUTHENTICATED={"login"}
MAX_BODY=4096
_TOKEN=re.compile(r"Bearer ([A-Za-z0-9_-]{43})")


def _secret(value):
    if type(value) is not str:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    try:return SecretValue(value.encode("utf-8"))
    except (ValueError,UnicodeError,RuntimeError):raise DomainError("LOCAL_CREDENTIAL_DENIED") from None


class LocalCredentialProvider:
    def __init__(self,root:Path,key,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute():
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        if type(key) is not SecretValue or len(key.reveal_bytes())!=32:
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        self.root,self.key,self.clock=root,key,clock
        contract=json.loads(files("staff_system.identity").joinpath("local-credentials-v1.json").read_text())
        if contract!={"version":"1.1.0","provider":"LFC-Staff-System","profile":"test",
            "path":PREFIX+"{command}","issuer":ISSUER,"mfa_acr":ACR,"client_audiences":AUDIENCES,
            "access_seconds":ACCESS_SECONDS,"commands":{name:sorted(fields) for name,fields in FIELDS.items()},
            "body_max_bytes":MAX_BODY,"enrollment_exposed":False,"production_authorized":False}:
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        if not (root/"staff.sqlite3").is_file():raise DomainError("STAFF_TEST_STORE_REQUIRED")
        with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
            LocalStaffCredentials(store,key,clock=clock)

    def invoke(self,command,body,token):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:
            return 400,{"code":"INVALID_REQUEST"}
        if (command in UNAUTHENTICATED)!=(token is None):return 403,{"code":"DENIED"}
        try:
            if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                local=LocalStaffCredentials(store,self.key,clock=self.clock)
                if command=="login":
                    grant=local.login(body["handle"],_secret(body["password"]),_secret(body["otp"]),body["client"])
                    return 200,{"access_token":grant.token,"client":grant.client,"expires_at_epoch":grant.expires_at}
                if command=="account":return 200,local.account(token,body["client"])
                if command=="logout":
                    local.logout(token,body["client"]);return 200,{"state":"closed"}
                if command=="change-password":
                    local.change_password(token,body["client"],_secret(body["current_password"]),_secret(body["new_password"]),_secret(body["otp"]))
                    return 200,{"state":"password-changed","login_required":True}
                return 404,{"code":"NOT_FOUND"}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="LOCAL_CREDENTIAL_DENIED" else (503,{"code":"UNAVAILABLE"})
        except (DataError,ValueError,TypeError,RuntimeError,OSError):
            return 503,{"code":"UNAVAILABLE"}


class LocalCredentialServer(HTTPServer):
    provider_type=LocalCredentialProvider

    def handler_type(self):return Handler

    # Single-threaded and bounded handshake/body timeout limits concurrent KDF
    # work on the TEST bench. Owning persistent rate budget is separate.
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not self.provider_type or type(tls) is not TlsServerPolicy:
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        self.provider,self.tls=provider,tls.context()
        super().__init__(("127.0.0.1",port),self.handler_type())
        self.authority=f"127.0.0.1:{self.server_port}"

    def get_request(self):
        sock,address=super().get_request()
        sock.settimeout(4)
        try:return self.tls.wrap_socket(sock,server_side=True),address
        except BaseException:sock.close();raise

    def handle_error(self,request,client_address):pass


class Handler(BaseHTTPRequestHandler):
    prefix,fields,unauthenticated=PREFIX,FIELDS,UNAUTHENTICATED
    def log_message(self,*args):pass

    def respond(self,status,value):
        raw=encode_canonical(value)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Connection","close")
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(raw)
        self.close_connection=True

    def do_POST(self):
        if (self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[self.server.authority]
                or any(self.headers.get_all(k) is not None for k in ("Cookie","Origin","Referer","Forwarded","X-Real-IP","Proxy-Authorization","Sec-Fetch-Site","Sec-Fetch-Mode","Transfer-Encoding"))
                or any(k.lower().startswith("x-forwarded-") for k in self.headers.keys())):
            return self.respond(403,{"code":"DENIED"})
        if not self.path.startswith(self.prefix) or self.path[len(self.prefix):] not in self.fields:
            return self.respond(404,{"code":"NOT_FOUND"})
        command=self.path[len(self.prefix):]
        headers=self.headers.get_all("Authorization",[])
        if command in self.unauthenticated:
            if headers:return self.respond(403,{"code":"DENIED"})
            token=None
        else:
            if len(headers)!=1 or not _TOKEN.fullmatch(headers[0]):return self.respond(403,{"code":"DENIED"})
            token=_TOKEN.fullmatch(headers[0]).group(1)
        if self.headers.get_all("Content-Type")!=["application/json"] or len(self.headers.get_all("Content-Length",[]))!=1:
            return self.respond(400,{"code":"INVALID_REQUEST"})
        try:
            length=self.headers["Content-Length"]
            if not re.fullmatch(r"[0-9]{1,4}",length) or not 1<=int(length)<=MAX_BODY:raise ValueError
            raw=self.rfile.read(int(length))
            if len(raw)!=int(length):raise ValueError
            value=decode_canonical(raw)
        except (ValueError,OSError):return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,result=self.server.provider.invoke(command,value,token)
        except Exception:status,result=503,{"code":"UNAVAILABLE"}
        self.respond(status,result)

    def do_GET(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_HEAD=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_GET

    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
