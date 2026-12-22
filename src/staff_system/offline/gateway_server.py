"""TLS loopback test transport, strict framing and dual proof, no logs."""
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,re
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import decode_canonical
from .gateway import OfflineGateway
ROUTE=re.compile(r"/(staff|android-staff)/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/offline-console/([a-f0-9-]{36})/(enroll|lease|sync|revoke)")

class OfflineGatewayServer(HTTPServer):
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not OfflineGateway or type(tls) is not TlsServerPolicy:raise ValueError("TEST_GATEWAY_REQUIRED")
        self.provider=provider;super().__init__(("127.0.0.1",port),Handler)
        try:self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:self.server_close();raise
    def get_request(self):
        sock,address=super().get_request();sock.settimeout(3);return sock,address

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,status,value):
        raw=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(raw)));self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(raw)
        self.close_connection=True
    def do_POST(self):
        match=ROUTE.fullmatch(self.path)
        if not match or match.group(1)!=self.server.provider.route:return self.respond(404,{"code":"NOT_FOUND"})
        st=self.headers.get("Authorization","");rt=self.headers.get("X-LFC-Reg-Proof","")
        if len(self.headers.get_all("Authorization",[]))!=1 or len(self.headers.get_all("X-LFC-Reg-Proof",[]))!=1 or not st.startswith("Bearer ") or not rt or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        try:
            if self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Type")!="application/json" or len(self.headers.get_all("Content-Length",[]))!=1:raise ValueError
            n=int(self.headers["Content-Length"])
            if not 0<n<=8192:raise ValueError
            raw=self.rfile.read(n)
            if len(raw)!=n:raise ValueError
            body=decode_canonical(raw)
        except (ValueError,OSError):return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,value=self.server.provider.invoke(st[7:],rt,*match.groups()[1:],body)
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        return self.respond(status,value)
    def do_GET(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_PUT=do_PATCH=do_DELETE=do_HEAD=do_GET
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
