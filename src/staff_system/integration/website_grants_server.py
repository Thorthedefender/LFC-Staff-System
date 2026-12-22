"""Test-only literal loopback TLS; no arbitrary actor or role request."""
from http.server import HTTPServer,BaseHTTPRequestHandler
import re,json
from lfc_foundation.security import TlsServerPolicy
from .website_grants import WebsiteGrantProvider

ROUTE=re.compile(r"/internal/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/website-grants")


class WebsiteGrantServer(HTTPServer):
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not WebsiteGrantProvider or type(tls) is not TlsServerPolicy:
            raise ValueError("TEST_WEBSITE_GRANTS_REQUIRED")
        self.provider=provider
        super().__init__(("127.0.0.1",port),Handler)
        try:self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:self.server_close();raise

    def get_request(self):
        sock,address=super().get_request();sock.settimeout(3);return sock,address


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,status,value):
        data=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(data)));self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(data)
        self.close_connection=True

    def do_GET(self):
        match=ROUTE.fullmatch(self.path);header=self.headers.get("Authorization","")
        if not match:return self.respond(404,{"code":"NOT_FOUND"})
        if len(self.headers.get_all("Authorization",[]))!=1 or not header.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        try:status,value=self.server.provider.get(header[7:],*match.groups())
        except Exception:status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)

    def do_POST(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_PUT=do_PATCH=do_DELETE=do_HEAD=do_POST
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
