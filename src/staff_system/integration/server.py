"""Literal-loopback TLS reference listener; explicit test certificate and provider."""
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import re
from lfc_foundation.security import TlsServerPolicy
from .reference import EventReferenceProvider

_ROUTE = re.compile(r"/internal/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/reference")


class ReferenceServer(HTTPServer):
    def __init__(self, provider, tls: TlsServerPolicy, *, profile: str, port=0):
        if profile != "test" or type(provider) is not EventReferenceProvider or type(tls) is not TlsServerPolicy:
            raise ValueError("Explicit test reference listener required.")
        self.provider = provider
        super().__init__(("127.0.0.1",port),Handler)
        try:
            self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:
            self.server_close()
            raise

    def get_request(self):
        sock,address=super().get_request()
        sock.settimeout(3)
        return sock,address


class Handler(BaseHTTPRequestHandler):
    server_version="LFC-Staff-Reference-Local"
    sys_version=""
    def log_message(self,*args):pass

    def respond(self,status,value):
        body=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(body)
        self.close_connection=True

    def do_GET(self):
        route=_ROUTE.fullmatch(self.path)
        header=self.headers.get("Authorization","")
        if route is None:
            return self.respond(404,{"code":"NOT_FOUND"})
        if not header.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        try:
            status,value=self.server.provider.reference(header[7:],*route.groups())
        except Exception:
            status,value=503,{"code":"UNAVAILABLE"}
        self.respond(status,value)

    def do_POST(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_PUT=do_POST
    do_PATCH=do_POST
    do_DELETE=do_POST
    do_HEAD=do_POST
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
