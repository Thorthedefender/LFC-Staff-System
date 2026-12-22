"""Explicit test-only loopback TLS adapter; strict route/body and no logging."""
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import re
from lfc_foundation.security import TlsServerPolicy
from .provider import LogisticsProvider

ROUTE=re.compile(r"/staff/v1/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/logistics/(dashboard|[a-z-]{1,40})")


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("Duplicate key")
        result[key]=value
    return result


class LogisticsServer(HTTPServer):
    def __init__(self,provider,tls,*,profile,port=0):
        if profile!="test" or type(provider) is not LogisticsProvider or type(tls) is not TlsServerPolicy:
            raise ValueError("Explicit test logistics listener required")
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
        self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(data)))
        self.send_header("Connection","close");self.end_headers()
        if self.command!="HEAD":self.wfile.write(data)
        self.close_connection=True

    def invoke(self,method):
        match=ROUTE.fullmatch(self.path)
        header=self.headers.get("Authorization","")
        if not match:return self.respond(404,{"code":"NOT_FOUND"})
        if len(self.headers.get_all("Authorization",[]))!=1 or not header.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self.respond(403,{"code":"DENIED"})
        org,event,command=match.groups()
        payload=None
        if method=="GET":
            if command!="dashboard":return self.respond(405,{"code":"METHOD_DENIED"})
            command=None
        else:
            if command=="dashboard":return self.respond(405,{"code":"METHOD_DENIED"})
            try:
                if (len(self.headers.get_all("Content-Length",[]))!=1 or self.headers.get("Transfer-Encoding")
                        or self.headers.get("Content-Type")!="application/json"):
                    raise ValueError("Invalid framing")
                size=int(self.headers["Content-Length"])
                if not 1<=size<=8192:raise ValueError("Invalid size")
                body=self.rfile.read(size)
                if len(body)!=size:raise ValueError("Short body")
                payload=json.loads(body,object_pairs_hook=unique)
                if type(payload) is not dict or any(type(v) not in (str,int) for v in payload.values()):
                    raise ValueError("Invalid body")
            except Exception:return self.respond(400,{"code":"INVALID_REQUEST"})
        try:status,result=self.server.provider.invoke(header[7:],org,event,command,payload)
        except Exception:status,result=503,{"code":"UNAVAILABLE"}
        self.respond(status,result)

    def do_GET(self):self.invoke("GET")
    def do_POST(self):self.invoke("POST")
    def do_PUT(self):self.respond(405,{"code":"METHOD_DENIED"})
    do_PATCH=do_DELETE=do_HEAD=do_PUT
    def send_error(self,code,message=None,explain=None):self.respond(code,{"code":"REQUEST_DENIED"})
