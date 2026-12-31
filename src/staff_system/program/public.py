"""Read-only published program HTTPS projection, explicit isolated test provider."""
from importlib.resources import files
from pathlib import Path
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,re
from unicodedata import normalize
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.contracts import compile_contract,validate_payload
from lfc_foundation.permissions import ProviderPolicy,Resource,RequestScope
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import parse_id
from ..domain import verify_schema,DomainError

ROUTE=re.compile(r"/public/v1/events/([a-f0-9-]{36})/(program|vendors)")


class PublicProgramProvider:
    def __init__(self,root:Path,*,profile):
        if profile!="test" or not root.is_absolute():raise DomainError("TEST_PROGRAM_REQUIRED")
        self.root=root
        self.contract=compile_contract(json.loads(files("staff_system.program").joinpath("public-program-v1.json").read_text()))
        self.policy=ProviderPolicy("LFC-Staff-System","lfc-staff-api",{"staff":"https://staff.synthetic.invalid"})

    def get(self,event,kind="program"):
        parse_id(event)
        if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
            if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
            # One bounded statement observes both publication state and rows.
            # A published event with no visible entries still has an outer row;
            # an unpublished/closed event has none. No separate read can mix
            # a previously published event with a subsequently withdrawn list.
            if kind=="vendors":
                rows=store.connection.execute(
                    "SELECT e.org_id,e.name,e.starts_at,e.ends_at,v.id,v.name,v.kind "
                    "FROM editions e LEFT JOIN (SELECT x.org_id,x.edition_id,a.id,a.name,a.kind "
                    "FROM vendor_allocations x JOIN vendor_applications a ON a.id=x.application_id "
                    "WHERE x.edition_id=? AND x.state='published') v "
                    "ON v.org_id=e.org_id AND v.edition_id=e.id "
                    "WHERE e.id=? AND e.state='published' ORDER BY v.id LIMIT 501",(event,event)).fetchall()
            else:
                rows=store.connection.execute(
                    "SELECT e.org_id,e.name,e.starts_at,e.ends_at,p.id,p.title,p.summary,p.room,p.starts_at,p.ends_at "
                    "FROM editions e LEFT JOIN (SELECT i.org_id,i.edition_id,i.id,a.title,a.summary,r.name AS room,i.starts_at,i.ends_at "
                    "FROM program_items i JOIN panel_applications a ON a.id=i.application_id JOIN program_rooms r ON r.id=i.room_id "
                    "WHERE i.edition_id=? AND i.state='published' AND a.state='approved') p "
                    "ON p.org_id=e.org_id AND p.edition_id=e.id WHERE e.id=? AND e.state='published' "
                    "ORDER BY p.starts_at,p.id LIMIT 501",(event,event)).fetchall()
            if not rows:return 404,{"code":"NOT_FOUND"}
            row=rows[0][:4]
            entries=[item[4:] for item in rows if item[4] is not None]
            scope=RequestScope(row[0],event)
            if not self.policy.evaluate("staff.event.public",scope,Resource("LFC-Staff-System","event",row[0],event,event,published=True),now=0).allowed:return 404,{"code":"NOT_FOUND"}
            if kind=="vendors":
                vendors=entries
                if len(vendors)>500:return 503,{"code":"UNAVAILABLE"}
                # The complete bounded directory is available here. Use a canonical
                # case-insensitive name key for every client, preserving the original
                # display spelling and exact reference as the stable tie-break.
                vendors.sort(key=lambda v:(normalize("NFC",normalize("NFC",v[1]).casefold()),v[0]))
                result={"event_id":event,"vendors":[{"id":v[0],"name":v[1],"kind":v[2]} for v in vendors]}
                validate_payload(self.contract.operation("getPublicVendors").responses["200"],result)
                return 200,result
            items=entries
            if len(items)>500:return 503,{"code":"UNAVAILABLE"}
            public=[]
            for item in items:
                if self.policy.evaluate("staff.program.public",scope,Resource("LFC-Staff-System","program",row[0],event,item[0],published=True),now=0).allowed:
                    public.append(dict(zip(("id","title","summary","room","starts_at","ends_at"),item,strict=True)))
            result={"event_id":event,"event_label":row[1],"starts_at":row[2],"ends_at":row[3],"items":public}
            validate_payload(self.contract.operation("getPublicProgram").responses["200"],result)
            return 200,result


class PublicProgramServer(HTTPServer):
    def __init__(self,provider,tls:TlsServerPolicy,*,profile,port=0):
        if profile!="test" or type(provider) is not PublicProgramProvider or type(tls) is not TlsServerPolicy:raise DomainError("TEST_PROGRAM_REQUIRED")
        self.provider=provider;super().__init__(("127.0.0.1",port),Handler)
        try:self.socket=tls.context().wrap_socket(self.socket,server_side=True)
        except BaseException:self.server_close();raise

    def get_request(self):
        sock,address=super().get_request();sock.settimeout(3);return sock,address


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        match=ROUTE.fullmatch(self.path)
        try:
            if self.headers.get("Authorization") is not None or self.headers.get("Cookie") is not None:status,result=400,{"code":"CREDENTIALS_NOT_ACCEPTED"}
            elif not match:status,result=404,{"code":"NOT_FOUND"}
            else:status,result=self.server.provider.get(match.group(1),match.group(2))
        except Exception:status,result=503,{"code":"UNAVAILABLE"}
        data=json.dumps(result,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
