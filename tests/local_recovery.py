"""Exact Staff18 copy migration; separate native/browser TEST MFA recovery TLS."""
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from hashlib import sha256
from threading import Thread
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json,ssl,subprocess,sys,shutil

ROOT=Path(__file__).resolve().parents[1]
OLD_SHA="c603aeecd4aa15263044a796564a23b0b38d6178b24e0a851d27d2f3f2f8d267"
WRAP=b"W"*32
SEED=b"S"*32
INITIAL="Synthetic Staff recovery original 43!"
NEXT="Synthetic Staff recovery next 44!"
THIRD="Synthetic Staff recovery third 45!"
HANDLE="test-staff-recovery"
NATIVE="windows-staff";BROWSER="website-staff"


def seed(candidate,old,root):
    assert sha256(old.read_bytes()).hexdigest()==OLD_SHA
    sys.path.insert(0,str(old))
    from staff_system.bootstrap import verified_foundation
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority
        from lfc_foundation.security import SecretValue
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.identity.local_credentials import LocalStaffCredentials
        from staff_system.identity.local_mfa import otp
        with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store);now=30000;clock=lambda:now
            org,con,venue,event=[new_id() for _ in range(4)];scope=EventScope(org,event)
            repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic convention")
            repo.create_venue(org,venue,"Synthetic venue")
            repo.create_edition(scope,con,venue,"Synthetic edition","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
            local=LocalStaffCredentials(store,SecretValue(WRAP),clock=clock);trust=local.trust(NATIVE)
            issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock);authority=StaffAuthority(store,trust,issuer,clock=clock)
            reviewers=[new_id(),new_id()];tokens=[]
            for subject in reviewers:
                seed_test_operator(store,trust,scope,subject,new_id(),now+200000)
                tokens.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
            invitation=Invitations(authority);req=invitation.request(tokens[0],scope,new_id(),"volunteer",now+86000,display_name="Synthetic recovery worker")
            assert invitation.approve(tokens[1],scope,req)=="approved"
            gift=invitation.issue(tokens[0],scope,req)
            actor=local.enroll(gift.secret,HANDLE,SecretValue(INITIAL.encode()),SecretValue(SEED),SecretValue(otp(SEED,now//30).encode()))
            assert store.connection.execute("SELECT max(number) FROM lfc_schema_migrations").fetchone()==(18,)
        print(json.dumps({"org":org,"event":event,"member":gift.membership_id,"actor":actor,"reviewers":reviewers}))


def exercise(candidate,old,new=None):
    sys.path.insert(0,str(new if new is not None else ROOT/"src"))
    from staff_system.bootstrap import verified_foundation
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-staff-recovery-") as td,ExitStack() as cleanup:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import encode_canonical
        from staff_system.domain import EventScope,migrate,verify_schema
        from staff_system.identity import StaffAuthority
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.identity.local_credentials import LocalStaffCredentials
        from staff_system.identity.local_mfa import otp
        from staff_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
        from staff_system.identity.browser_local_server import BrowserCredentialProvider,BrowserCredentialServer
        from staff_system.identity.local_recovery_server import (NativeRecoveryProvider,NativeRecoveryServer,
            BrowserRecoveryProvider,BrowserRecoveryServer,NATIVE_PREFIX,BROWSER_PREFIX)
        from staff_system.identity.local_recovery import RECOVERY_SECONDS
        from staff_system.operations.roles import RoleChanges
        root=Path(td);prior=root/"old";current=root/"copied"
        ids=json.loads(subprocess.check_output([sys.executable,str(Path(__file__).resolve()),"--seed",str(candidate),str(old),str(prior)],text=True,timeout=60))
        original=(prior/"staff.sqlite3").read_bytes();shutil.copytree(prior,current)
        cfg=StoreConfig(current,"LFC-Staff-System","test");now=[30000];clock=lambda:now[0];wrap=SecretValue(WRAP)
        with LocalStore(cfg) as store:
            db=store.connection
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'lfc_schema_migrations'")]
            before={n:db.execute(f"SELECT * FROM {n}").fetchall() for n in tables}
            old_migrations=db.execute("SELECT * FROM lfc_schema_migrations ORDER BY number").fetchall()
            encrypted=db.execute("SELECT mfa_cipher FROM staff_local_credentials WHERE actor_id=?",(ids["actor"],)).fetchone()
            assert migrate(store)["applied"]==[19] and verify_schema(store)
            assert before=={n:db.execute(f"SELECT * FROM {n}").fetchall() for n in tables}
            assert old_migrations==db.execute("SELECT * FROM lfc_schema_migrations WHERE number<=18 ORDER BY number").fetchall()
        assert (prior/"staff.sqlite3").read_bytes()==original
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
            "-days","1","-subj","/CN=synthetic staff recovery","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);context=ssl.create_default_context(cafile=str(cert))
        def start(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            cleanup.callback(lambda:(server.shutdown(),thread.join(3)));return server.server_port
        native=start(LocalCredentialServer(LocalCredentialProvider(current,wrap,profile="test",clock=clock),tls,profile="test"))
        web=start(BrowserCredentialServer(BrowserCredentialProvider(current,wrap,profile="test",clock=clock),tls,profile="test"))
        nr=start(NativeRecoveryServer(NativeRecoveryProvider(current,wrap,profile="test",clock=clock),tls,profile="test"))
        br=start(BrowserRecoveryServer(BrowserRecoveryProvider(current,wrap,profile="test",clock=clock),tls,profile="test"))
        def req(port,path,body,token=None,headers=None):
            h={"Content-Type":"application/json",**(headers or {})}
            if token is not None:h["Authorization"]="Bearer "+token
            c=HTTPSConnection("127.0.0.1",port,context=context,timeout=7)
            try:
                c.request("POST",path,encode_canonical(body),headers=h);r=c.getresponse();assert r.getheader("Cache-Control")=="no-store"
                return r.status,json.loads(r.read())
            finally:c.close()
        def code():return otp(SEED,now[0]//30)
        def advance(seconds=30):now[0]+=seconds
        def login(client,password=INITIAL):
            body={"handle":HANDLE,"password":password,"otp":code()}
            if client==BROWSER:return req(web,"/local-staff-browser/v1/login",body)
            return req(native,"/local-staff/v1/login",{**body,"client":client})
        def issue(client,pw,token,port=None,**kw):
            return req(port or (br if client==BROWSER else nr),BROWSER_PREFIX+"issue" if client==BROWSER else NATIVE_PREFIX+"issue",
                       {"client":client,"current_password":pw,"otp":code()},token,**kw)
        def reset(client,code_value,new_password,*,port=None,otp_value=None,token=None):
            return req(port or (br if client==BROWSER else nr),(BROWSER_PREFIX if client==BROWSER else NATIVE_PREFIX)+"recover",
                {"handle":HANDLE,"client":client,"recovery_code":code_value,"new_password":new_password,"otp":otp_value or code()},token)
        advance();status,v=login(NATIVE);assert status==200;n=v["access_token"]
        advance();status,v=login(BROWSER);assert status==200;b=v["access_token"]
        advance()
        payload={"client":NATIVE,"current_password":INITIAL,"otp":code()}
        assert req(native,NATIVE_PREFIX+"issue",payload,n)[0]==404
        assert req(web,BROWSER_PREFIX+"issue",payload,n)[0]==404
        assert req(br,BROWSER_PREFIX+"issue",payload,n)[0]==403
        assert req(nr,NATIVE_PREFIX+"issue",payload,None)[0]==403
        assert req(nr,NATIVE_PREFIX+"issue",payload,n,{"Origin":"https://wrong.invalid"})[0]==403
        assert issue(NATIVE,INITIAL,b)[0]==403
        status,v=issue(NATIVE,INITIAL,n);assert status==200 and v["expires_at_epoch"]==now[0]+RECOVERY_SECONDS
        first=v["recovery_code"]
        assert issue(NATIVE,INITIAL,n)[0]==403 # same authenticator period
        advance();status,v=issue(BROWSER,INITIAL,b);assert status==200;second=v["recovery_code"]
        assert first!=second
        assert reset(NATIVE,first,NEXT)[0]==403
        assert reset(NATIVE,second,NEXT)[0]==403
        assert reset(BROWSER,second,NEXT,token=b)[0]==403
        assert reset(BROWSER,second,NEXT)[0]==403 # issuance consumed this TOTP
        advance()
        # A valid high-entropy code alone cannot reset; persistent lockout
        # after repeated wrong fresh authenticator submissions.
        wrong="000000" if code()!="000000" else "111111"
        for _ in range(4):assert reset(BROWSER,second,NEXT,otp_value=wrong)[0]==403
        assert reset(BROWSER,second,NEXT)[0]==403
        advance(150)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:reset(BROWSER,second,NEXT),range(2)))
        assert sorted(r[0] for r in results)==[200,403]
        assert req(native,"/local-staff/v1/account",{"client":NATIVE},n)[0]==403
        assert req(web,"/local-staff-browser/v1/account",{},b)[0]==403
        advance();assert login(NATIVE,INITIAL)[0]==403
        status,v=login(NATIVE,NEXT);assert status==200;n=v["access_token"]
        # Actual original encrypted MFA, account membership and role intact.
        with LocalStore(cfg) as store:
            assert store.connection.execute("SELECT mfa_cipher FROM staff_local_credentials WHERE actor_id=?",(ids["actor"],)).fetchone()==encrypted
            assert store.connection.execute("SELECT role,state FROM staff_memberships WHERE id=?",(ids["member"],)).fetchone()==("volunteer","active")
            assert store.connection.execute("SELECT kind FROM staff_local_recovery_events ORDER BY rowid").fetchall()==[("issued",),("issued",),("recovered",)]
        advance();status,v=issue(NATIVE,NEXT,n);assert status==200;third_code=v["recovery_code"]
        advance();assert req(native,"/local-staff/v1/change-password",{"client":NATIVE,"current_password":NEXT,"new_password":THIRD,"otp":code()},n)[0]==200
        advance();assert reset(NATIVE,third_code,NEXT)[0]==403
        status,v=login(NATIVE,THIRD);assert status==200;n=v["access_token"]
        advance();status,v=issue(NATIVE,THIRD,n);assert status==200;role_code=v["recovery_code"]
        # Real two-review owning role change invalidates prior code even while
        # the newer ordinary role and MFA remain eligible.
        advance()
        with LocalStore(cfg) as store:
            local=LocalStaffCredentials(store,wrap,clock=clock);trust=local.trust(NATIVE)
            issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
            a,b=[issuer.issue(s," ".join(ADMIN_ACTIONS)).access for s in ids["reviewers"]]
            auth=StaffAuthority(store,trust,issuer,clock=clock);roles=RoleChanges(auth);scope=EventScope(ids["org"],ids["event"])
            plan=roles.preview(a,scope,ids["member"],"registration-desk")
            request=roles.request(a,scope,ids["member"],"registration-desk",plan["review"])["request_id"]
            review=roles.review(b,scope,request);assert roles.approve(b,scope,request,review["review"])=="approved"
            review=roles.review(a,scope,request);assert roles.commit(a,scope,request,review["review"])=="updated"
        advance();assert reset(NATIVE,role_code,NEXT)[0]==403
        status,v=login(NATIVE,THIRD);assert status==200;n=v["access_token"]
        advance();status,v=issue(NATIVE,THIRD,n);assert status==200;expired=v["recovery_code"]
        advance(RECOVERY_SECONDS);assert reset(NATIVE,expired,NEXT)[0]==403
        # Grants remain valid here; expiry rather than offboarding blocks it.
        status,v=login(NATIVE,THIRD);assert status==200;n=v["access_token"]
        advance();status,v=issue(NATIVE,THIRD,n);assert status==200;offboard=v["recovery_code"]
        advance()
        with LocalStore(cfg) as store:
            local=LocalStaffCredentials(store,wrap,clock=clock);trust=local.trust(NATIVE)
            issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
            admin=StaffAuthority(store,trust,issuer,clock=clock)
            a=issuer.issue(ids["reviewers"][0]," ".join(ADMIN_ACTIONS)).access
            assert admin.offboard(a,EventScope(ids["org"],ids["event"]),ids["member"])=="offboarded"
        advance();assert reset(NATIVE,offboard,NEXT)[0]==403
        assert (prior/"staff.sqlite3").read_bytes()==original
        data=(current/"staff.sqlite3").read_bytes()
        assert all(secret.encode() not in data for secret in (first,second,third_code,role_code,expired,offboard,INITIAL,NEXT,THIRD))
        print("PASS exact Staff18→19 copy, real native/browser TLS, retained MFA, replace/replay/race/lock/expiry, session revoke, role/offboard denial and prior original unchanged.")


if __name__=="__main__":
    if sys.argv[1]=="--seed":seed(*(Path(v).resolve() for v in sys.argv[2:5]))
    else:exercise(*(Path(v).resolve() for v in sys.argv[1:]))
