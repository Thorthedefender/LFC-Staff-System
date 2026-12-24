"""Actual packaged Staff TLS browser account-only lane and unchanged native lane."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import http.client,json,ssl,subprocess,sys,select

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(sys.argv[2]).resolve()))
from staff_system.bootstrap import verified_foundation


def witness(candidate,package):
    with verified_foundation(candidate), TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority
        from lfc_foundation.recovery.health import schema_digest
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.identity.local_credentials import LocalStaffCredentials,BROWSER_CLIENT,BROWSER_AUDIENCE
        from staff_system.identity.local_mfa import otp
        from staff_system.identity.local_server import LocalCredentialServer,LocalCredentialProvider
        from staff_system.identity.browser_local_server import BrowserCredentialServer,BrowserCredentialProvider
        root=Path(temp);store_root=root/"store";now=[30000]
        seed=SecretValue(b"S"*32);wrap=SecretValue(b"W"*32);password="Synthetic-test-browser-passphrase"
        new="Other-synthetic-browser-passphrase"
        cert,key=root/"cert.pem",root/"tls.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","1","-keyout",str(key),
            "-out",str(cert),"-subj","/CN=synthetic-staff-browser","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        wrap_path=root/"wrap.bin";wrap_path.write_bytes(wrap.reveal_bytes());wrap_path.chmod(0o600)
        config=root/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            org,con,venue,event=[new_id() for _ in range(4)];scope=EventScope(org,event)
            repo.create_organization(org,"Synthetic organization");repo.create_convention(org,con,"Synthetic convention")
            repo.create_venue(org,venue,"Synthetic venue");repo.create_edition(scope,con,venue,"Synthetic edition","2027-01-01T12:00:00.000Z","2027-01-02T12:00:00.000Z")
            local=LocalStaffCredentials(store,wrap,clock=lambda:now[0]);trust=local.trust("windows-staff")
            issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:now[0]);admin=StaffAuthority(store,trust,issuer,clock=lambda:now[0])
            admins=[]
            for _ in range(2):
                subject=new_id();seed_test_operator(store,trust,scope,subject,new_id(),now[0]+10000)
                admins.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
            inv=Invitations(admin);req=inv.request(admins[0],scope,new_id(),"volunteer",now[0]+120)
            assert inv.approve(admins[1],scope,req)=="approved"
            gift=inv.issue(admins[0],scope,req)
            actor=local.enroll(gift.secret,"test-worker",SecretValue(password.encode()),seed,SecretValue(otp(seed.reveal_bytes(),now[0]//30).encode()))
            baseline_schema=schema_digest(store.connection)
        tls=TlsServerPolicy(cert,key)
        def request(server,path,body=None,bearer=None,headers=None,method="POST",tls_context=None):
            context=tls_context or ssl.create_default_context(cafile=str(cert))
            c=http.client.HTTPSConnection("127.0.0.1",server.server_port,context=context,timeout=5)
            try:
                head={"Content-Type":"application/json"};head.update(headers or {})
                if bearer is not None:head["Authorization"]="Bearer "+bearer
                c.request(method,path,body=encode_canonical(body or {}),headers=head)
                r=c.getresponse();assert r.getheader("Cache-Control")=="no-store";return r.status,json.loads(r.read())
            finally:c.close()
        with ExitStack() as cleanup:
            def serve(server):
                cleanup.enter_context(server);t=Thread(target=server.serve_forever,daemon=True);t.start()
                def close():server.shutdown();t.join(3)
                cleanup.callback(close);return server
            b=serve(BrowserCredentialServer(BrowserCredentialProvider(store_root,wrap,profile="test",clock=lambda:now[0]),tls,profile="test"))
            n=serve(LocalCredentialServer(LocalCredentialProvider(store_root,wrap,profile="test",clock=lambda:now[0]),tls,profile="test"))
            bp="/local-staff-browser/v1/";np="/local-staff/v1/"
            def browser(path,body=None,bearer=None,**kw):return request(b,bp+path,body,bearer,**kw)
            def native(path,body=None,bearer=None,**kw):return request(n,np+path,body,bearer,**kw)
            now[0]+=30
            credentials={"handle":"test-worker","password":password,"otp":otp(seed.reveal_bytes(),now[0]//30)}
            for h in ({"Origin":"https://example.invalid"},{"Cookie":"x=y"},{"Forwarded":"for=127.0.0.1"},{"Host":"localhost:"+str(b.server_port)}):
                assert browser("login",credentials,headers=h)[0]==403
            try:browser("login",credentials,tls_context=ssl.create_default_context());raise AssertionError("Untrusted TLS")
            except ssl.SSLError:pass
            assert browser("login",dict(credentials,client="windows-staff"))[0]==400
            assert browser("login",dict(credentials,role="event-director"))[0]==400
            assert browser("enroll",credentials)[0]==404
            assert browser("login",credentials,method="GET")[0]==405
            assert request(n,bp+"login",credentials)[0]==404
            assert request(b,np+"login",dict(credentials,client="windows-staff"))[0]==404
            assert native("login",dict(credentials,client=BROWSER_CLIENT))[0]==403
            status,grant=browser("login",credentials);assert status==200,(status,grant)
            web=grant["access_token"];assert grant["client"]==BROWSER_CLIENT
            status,own=browser("account",bearer=web)
            assert (status,own)==(200,{"actor_id":actor,"handle":"test-worker","client":BROWSER_CLIENT,"audience":BROWSER_AUDIENCE,
                "org_id":org,"event_id":event,"role":"volunteer","expires_at":grant["expires_at_epoch"]})
            assert native("account",{"client":"windows-staff"},web)[0]==403
            assert native("account",{"client":BROWSER_CLIENT},web)[0]==403
            assert browser("account",{"event_id":new_id()},web)[0]==400
            assert browser("account")[0]==403
            assert browser("login",credentials)[0]==403
            now[0]+=30;credentials["otp"]=otp(seed.reveal_bytes(),now[0]//30)
            status,native_grant=native("login",dict(credentials,client="windows-staff"));assert status==200
            native_token=native_grant["access_token"]
            assert browser("account",bearer=native_token)[0]==403
            assert browser("account",bearer=web)[0]==200
            now[0]+=30
            rotation={"current_password":password,"new_password":new,"otp":otp(seed.reveal_bytes(),now[0]//30)}
            assert browser("change-password",rotation,bearer=web)==(200,{"state":"password-changed","login_required":True})
            assert browser("account",bearer=web)[0]==403
            assert native("account",{"client":"windows-staff"},native_token)[0]==403
            now[0]+=30;credentials.update(password=new,otp=otp(seed.reveal_bytes(),now[0]//30))
            status,grant=browser("login",credentials);assert status==200
            assert browser("logout",bearer=grant["access_token"])==(200,{"state":"closed"})
            assert browser("account",bearer=grant["access_token"])[0]==403
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            assert schema_digest(store.connection)==baseline_schema
        # Separately exercise the packaged operator CLI startup boundary; it
        # must bind loopback and require explicit config/confirmation.
        base=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(config),
              "--store-root",str(store_root),"--local-login-cert",str(cert),"--local-login-tls-key",str(key),
              "--local-login-wrap-key",str(wrap_path)]
        denied=subprocess.run([*base,"local-browser-login-serve"],capture_output=True,timeout=10);assert denied.returncode!=0
        wrap_path.chmod(0o644)
        denied=subprocess.run([*base,"--confirm-private-test-login","local-browser-login-serve"],capture_output=True,timeout=10);assert denied.returncode!=0
        wrap_path.chmod(0o600)
        proc=subprocess.Popen([*base,"--confirm-private-test-login","local-browser-login-serve"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            assert select.select([proc.stdout],[],[],10)[0]
            ready=json.loads(proc.stdout.readline())
            assert ready["host"]=="127.0.0.1" and ready["mode"]=="invited-browser-login" and not ready["production_authorized"]
        finally:
            proc.terminate();out,err=proc.communicate(timeout=10);assert not any(v in out+err for v in (password,new,gift.secret))
        print("Actual packaged Staff browser-only and native TLS: distinct fixed routes, no native/role/scope override, isolated proofs, fresh MFA, all-client revocation, logout, TLS and packaged startup denial.")


if __name__=="__main__":
    witness(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
