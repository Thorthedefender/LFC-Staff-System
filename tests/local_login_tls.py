"""Actual packaged private Staff login listener and invitation fixture."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time,sleep
import http.client,json,os,select,ssl,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
package=Path(sys.argv[2]).resolve()
sys.path.insert(0,str(package))
from staff_system.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),TemporaryDirectory() as work:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority
        from lfc_foundation.security import SecretValue
        from lfc_foundation.values import new_id,encode_canonical
        from staff_system.domain import StaffRepository,EventScope,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.identity.local_credentials import LocalStaffCredentials
        from staff_system.identity.local_mfa import otp
        root=Path(work);store_path=root/"store";now=int(time())-31
        wrap=bytes(range(32));seed=b"S"*32;pw=b"Fixture-private-Staff-passphrase"
        key_file=root/"wrap.bin";key_file.write_bytes(wrap);key_file.chmod(0o600)
        cert=root/"cert.pem";tls_key=root/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-days","1",
                        "-keyout",str(tls_key),"-out",str(cert),"-subj","/CN=Staff local test",
                        "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        tls_key.chmod(0o600)
        cfg=root/"config.json";cfg.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        with LocalStore(StoreConfig(store_path,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            org,con,venue,event=[new_id() for _ in range(4)];scope=EventScope(org,event)
            repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic convention")
            repo.create_venue(org,venue,"Synthetic venue")
            repo.create_edition(scope,con,venue,"Synthetic edition","2027-01-01T12:00:00.000Z","2027-01-02T12:00:00.000Z")
            creds=LocalStaffCredentials(store,SecretValue(wrap),clock=lambda:now)
            trust=creds.trust("windows-staff")
            issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:now)
            admin=StaffAuthority(store,trust,issuer,clock=lambda:now)
            admins=[]
            for _ in range(2):
                subject=new_id();seed_test_operator(store,trust,scope,subject,new_id(),now+10000)
                admins.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
            inv=Invitations(admin)
            req=inv.request(admins[0],scope,new_id(),"volunteer",now+120)
            assert inv.approve(admins[1],scope,req)=="approved"
            gift=inv.issue(admins[0],scope,req)
            actor=creds.enroll(gift.secret,"test-worker",SecretValue(pw),SecretValue(seed),SecretValue(otp(seed,now//30).encode()))
        base=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(cfg),
              "--store-root",str(store_path),"--local-login-cert",str(cert),"--local-login-tls-key",str(tls_key),
              "--local-login-wrap-key",str(key_file)]
        def deny(args):
            result=subprocess.run(args,capture_output=True,timeout=12)
            assert result.returncode!=0 and b'"access_token"' not in result.stdout
        deny(base+["local-login-serve"])
        key_file.chmod(0o644);deny(base+["--confirm-private-test-login","local-login-serve"]);key_file.chmod(0o600)
        missing=base.copy();missing[missing.index("--store-root")+1]=str(root/"nonexistent")
        deny(missing+["--confirm-private-test-login","local-login-serve"]);assert not (root/"nonexistent").exists()
        process=subprocess.Popen(base+["--confirm-private-test-login","local-login-serve"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            assert select.select([process.stdout],[],[],10)[0], "listener startup timeout"
            info=json.loads(process.stdout.readline());assert info["mode"]=="invited-local-login" and info["host"]=="127.0.0.1"
            port=info["port"];authority=f"127.0.0.1:{port}"
            context=ssl.create_default_context(cafile=str(cert));context.minimum_version=ssl.TLSVersion.TLSv1_3
            def request(command,body=None,token=None,headers=None,method="POST",tls=context):
                conn=http.client.HTTPSConnection("127.0.0.1",port,context=tls,timeout=4)
                try:
                    h={"Content-Type":"application/json"};h.update(headers or {})
                    if token:h["Authorization"]="Bearer "+token
                    conn.request(method,"/local-staff/v1/"+command,body=encode_canonical(body or {}),headers=h)
                    res=conn.getresponse();data=res.read()
                    assert res.getheader("Cache-Control")=="no-store"
                    return res.status,json.loads(data)
                finally:conn.close()
            body={"handle":"test-worker","password":pw.decode(),"otp":otp(seed,int(time())//30),"client":"windows-staff"}
            try:request("login",body,tls=ssl.create_default_context());raise AssertionError("untrusted TLS accepted")
            except ssl.SSLError:pass
            for h in ({"Host":"localhost:"+str(port)},{"Origin":"https://example.invalid"},{"Cookie":"x=y"},{"Forwarded":"for=127.0.0.1"},{"X-Forwarded-Host":"example.invalid"}):
                assert request("login",body,headers=h)[0]==403
            assert request("login",dict(body,role="fixture-admin"))[0]==400
            assert request("enroll",body)[0]==404
            assert request("account",{"client":"windows-staff"})[0]==403
            assert request("login",body,method="GET")[0]==405
            body["otp"]=otp(seed,int(time())//30)
            status,value=request("login",body);assert status==200,(status,value)
            token=value["access_token"];assert value["client"]=="windows-staff" and len(token)==43
            assert request("account",{"client":"android-staff"},token)[0]==403
            status,account=request("account",{"client":"windows-staff"},token)
            assert status==200 and account=={"actor_id":actor,"handle":"test-worker","client":"windows-staff","expires_at":value["expires_at_epoch"]}
            assert request("login",body)[0]==403
            rotation={"client":"windows-staff","current_password":pw.decode(),"new_password":"Synthetic-new-Staff-passphrase","otp":body["otp"]}
            assert request("change-password",rotation,token)[0]==403 # Same MFA step consumed by login.
            sleep(30-time()%30+0.4)
            rotation["otp"]=otp(seed,int(time())//30)
            assert request("change-password",rotation,token)==(200,{"state":"password-changed","login_required":True})
            assert request("account",{"client":"windows-staff"},token)[0]==403
            sleep(30-time()%30+0.4)
            body["otp"]=otp(seed,int(time())//30)
            assert request("login",body)[0]==403
            body["password"]=rotation["new_password"]
            status,next_access=request("login",body);assert status==200
            assert request("logout",{"client":"windows-staff"},next_access["access_token"])==(200,{"state":"closed"})
            with LocalStore(StoreConfig(store_path,"LFC-Staff-System","test")) as store:
                creds=LocalStaffCredentials(store,SecretValue(wrap))
                assert creds.inspect(token,"windows-staff")=={"active":False}
        finally:
            process.terminate();out,err=process.communicate(timeout=10)
            assert not any(s in out+err for s in (pw.decode(),gift.secret,seed.hex(),"Synthetic-new-Staff-passphrase"))
        print("Actual packaged isolated Staff HTTPS login, account, MFA replay, fresh password rotation, logout, startup/host/Origin/CA/route and audience denials passed.")
if __name__=="__main__":run(Path(sys.argv[1]).resolve())
