"""Actual scoped HTTPS HR identity roster, exact dual review and offboarding."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import json
import ssl
import subprocess
import sys
import urllib.request
import urllib.error

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.console import ConsoleProvider,ConsoleServer

        root=Path(temp);store_root=root/"staff"
        now=[10000]
        clock=lambda:now[0]
        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
        android_trust=TrustPolicy(trust.issuer,"lfc-staff-android-api","staff",staff_acr=trust.staff_acr,max_access_seconds=1800)
        android_issuer=SyntheticAuthority(Config(profile="test"),android_trust,clock=clock)
        org,con,venue,event,other,subject1,subject2,subject3,voluntary=(new_id() for _ in range(9))
        scope=EventScope(org,event);other_scope=EventScope(org,other)
        actors=[new_id() for _ in range(3)]
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            repo.create_organization(org,"Synthetic LFC");repo.create_convention(org,con,"Synthetic convention");repo.create_venue(org,venue,"Synthetic venue")
            for s in (scope,other_scope):repo.create_edition(s,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
            for subject,actor in zip((subject1,subject2,subject3),actors):seed_test_operator(store,trust,scope,subject,actor,now[0]+3600)
        tokens=[issuer.issue(subject," ".join(ADMIN_ACTIONS)).access for subject in (subject1,subject2,subject3)]
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
            "-subj","/CN=synthetic-hr-identity","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);policy=TlsServerPolicy(cert,key)
        ctx=ssl.create_default_context(cafile=str(cert))
        with ConsoleServer(ConsoleProvider(store_root,trust,issuer,profile="test",clock=clock),policy,profile="test") as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def call(command,body=None,token=tokens[0],e=event):
                url=f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{org}/events/{e}/console/{command}"
                req=urllib.request.Request(url,data=encode_canonical(body or {}),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                try:
                    with urllib.request.urlopen(req,context=ctx,timeout=5) as response:return response.status,json.load(response)
                except urllib.error.HTTPError as error:return error.code,json.load(error)
            def roster(token=tokens[0]):
                code,row=call("hr-identity-roster",token=token);assert code==200,row;return row
            try:
                before=roster();assert before["can_request"] and "volunteer" in before["roles"] and len(before["offboard"])==2
                body={"subject":voluntary,"display_name":"Synthetic River","role":"volunteer","expires":now[0]+500}
                code,row=call("hr-invite-request",body);assert code==200,row
                req=row["request_id"]
                assert call("hr-invite-request",body)[0]==409
                pending=roster()["pending"][0]
                assert pending["request_id"]==req and pending["display_name"]=="Synthetic River" and not pending["can_approve"]
                assert voluntary not in json.dumps(roster())
                # Only a second reviewer can approve, and a snapshot is actor-bound.
                assert call("hr-invite-approve",{"request_id":req,"review":pending["review"]})[0]==403
                reviewed=roster(tokens[1])["pending"][0]
                assert reviewed["can_approve"]
                assert call("hr-invite-approve",{"request_id":req,"review":reviewed["review"]},tokens[2])[0]==409
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    with store.transaction() as db:db.execute("UPDATE staff_invite_labels SET display_name='Synthetic River updated' WHERE invite_id=?",(req,))
                assert call("hr-invite-approve",{"request_id":req,"review":reviewed["review"]},tokens[1])[0]==409
                reviewed=roster(tokens[1])["pending"][0]
                assert call("hr-invite-approve",{"request_id":req,"review":reviewed["review"]},tokens[1])==(200,{"state":"approved"})
                assert call("hr-invite-approve",{"request_id":req,"review":reviewed["review"]},tokens[1])[0]==403
                approved=roster()["pending"][0];assert approved["can_issue"]
                assert call("hr-invite-issue",{"request_id":req,"review":approved["review"]},tokens[1])[0]==403
                code,receipt=call("hr-invite-issue",{"request_id":req,"review":approved["review"]});assert code==200,receipt
                secret=receipt["invitation"]
                assert call("hr-invite-issue",{"request_id":req,"review":approved["review"]})[0]==403
                assert secret not in json.dumps(roster())
                volunteer=issuer.issue(voluntary,"staff.shift.read").access
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    auth=StaffAuthority(store,trust,issuer,clock=clock)
                    assert Invitations(auth).accept(secret,volunteer)=="accepted"
                assert call("hr-identity-roster",token=volunteer)[0]==403
                assert call("hr-identity-roster",e=other)[0]==403
                selected=next(m for m in roster()["offboard"] if m["membership_id"]==req)
                assert selected["display_name"]=="Synthetic River updated" and selected["can_offboard"]
                assert call("hr-offboard",{"membership_id":req,"review":selected["review"]},tokens[1])[0]==409
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    with store.transaction() as db:db.execute("UPDATE staff_personnel_labels SET display_name='Synthetic River final',revision=revision+1 WHERE membership_id=?",(req,))
                assert call("hr-offboard",{"membership_id":req,"review":selected["review"]})[0]==409
                selected=next(m for m in roster()["offboard"] if m["membership_id"]==req)
                assert call("hr-offboard",{"membership_id":req,"review":selected["review"]})==(200,{"state":"offboarded"})
                assert call("shifts",token=volunteer)[0]==403
                assert call("hr-offboard",{"membership_id":req,"review":selected["review"]})[0]==403
                assert all(m["membership_id"]!=req for m in roster()["offboard"])
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    assert store.connection.execute("SELECT state FROM staff_memberships WHERE id=?",(req,)).fetchone()[0]=="offboarded"
                    assert store.connection.execute("SELECT count(*) FROM staff_grants WHERE membership_id=? AND revoked=0",(req,)).fetchone()[0]==0
                    assert secret not in str(store.connection.execute("SELECT * FROM staff_invites").fetchall())
                # Expired invitations never appear or advance.
                body={**body,"subject":new_id(),"expires":now[0]+1}
                assert call("hr-invite-request",body)[0]==200;now[0]+=2
                assert not roster()["pending"]
            finally:server.shutdown();thread.join(3)
        android=ConsoleProvider(store_root,android_trust,android_issuer,profile="test",clock=clock)
        for command in ("hr-identity-roster","hr-invite-request","hr-invite-approve","hr-invite-issue","hr-offboard"):
            assert android.invoke("token",None,org,event,command,{})[0]==404
    print("Actual HTTPS named HR invitation request/dual review/issue/accept/offboard; scope, stale, expired, replay and privacy denial passed.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve())
