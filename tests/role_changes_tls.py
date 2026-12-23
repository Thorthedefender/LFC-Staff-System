"""Actual scoped HTTPS restricted staff role change, dual review and proof epoch."""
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
            def call(command,body=None,token=tokens[0],e=event,reg=None,method="POST"):
                url=f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{org}/events/{e}/console/{command}"
                headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"}
                if reg is not None:headers["X-LFC-Reg-Proof"]=reg
                req=urllib.request.Request(url,data=encode_canonical(body or {}) if method=="POST" else None,headers=headers,method=method)
                try:
                    with urllib.request.urlopen(req,context=ctx,timeout=5) as response:return response.status,json.load(response)
                except urllib.error.HTTPError as error:return error.code,json.load(error)
            try:
                body={"subject":voluntary,"display_name":"Synthetic River","role":"volunteer","expires":now[0]+500}
                code,row=call("hr-invite-request",body);assert code==200,row
                member=row["request_id"]
                pending=call("hr-identity-roster",token=tokens[1])[1]["pending"][0]
                assert call("hr-invite-approve",{"request_id":member,"review":pending["review"]},tokens[1])==(200,{"state":"approved"})
                reviewed=call("hr-identity-roster")[1]["pending"][0]
                code,receipt=call("hr-invite-issue",{"request_id":member,"review":reviewed["review"]});assert code==200,receipt
                scopes="staff.shift.read reg.attendee.lookup reg.badge.checkin"
                volunteer=issuer.issue(voluntary,scopes).access
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    assert Invitations(StaffAuthority(store,trust,issuer,clock=clock)).accept(receipt["invitation"],volunteer)=="accepted"
                assert call("session-info",token=volunteer)[1]["role"]=="volunteer"
                code,roster=call("hr-role-roster");assert code==200,roster
                assert not roster["limited"] and roster["personnel"][0]["membership_id"]==member
                target={"membership_id":member,"role":"registration-desk"}
                code,preview=call("hr-role-preview",target);assert code==200,preview
                assert preview["before"]=="volunteer" and preview["after"]=="registration-desk"
                assert call("hr-role-preview",target,token=volunteer)[0]==403
                assert call("hr-role-roster",e=other)[0]==403
                assert call("hr-role-roster",reg="synthetic-proof")[0]==403
                assert call("hr-role-roster",{"extra":True})[0]==400
                assert call("hr-role-roster",method="GET")[0]==405
                request_body={**target,"review":preview["review"]}
                assert call("hr-role-request",request_body,token=tokens[1])[0]==409
                code,request=call("hr-role-request",request_body);assert code==200,request
                req={"request_id":request["request_id"]}
                assert call("hr-role-review",req)[0]==403
                code,review=call("hr-role-review",req,token=tokens[1]);assert code==200,review
                assert review["state"]=="pending"
                assert call("hr-role-approve",{**req,"review":review["review"]},token=tokens[2])[0]==409
                assert call("hr-role-approve",{**req,"review":review["review"]},token=tokens[1])==(200,{"state":"approved"})
                code,review=call("hr-role-review",req);assert code==200,review
                assert review["state"]=="approved"
                assert call("hr-role-commit",{**req,"review":review["review"]},token=tokens[1])[0]==409
                assert call("hr-role-commit",{**req,"review":review["review"]})==(200,{"state":"updated"})
                assert call("hr-role-commit",{**req,"review":review["review"]})[0]==409
                assert call("session-info",token=volunteer)[0]==403
                assert call("session-info",token=issuer.issue(voluntary,scopes).access)[0]==403
                now[0]+=1
                code,new=call("session-info",token=issuer.issue(voluntary,scopes).access);assert code==200,new
                assert new["role"]=="registration-desk" and new["scope_hints"]==["reg.attendee.lookup","reg.badge.checkin"]
            finally:server.shutdown();thread.join(3)
        android=ConsoleProvider(store_root,android_trust,android_issuer,profile="test",clock=clock)
        for command in ("hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"):
            assert android.invoke("token",None,org,event,command,{})[0]==404
    print("Actual HTTPS restricted staff role previews, independent review/commit, old and same-second proof denial, fresh scoped proof, Android and paired-Reg denial passed.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve())
