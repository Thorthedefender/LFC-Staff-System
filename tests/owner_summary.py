"""Actual scoped service-realm Staff read-only aggregate TLS fixture."""
from pathlib import Path
import json,sys,ssl,subprocess,tempfile,urllib.request,urllib.error
from threading import Thread
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation
from staff_system import VERSION

def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.permissions import OwnerSummaryAuthority,Grant
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id
        from staff_system.domain import StaffRepository,EventScope,migrate
        from staff_system.integration import ServiceDirectory
        from staff_system.summary import OwnerSummaryProvider,OwnerSummaryServer
        root=Path(temp);store_root=root/"staff"
        org,con,venue,event,other,actor,subject,staff_actor,staff_subject,pool=(new_id() for _ in range(10))
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            repo.create_organization(org,"Private org");repo.create_convention(org,con,"Private convention");repo.create_venue(org,venue,"Private venue")
            for e in (event,other):
                repo.create_edition(EventScope(org,e),con,venue,"Private event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
            repo.transition(EventScope(org,event),0,"published")
            with store.transaction() as db:
                db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(staff_actor,"https://staff.synthetic.invalid",staff_subject))
                for e in (event,other):
                    db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",(new_id(),staff_actor,org,e,"event-director","active"))
                    db.execute("INSERT INTO panel_applications VALUES(?,?,?,?,?,?,?,?,?)",(new_id(),org,e,staff_actor,"Private panel name","Private narrative",30,"pending",None))
                db.execute("INSERT INTO vendor_pools VALUES(?,?,?,?,?,?)",(pool,org,event,"Private pool",2,0))
                db.execute("INSERT INTO vendor_applications VALUES(?,?,?,?,?,?,?,?,?,?)",(new_id(),org,event,pool,staff_actor,"Private vendor name","dealer",1,"approved",None))
        config=Config(profile="test");now=[1000];clock=lambda:now[0]
        trust=TrustPolicy("https://summary.synthetic.invalid","lfc-staff-owner-summary-api","service")
        issuer=SyntheticAuthority(config,trust,clock=clock);token=issuer.issue(subject,"staff.owner-summary.read").access
        grant=Grant(actor,"service",org,event,"staff.owner-summary.read","allow",1100)
        authority=OwnerSummaryAuthority(config,"LFC-Staff-System",trust,issuer,ServiceDirectory(trust.issuer,subject,actor),(grant,),clock=clock)
        # Create a real shift and two actual volunteer requests through the
        # owning Staff authority. Offboarding one should remove only their
        # actionable pending request, not erase the historical row.
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations import Shifts
        from staff_system.operations.hr import Personnel
        staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
        staff_issuer=SyntheticAuthority(config,staff_trust,clock=clock)
        scope=EventScope(org,event);dept,shift=new_id(),new_id()
        member_ids=[];staff_tokens=[]
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            StaffRepository(store).create_department(scope,dept,"Synthetic department")
            for _ in range(3):
                sub,a=new_id(),new_id()
                member_ids.append(seed_test_operator(store,staff_trust,scope,sub,a,2000))
                staff_tokens.append(staff_issuer.issue(sub," ".join(ADMIN_ACTIONS)).access)
            own=StaffAuthority(store,staff_trust,staff_issuer,clock=clock)
            shifts=Shifts(own)
            assert shifts.create(staff_tokens[0],scope,shift,dept,"Synthetic shift",
                    "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",2)=="created"
            requests=[shifts.apply(t,scope,shift)["id"] for t in staff_tokens[1:]]
            assert {x["request_id"] for x in Personnel(own).roster(staff_tokens[0],scope)["pending"]}==set(requests)
        provider=OwnerSummaryProvider(store_root,authority,profile="test")
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=staff-owner-summary","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        with OwnerSummaryServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                def call(e=event,proof=token,method="GET"):
                    url=f"https://127.0.0.1:{server.server_port}/internal/owner-summary/v1/orgs/{org}/events/{e}"
                    try:
                        with opener.open(urllib.request.Request(url,headers={"Authorization":"Bearer "+proof},method=method),timeout=3) as r:return r.status,json.load(r)
                    except urllib.error.HTTPError as error:return error.code,json.load(error)
                code,row=call();assert code==200 and row["event_state"]=="published" and row["active_staff"]==4 and row["panel_pending"]==1 and row["vendor_approved"]==1,row
                assert row["provider_version"] == VERSION
                assert row["volunteer_pending"]==2
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    own=StaffAuthority(store,staff_trust,staff_issuer,clock=clock)
                    assert own.offboard(staff_tokens[0],scope,member_ids[1])=="offboarded"
                    visible=Personnel(own).roster(staff_tokens[0],scope)["pending"]
                    assert [x["request_id"] for x in visible]==[requests[1]]
                    assert store.connection.execute("SELECT count(*) FROM staff_volunteer_requests WHERE state='pending'").fetchone()[0]==2
                code,row=call();assert code==200 and row["active_staff"]==3
                assert row["volunteer_pending"]==1, "Offboarded volunteer history counted as actionable"
                assert all(x not in json.dumps(row) for x in member_ids+requests)
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    own=StaffAuthority(store,staff_trust,staff_issuer,clock=clock)
                    hr=Personnel(own);selected=hr.roster(staff_tokens[0],scope)["pending"][0]
                    assert hr.review(staff_tokens[0],scope,requests[1],selected["review"],True)=="approved"
                    assert hr.roster(staff_tokens[0],scope)["pending"]==[]
                    assert store.connection.execute("SELECT state FROM staff_volunteer_requests WHERE id=?",(requests[0],)).fetchone()[0]=="pending"
                    assert store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0]==1
                code,row=call();assert code==200 and row["volunteer_pending"]==0 and row["shift_assignments"]==1
                # The aggregate is an operational assignment count, not a
                # count of the retained historical assignment rows. Prove it
                # agrees with owning attendance after offboarding and replacement.
                from staff_system.operations.attendance import Attendance
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    own=StaffAuthority(store,staff_trust,staff_issuer,clock=clock)
                    assert len(Attendance(own).roster(staff_tokens[0],scope,shift)["personnel"])==1
                    assert own.offboard(staff_tokens[0],scope,member_ids[2])=="offboarded"
                    assert Attendance(own).roster(staff_tokens[0],scope,shift)["personnel"]==[]
                    assert store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0]==1
                code,row=call();assert code==200 and row["active_staff"]==2
                assert row["shift_assignments"]==0, "Historical offboarded assignment counted as coverage"
                with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                    own=StaffAuthority(store,staff_trust,staff_issuer,clock=clock)
                    assert Shifts(own).assign(staff_tokens[0],scope,shift,member_ids[0])=="assigned"
                    people=Attendance(own).roster(staff_tokens[0],scope,shift)["personnel"]
                    assert [x["membership_id"] for x in people]==[member_ids[0]]
                    assert store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0]==2
                code,row=call();assert code==200 and row["shift_assignments"]==1
                assert "Private" not in json.dumps(row) and staff_actor not in json.dumps(row)
                assert call(other)[0]==403 and call(proof="bad")[0]==403 and call(method="POST")[0]==405
                wrong=issuer.issue(subject,"staff.event.reference").access;assert call(proof=wrong)[0]==403
                now[0]=1100;assert call()[0]==403
            finally:server.shutdown();thread.join(3)
        with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
            records=[json.loads(r[0]) for r in store.connection.execute("SELECT payload FROM lfc_audit_v1")]
            assert sum(r["action"]=="staff.owner-summary.read" for r in records)==5
    print("Actual Staff aggregate TLS, exact service proof and grant, private fields excluded, scope/expiry/write denial and audit passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
