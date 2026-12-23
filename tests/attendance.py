"""Actual scoped attendance domain transitions against disposable owning store."""
from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import sys,json,ssl,subprocess,urllib.request,urllib.error
from threading import Thread,Barrier
from concurrent.futures import ThreadPoolExecutor

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.values import new_id,format_timestamp,encode_canonical
        from lfc_foundation.security import TlsServerPolicy
        from staff_system.console import ConsoleProvider,ConsoleServer
        from staff_system.domain import EventScope,StaffRepository,migrate,DomainError
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations.shifts import Shifts
        from staff_system.operations.attendance import Attendance
        now=[1800000000];clock=lambda:now[0]
        stamp=lambda epoch:format_timestamp(datetime.fromtimestamp(epoch,timezone.utc))
        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
        org,con,venue,event,dept,shift,other=[new_id() for _ in range(7)];scope=EventScope(org,event)
        subjects=[new_id() for _ in range(4)];actors=[new_id() for _ in subjects]
        with LocalStore(StoreConfig(Path(temp)/"staff","LFC-Staff-System","test")) as store:
            migrate(store);repo=StaffRepository(store)
            repo.create_organization(org,"Synthetic LFC");repo.create_convention(org,con,"Synthetic event");repo.create_venue(org,venue,"Synthetic venue")
            for event_id in (event,other):repo.create_edition(EventScope(org,event_id),con,venue,"Synthetic edition",stamp(now[0]-300),stamp(now[0]+1200))
            repo.create_department(scope,dept,"Synthetic department")
            for subject,actor in zip(subjects,actors):seed_test_operator(store,trust,scope,subject,actor,now[0]+1800)
            tokens=[issuer.issue(subject," ".join(ADMIN_ACTIONS)).access for subject in subjects]
            authority=StaffAuthority(store,trust,issuer,clock=clock);shifts=Shifts(authority)
            assert authority.publish_edition(tokens[0],scope,0)=="published"
            assert shifts.create(tokens[0],scope,shift,dept,"Synthetic shift",stamp(now[0]+10),stamp(now[0]+100),4)=="created"
            members=[store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND edition_id=?",(a,event)).fetchone()[0] for a in actors]
            for member in members[:3]:assert shifts.assign(tokens[0],scope,shift,member)=="assigned"
            hr=Attendance(authority)
            select=lambda token,member:next(r for r in hr.roster(token,scope,shift)["personnel"] if r["membership_id"]==member)
            first=select(tokens[0],members[1]);assert first["state"]=="scheduled" and first["eligible"]==[]
            now[0]+=10
            assert hr.transition(tokens[0],scope,shift,members[1],first["review"],"present")=="conflict"
            first=select(tokens[0],members[1]);assert first["eligible"]==["present"]
            assert hr.transition(tokens[2],scope,shift,members[1],first["review"],"present")=="conflict"
            assert hr.transition(tokens[0],scope,shift,members[3],first["review"],"present")=="denied"
            assert hr.transition(tokens[0],scope,shift,members[0],first["review"],"present")=="denied"
            assert hr.transition(tokens[0],scope,shift,members[1],first["review"],"present")=="present"
            assert hr.transition(tokens[0],scope,shift,members[1],first["review"],"present")=="conflict"
            row=select(tokens[0],members[1]);assert row["state"]=="present" and row["updated_at"]==now[0]
            now[0]+=100
            assert hr.transition(tokens[0],scope,shift,members[1],row["review"],"checked-out")=="checked-out"
            second=select(tokens[0],members[2]);assert second["eligible"]==["no-show"]
            assert hr.transition(tokens[0],scope,shift,members[2],second["review"],"no-show")=="no-show"
            assert store.connection.execute("SELECT count(*) FROM staff_shift_attendance_events").fetchone()[0]==3
            assert select(tokens[0],members[1])["eligible"]==[]
            try:hr.roster(tokens[0],EventScope(org,other),shift);raise AssertionError("Wrong event allowed")
            except DomainError:pass
            assert all(subject not in str(hr.roster(tokens[0],scope,shift)) for subject in subjects)
            # An otherwise active operator needs BOTH exact scopes and current grants.
            for limited_action in ("staff.membership.read","staff.shift.manage"):
                limited=issuer.issue(subjects[0],limited_action).access
                try:hr.roster(limited,scope,shift);raise AssertionError("Missing scope allowed")
                except DomainError:pass

            # Exact fractional UTC boundaries, label drift and concurrent same-review replay.
            shift3=new_id();start=now[0]+5;end=start+5
            assert shifts.create(tokens[0],scope,shift3,dept,"Fractional shift",stamp(start+.999),stamp(end+.999),4)=="created"
            for member in members[1:]:assert shifts.assign(tokens[0],scope,shift3,member)=="assigned"
            select3=lambda member:next(r for r in hr.roster(tokens[0],scope,shift3)["personnel"] if r["membership_id"]==member)
            now[0]=start
            assert select3(members[1])["eligible"]==[]
            now[0]+=1
            old=select3(members[1]);assert old["eligible"]==["present"]
            with store.transaction() as db:db.execute("INSERT INTO staff_personnel_labels VALUES(?,?,?,?,?)",(members[1],org,event,"Named volunteer",1))
            assert hr.transition(tokens[0],scope,shift3,members[1],old["review"],"present")=="conflict"
            exact=select3(members[1]);assert exact["display_name"]=="Named volunteer"
            audit_before=store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
            gate=Barrier(2)
            def concurrent():
                with LocalStore(StoreConfig(Path(temp)/"staff","LFC-Staff-System","test")) as worker:
                    own=Attendance(StaffAuthority(worker,trust,issuer,clock=clock));gate.wait(timeout=5)
                    return own.transition(tokens[0],scope,shift3,members[1],exact["review"],"present")
            with ThreadPoolExecutor(max_workers=2) as pool:
                both=[pool.submit(concurrent) for _ in range(2)]
                assert sorted(f.result(timeout=10) for f in both)==["conflict","present"]
            assert store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]==audit_before+1
            assert store.connection.execute("SELECT actor_id,revision,from_state,to_state,timestamp FROM staff_shift_attendance_events WHERE shift_id=? AND membership_id=?",(shift3,members[1])).fetchall()==[(actors[0],1,"scheduled","present",now[0])]
            now[0]=end
            assert select3(members[2])["eligible"]==["present"]  # End .999 has not elapsed.
            now[0]+=1
            miss=select3(members[2]);assert miss["eligible"]==["no-show"]
            assert hr.transition(tokens[0],scope,shift3,members[2],miss["review"],"no-show")=="no-show"
            off=select3(members[3])
            with store.transaction() as db:db.execute("UPDATE staff_memberships SET state='offboarded' WHERE id=?",(members[3],))
            assert hr.transition(tokens[0],scope,shift3,members[3],off["review"],"no-show")=="denied"
            assert all(row["membership_id"]!=members[3] for row in hr.roster(tokens[0],scope,shift3)["personnel"])
            assert store.connection.execute("SELECT count(*) FROM staff_shift_attendance_events WHERE shift_id=?",(shift3,)).fetchone()[0]==2
            assert store.connection.execute("PRAGMA foreign_key_check").fetchall()==[]
            # Exercise the exact new owning HTTPS console commands independently.
            shift2=new_id()
            assert shifts.create(tokens[0],scope,shift2,dept,"Synthetic second shift",stamp(now[0]+10),stamp(now[0]+80),4)=="created"
            assert shifts.assign(tokens[0],scope,shift2,members[1])=="assigned"
            now[0]+=10
            root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
                "-days","1","-subj","/CN=synthetic-attendance","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            key.chmod(0o600);ctx=ssl.create_default_context(cafile=str(cert))
            with ConsoleServer(ConsoleProvider(root/"staff",trust,issuer,profile="test",clock=clock),TlsServerPolicy(cert,key),profile="test") as server:
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def call(command,body,token=tokens[0]):
                    url=f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{org}/events/{event}/console/{command}"
                    req=urllib.request.Request(url,data=encode_canonical(body),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                    try:
                        with urllib.request.urlopen(req,context=ctx,timeout=5) as response:return response.status,json.load(response)
                    except urllib.error.HTTPError as error:return error.code,json.load(error)
                try:
                    code,view=call("hr-attendance-roster",{"shift_id":shift2});assert code==200
                    item=view["personnel"][0];body={"shift_id":shift2,"membership_id":item["membership_id"],"review":item["review"],"target":"present"}
                    assert call("hr-attendance-transition",body,tokens[2])[0]==409
                    assert call("hr-attendance-transition",body)==(200,{"state":"present"})
                    assert call("hr-attendance-transition",body)[0]==409
                finally:server.shutdown();thread.join(3)
            android_trust=TrustPolicy(trust.issuer,"lfc-staff-android-api","staff",staff_acr=trust.staff_acr,max_access_seconds=1800)
            android=ConsoleProvider(root/"staff",android_trust,SyntheticAuthority(Config(profile="test"),android_trust,clock=clock),profile="test",clock=clock)
            assert android.invoke("",None,org,event,"hr-attendance-roster",{"shift_id":shift2})[0]==404
            assert android.invoke("",None,org,event,"hr-attendance-transition",body)[0]==404
            print("Actual owning operational attendance and TLS console, exact review, role/actor/scope/time, Android and terminal replay denial passed.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve())
