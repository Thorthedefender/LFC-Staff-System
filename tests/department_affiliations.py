"""Actual owning scoped department affiliation, migration and HTTPS regressions."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier,Thread
import sys,json,ssl,subprocess,urllib.request,urllib.error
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
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations.departments import DepartmentAffiliations
        from staff_system.operations.shifts import Shifts
        now=1800000000;clock=lambda:now
        stamp=lambda epoch:format_timestamp(datetime.fromtimestamp(epoch,timezone.utc))
        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
        org,con,venue,event,dept_a,dept_b,other,foreign,shift=[new_id() for _ in range(9)]
        scope=EventScope(org,event);other_scope=EventScope(org,other)
        subjects=[new_id() for _ in range(2)];actors=[new_id() for _ in subjects]
        root=Path(temp);store_root=root/"staff";cfg=StoreConfig(store_root,"LFC-Staff-System","test")
        with LocalStore(cfg) as store:
            migrate(store);repo=StaffRepository(store)
            repo.create_organization(org,"Synthetic LFC");repo.create_convention(org,con,"Synthetic event");repo.create_venue(org,venue,"Synthetic venue")
            for s in (scope,other_scope):repo.create_edition(s,con,venue,"Synthetic edition",stamp(now-100),stamp(now+1200))
            repo.create_department(scope,dept_a,"Registration");repo.create_department(scope,dept_b,"Operations");repo.create_department(other_scope,foreign,"Foreign")
            for subject,actor in zip(subjects,actors):seed_test_operator(store,trust,scope,subject,actor,now+1800)
            tokens=[issuer.issue(subject," ".join(ADMIN_ACTIONS)).access for subject in subjects]
            authority=StaffAuthority(store,trust,issuer,clock=clock);inv=Invitations(authority);shifts=Shifts(authority)
            volunteer_subject=new_id();request=inv.request(tokens[0],scope,volunteer_subject,"volunteer",now+900,display_name="Synthetic River")
            assert inv.approve(tokens[1],scope,request)=="approved"
            gift=inv.issue(tokens[0],scope,request);member=gift.membership_id
            volunteer=issuer.issue(volunteer_subject,"staff.shift.read").access;assert inv.accept(gift.secret,volunteer)=="accepted"
            assert authority.publish_edition(tokens[0],scope,0)=="published"
            assert shifts.create(tokens[0],scope,shift,dept_a,"Synthetic shift",stamp(now+10),stamp(now+100),2)=="created"
            assert shifts.assign(tokens[0],scope,shift,member)=="assigned"
            before_grants=store.connection.execute("SELECT * FROM staff_grants ORDER BY membership_id,action,effect").fetchall()
            before_members=store.connection.execute("SELECT * FROM staff_memberships ORDER BY id").fetchall()
            before_assignments=store.connection.execute("SELECT * FROM staff_shift_assignments ORDER BY shift_id,membership_id").fetchall()
            hr=DepartmentAffiliations(authority)
            def person():return next(r for r in hr.roster(tokens[0],scope)["personnel"] if r["membership_id"]==member)
            def preview(dept):return hr.preview(tokens[0],scope,member,dept)
            def confirm(dept,p):return hr.confirm(tokens[0],scope,member,dept,p["review"])
            def denied(call):
                try:call()
                except DomainError:return
                raise AssertionError("Expected authorization denial")
            roster=hr.roster(tokens[0],scope);assert not roster["limited"] and len(roster["departments"])==2
            assert person()["display_name"]=="Synthetic River" and person()["department"] is None and person()["revision"]==0
            assert all(s not in str(roster) for s in subjects+[volunteer_subject]+actors)
            denied(lambda:hr.roster(volunteer,scope))
            for action in ("staff.membership.read","staff.shift.manage"):
                limited=issuer.issue(subjects[0],action).access
                denied(lambda:hr.roster(limited,scope))
                denied(lambda:hr.preview(limited,scope,member,dept_a))
            denied(lambda:hr.roster(tokens[0],other_scope))
            own=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=?",(actors[0],)).fetchone()[0]
            assert hr.preview(tokens[0],scope,own,dept_a)=="denied"
            assert preview(foreign)=="denied" and preview(new_id())=="denied"
            assert preview(None)=="denied"
            plan=preview(dept_a);assert plan["before"] is None and plan["after"]=={"id":dept_a,"name":"Registration"}
            assert hr.confirm(tokens[1],scope,member,dept_a,plan["review"])=="conflict"
            assert hr.confirm(tokens[0],scope,member,dept_b,plan["review"])=="conflict"
            assert confirm(dept_a,plan)=="updated" and person()["revision"]==1
            denied(lambda:shifts.assign(volunteer,scope,shift,member))
            assert store.connection.execute("SELECT * FROM staff_grants ORDER BY membership_id,action,effect").fetchall()==before_grants
            assert confirm(dept_a,plan)=="conflict" and preview(dept_a)=="denied"
            plan=preview(dept_b)
            with store.transaction() as db:db.execute("UPDATE staff_personnel_labels SET display_name=?,revision=revision+1 WHERE membership_id=?",("Synthetic River II",member))
            assert confirm(dept_b,plan)=="conflict"
            plan=preview(dept_b)
            with store.transaction() as db:db.execute("UPDATE departments SET name=? WHERE id=?",("Operations revised",dept_b))
            assert confirm(dept_b,plan)=="conflict"
            plan=preview(dept_b);assert plan["before"]["id"]==dept_a and plan["after"]["name"]=="Operations revised"
            audit_before=store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
            barrier=Barrier(2)
            def worker():
                with LocalStore(cfg) as worker_store:
                    action=DepartmentAffiliations(StaffAuthority(worker_store,trust,issuer,clock=clock));barrier.wait(timeout=5)
                    return action.confirm(tokens[0],scope,member,dept_b,plan["review"])
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes=[pool.submit(worker) for _ in range(2)];assert sorted(x.result(timeout=10) for x in outcomes)==["conflict","updated"]
            assert store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]==audit_before+1
            audit_payload=store.connection.execute("SELECT payload FROM lfc_audit_v1 ORDER BY rowid DESC LIMIT 1").fetchone()[0]
            from lfc_foundation.values import decode_canonical
            assert decode_canonical(audit_payload)["resource_id"]==member
            assert person()["department"]["id"]==dept_b and person()["revision"]==2
            clear=preview(None);assert clear["after"] is None
            assert confirm(None,clear)=="updated" and person()["department"] is None and person()["revision"]==3
            assert confirm(None,clear)=="conflict"
            assert store.connection.execute("SELECT actor_id,revision,before_department_id,after_department_id,timestamp FROM staff_department_affiliation_events WHERE membership_id=? ORDER BY revision",(member,)).fetchall()==[(actors[0],1,None,dept_a,now),(actors[0],2,dept_a,dept_b,now),(actors[0],3,dept_b,None,now)]
            assert store.connection.execute("SELECT * FROM staff_grants ORDER BY membership_id,action,effect").fetchall()==before_grants
            assert store.connection.execute("SELECT * FROM staff_memberships ORDER BY id").fetchall()==before_members
            assert store.connection.execute("SELECT * FROM staff_shift_assignments ORDER BY shift_id,membership_id").fetchall()==before_assignments
            denied(lambda:shifts.assign(volunteer,scope,shift,member))
            # Real separate TLS console owning route: read, preview, apply and clear.
            cert,key=root/"cert.pem",root/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-department","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
            key.chmod(0o600);ctx=ssl.create_default_context(cafile=str(cert))
            with ConsoleServer(ConsoleProvider(store_root,trust,issuer,profile="test",clock=clock),TlsServerPolicy(cert,key),profile="test") as server:
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def call(command,body,token=tokens[0],s=scope):
                    url=f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{s.org_id}/events/{s.edition_id}/console/{command}"
                    req=urllib.request.Request(url,data=encode_canonical(body),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                    try:
                        with urllib.request.urlopen(req,context=ctx,timeout=5) as response:return response.status,json.load(response)
                    except urllib.error.HTTPError as error:return error.code,json.load(error)
                try:
                    assert call("hr-department-roster",{},volunteer)[0]==403
                    assert call("hr-department-roster",{},s=other_scope)[0]==403
                    assert call("hr-department-roster",{})[0]==200
                    body={"membership_id":member,"department_id":dept_a};status,review=call("hr-department-preview",body);assert status==200 and review["after"]["id"]==dept_a
                    exact={**body,"review":review["review"]}
                    assert call("hr-department-confirm",exact,tokens[1])[0]==409
                    assert call("hr-department-confirm",exact)==(200,{"state":"updated"})
                    assert call("hr-department-confirm",exact)[0]==409
                    assert call("hr-department-confirm",exact,volunteer)[0]==403
                    before_offboard=call("hr-department-preview",{**body,"department_id":None})[1]
                    assert authority.offboard(tokens[0],scope,member)=="offboarded"
                    assert call("hr-department-confirm",{"membership_id":member,"department_id":None,"review":before_offboard["review"]})[0]==409
                    assert all(r["membership_id"]!=member for r in call("hr-department-roster",{})[1]["personnel"])
                finally:server.shutdown();thread.join(3)
            android_trust=TrustPolicy(trust.issuer,"lfc-staff-android-api","staff",staff_acr=trust.staff_acr,max_access_seconds=1800)
            android=ConsoleProvider(store_root,android_trust,SyntheticAuthority(Config(profile="test"),android_trust,clock=clock),profile="test",clock=clock)
            for command,body in (("hr-department-roster",{}),("hr-department-preview",{"membership_id":member,"department_id":None}),("hr-department-confirm",exact)):
                assert android.invoke("",None,org,event,command,body)[0]==404
            # Bounded roster disables edits even if the exact requested row occurs first.
            remaining=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=?",(actors[1],)).fetchone()[0]
            plan=hr.preview(tokens[0],scope,remaining,dept_b);assert type(plan) is dict
            for n in range(99):repo.create_department(scope,new_id(),f"Synthetic department {n:03d}")
            limited=hr.roster(tokens[0],scope);assert limited["limited"] and len(limited["departments"])==100
            assert all(not row["can_change"] for row in limited["personnel"])
            assert hr.confirm(tokens[0],scope,remaining,dept_b,plan["review"])=="conflict"
            # On a second isolated scope, closing the edition invalidates an otherwise exact review.
            second_subjects=[new_id(),new_id()];second_actors=[new_id(),new_id()]
            for subject,actor in zip(second_subjects,second_actors):seed_test_operator(store,trust,other_scope,subject,actor,now+1800)
            second_token=issuer.issue(second_subjects[0]," ".join(ADMIN_ACTIONS)).access
            second_member=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=?",(second_actors[1],)).fetchone()[0]
            assert authority.publish_edition(second_token,other_scope,0)=="published"
            event_plan=hr.preview(second_token,other_scope,second_member,foreign);assert type(event_plan) is dict
            assert repo.transition(other_scope,1,"closed")=="updated"
            assert hr.confirm(second_token,other_scope,second_member,foreign,event_plan["review"])=="conflict"
            assert all(not row["can_change"] for row in hr.roster(second_token,other_scope)["personnel"])
            assert store.connection.execute("PRAGMA foreign_key_check").fetchall()==[]
    print("Actual owning department roster/preview/confirm, scope/time/name/concurrency, no permission or scheduled-work change, HTTPS and Android denial passed.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve())
