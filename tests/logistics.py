"""Real owning records and test HTTPS operations adapter."""
from pathlib import Path
import subprocess
import ssl
import json
import urllib.request
import urllib.error
import sys
import tempfile
import unittest
from threading import Thread, Barrier
from concurrent.futures import ThreadPoolExecutor

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.logistics import Inventory,Workboard,Dashboard
        from staff_system.logistics.provider import LogisticsProvider
        from staff_system.logistics.server import LogisticsServer

        class LogisticsTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.root=Path(self.temp.name)
                self.store=LocalStore(StoreConfig(self.root,"LFC-Staff-System","test"));self.addCleanup(self.store.close)
                migrate(self.store)
                repo=StaffRepository(self.store);org,con,venue,e1,e2,self.dept=[new_id() for _ in range(6)]
                self.scope,self.other=EventScope(org,e1),EventScope(org,e2)
                repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic con");repo.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):repo.create_edition(scope,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                repo.create_department(self.scope,self.dept,"Synthetic department")
                self.trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                self.issuer=SyntheticAuthority(Config(profile="test"),self.trust,clock=lambda:1000)
                self.auth=StaffAuthority(self.store,self.trust,self.issuer,clock=lambda:1000)
                self.inv=Invitations(self.auth);self.admins=[]
                for _ in range(2):
                    subject=new_id()
                    seed_test_operator(self.store,self.trust,self.scope,subject,new_id(),2000)
                    self.admins.append(self.issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                self.a,self.am=self.invite()
                self.b,self.bm=self.invite()
                self.inventory=Inventory(self.auth);self.work=Workboard(self.auth);self.dash=Dashboard(self.auth)

            def invite(self):
                subject=new_id()
                req=self.inv.request(self.admins[0],self.scope,subject,"volunteer",1800)
                self.assertEqual(self.inv.approve(self.admins[1],self.scope,req),"approved")
                inv=self.inv.issue(self.admins[0],self.scope,req)
                token=self.issuer.issue(subject,"staff.shift.read staff.inventory.manage staff.shift.manage").access
                self.assertEqual(self.inv.accept(inv.secret,token),"accepted")
                return token,inv.membership_id

            def test_equipment_capacity_scope_and_replay(self):
                admin=self.admins[0];item,loan,second=new_id(),new_id(),new_id()
                self.assertEqual(self.inventory.create(admin,self.scope,item,self.dept,"Synthetic radios",2),"created")
                self.assertEqual(self.inventory.checkout(admin,self.scope,loan,item,self.am,2),"checked-out")
                self.assertEqual(self.inventory.checkout(admin,self.scope,loan,item,self.am,2),"checked-out")
                self.assertEqual(self.inventory.checkout(admin,self.scope,second,item,self.bm,1),"insufficient")
                self.assertEqual(self.dash.view(admin,self.scope)["inventory"][0]["available"],0)
                self.assertEqual(self.dash.view(self.a,self.scope)["inventory"],[])
                with self.assertRaises(DomainError):self.inventory.checkout(self.a,self.scope,second,item,self.am,1)
                with self.assertRaises(DomainError):self.inventory.return_loan(admin,self.other,loan)
                self.assertEqual(self.inventory.return_loan(admin,self.scope,loan),"returned")
                self.assertEqual(self.inventory.return_loan(admin,self.scope,loan),"returned")
                self.assertEqual(self.inventory.checkout(admin,self.scope,second,item,self.bm,1),"checked-out")
                self.assertEqual(self.dash.view(admin,self.scope)["inventory"][0]["available"],1)

            def test_equipment_item_and_loan_ack_after_event_closure(self):
                admin=self.admins[0];item,loan=new_id(),new_id()
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                payload={"item":item,"dept":self.dept,"name":"Synthetic radios","amount":2}
                checkout={"loan":loan,"item":item,"membership":self.am,"amount":1}
                def invoke(command,body,token=admin,scope=self.scope):
                    return provider.invoke(token,scope.org_id,scope.edition_id,command,body)
                self.assertEqual(invoke("item-create",payload),(200,{"state":"created"}))
                self.assertEqual(invoke("equipment-checkout",checkout),(200,{"state":"checked-out"}))
                self.assertEqual(self.auth.offboard(admin,self.scope,self.am),"offboarded")
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                def counts():
                    return tuple(self.store.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                                 for table in ("logistics_items","logistics_loans","lfc_audit_v1"))
                before=counts()
                self.assertEqual(invoke("item-create",payload),(200,{"state":"created"}))
                self.assertEqual(invoke("item-create",{**payload,"amount":3}),(409,{"code":"unavailable"}))
                self.assertEqual(invoke("item-create",{**payload,"item":new_id()}),(409,{"code":"unavailable"}))
                self.assertEqual(invoke("item-create",payload,self.a)[0],403)
                self.assertEqual(invoke("item-create",payload,scope=self.other)[0],403)
                self.assertEqual(invoke("equipment-checkout",checkout),(200,{"state":"checked-out"}))
                self.assertEqual(invoke("equipment-checkout",{**checkout,"loan":new_id()})[0],409)
                self.assertEqual(counts(),before)
                self.assertEqual(self.dash.view(admin,self.scope)["inventory"][0]["available"],1)
                self.assertEqual(invoke("equipment-return",{"loan":loan}),(200,{"state":"returned"}))
                self.assertEqual(invoke("equipment-checkout",checkout),(200,{"state":"returned"}))
                self.assertEqual(invoke("equipment-return",{"loan":loan}),(200,{"state":"returned"}))
                self.assertEqual(counts(),(before[0],before[1],before[2]+1))
                self.assertEqual(self.dash.view(admin,self.scope)["inventory"][0]["available"],2)

            def test_concurrent_exact_inventory_item_and_loan(self):
                admin=self.admins[0];item,loan=new_id(),new_id()
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                def count(table):
                    return self.store.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                def twice(command,payload):
                    barrier=Barrier(2)
                    def attempt(_):
                        barrier.wait(timeout=4)
                        return provider.invoke(admin,self.scope.org_id,self.scope.edition_id,command,payload)
                    with ThreadPoolExecutor(max_workers=2) as pool:return list(pool.map(attempt,(0,1)))
                before=count("lfc_audit_v1")
                payload={"item":item,"dept":self.dept,"name":"Synthetic printer","amount":1}
                self.assertEqual(twice("item-create",payload),[(200,{"state":"created"})]*2)
                self.assertEqual(count("logistics_items"),1)
                self.assertEqual(twice("equipment-checkout",{"loan":loan,"item":item,"membership":self.bm,"amount":1}),[(200,{"state":"checked-out"})]*2)
                self.assertEqual(count("logistics_loans"),1)
                self.assertEqual(count("lfc_audit_v1"),before+2)
                self.assertEqual(self.dash.view(admin,self.scope)["inventory"][0]["available"],0)

            def test_tasks_private_dash_announcements_and_offboard(self):
                admin=self.admins[0];task,notice=new_id(),new_id()
                self.assertEqual(self.work.create_task(admin,self.scope,task,self.dept,self.am,"Synthetic task"),"assigned")
                self.assertEqual(self.work.announce(admin,self.scope,notice,"Synthetic notice","Internal fixture"),"published")
                one=self.dash.view(self.a,self.scope);two=self.dash.view(self.b,self.scope)
                self.assertEqual(one["tasks"][0]["id"],task);self.assertEqual(two["tasks"],[])
                self.assertEqual(one["announcements"],two["announcements"])
                self.assertEqual(self.work.advance(self.b,self.scope,task,0,"in-progress"),"denied")
                self.assertEqual(self.work.advance(self.a,self.scope,task,0,"cancelled"),"denied")
                self.assertEqual(self.work.advance(self.a,self.scope,task,0,"in-progress"),"in-progress")
                self.assertEqual(self.work.advance(self.a,self.scope,task,0,"completed"),"conflict")
                self.assertEqual(self.work.advance(self.a,self.scope,task,1,"completed"),"completed")
                self.assertEqual(self.work.retract(admin,self.scope,notice),"retracted")
                self.assertEqual(self.dash.view(self.a,self.scope)["announcements"],[])
                self.assertEqual(self.auth.offboard(admin,self.scope,self.am),"offboarded")
                with self.assertRaises(DomainError):self.dash.view(self.a,self.scope)

            def test_task_advance_current_exact_retry(self):
                admin=self.admins[0];task=new_id()
                self.assertEqual(self.work.create_task(admin,self.scope,task,self.dept,self.am,"Synthetic task"),"assigned")
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                start={"task":task,"expected":0,"target":"in-progress"}
                def submit(token=self.a,value=start,scope=self.scope):
                    return provider.invoke(token,scope.org_id,scope.edition_id,"task-advance",value)
                def count(table):
                    return self.store.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                audit=count("lfc_audit_v1")
                barrier=Barrier(2)
                def attempt(_):
                    barrier.wait(timeout=4)
                    return submit()
                with ThreadPoolExecutor(max_workers=2) as pool:
                    self.assertEqual(list(pool.map(attempt,(0,1))),[(200,{"state":"in-progress"})]*2)
                self.assertEqual(count("logistics_task_history"),1)
                self.assertEqual(count("lfc_audit_v1"),audit)
                self.assertEqual(submit(self.b)[0],403)
                self.assertEqual(submit(admin)[0],409)
                self.assertEqual(submit(value={**start,"target":"completed"})[0],409)
                self.assertEqual(submit(scope=self.other)[0],403)
                complete={**start,"expected":1,"target":"completed"}
                self.assertEqual(submit(value=complete),(200,{"state":"completed"}))
                self.assertEqual(submit()[0],409) # older history is not current state
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                self.assertEqual(submit(value=complete),(200,{"state":"completed"}))
                self.assertEqual(submit(admin,complete)[0],409)
                self.assertEqual(submit(value={**complete,"expected":2})[0],409)
                self.assertEqual(count("logistics_task_history"),2)
                self.assertEqual(count("lfc_audit_v1"),audit)
                self.assertEqual(self.auth.offboard(admin,self.scope,self.am),"offboarded")
                self.assertEqual(submit(value=complete)[0],403)
                self.assertEqual(self.store.connection.execute("SELECT state,revision FROM logistics_tasks WHERE id=?",(task,)).fetchone(),("completed",2))

            def test_notice_lost_ack_after_closure_and_withdrawal(self):
                admin=self.admins[0];notice=new_id()
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                payload={"announcement":notice,"title":"Synthetic internal notice","body":"Internal fixture"}
                def submit(token=admin,scope=self.scope,value=payload):
                    return provider.invoke(token,scope.org_id,scope.edition_id,"announcement-publish",value)
                def counts():
                    return tuple(self.store.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                                 for table in ("logistics_announcements","lfc_audit_v1"))
                baseline=counts()
                barrier=Barrier(2)
                def attempt(_):
                    barrier.wait(timeout=4)
                    return submit()
                with ThreadPoolExecutor(max_workers=2) as pool:
                    self.assertEqual(list(pool.map(attempt,(0,1))),[(200,{"state":"published"})]*2)
                self.assertEqual(counts(),(baseline[0]+1,baseline[1]+1))
                # A different author cannot acknowledge the same publication.
                self.assertEqual(submit(self.admins[1]),(409,{"code":"conflict"}))
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                before=counts()
                self.assertEqual(submit(),(200,{"state":"published"}))
                self.assertEqual(submit(self.admins[1]),(409,{"code":"unavailable"}))
                self.assertEqual(submit(self.a)[0],403)
                self.assertEqual(submit(scope=self.other)[0],403)
                for value in ({**payload,"title":"Changed"},{**payload,"body":"Changed"},{**payload,"announcement":new_id()}):
                    self.assertEqual(submit(value=value),(409,{"code":"unavailable"}))
                self.assertEqual(counts(),before)
                self.assertEqual(len(self.dash.view(admin,self.scope)["announcements"]),1)
                self.assertEqual(provider.invoke(admin,self.scope.org_id,self.scope.edition_id,
                                                 "announcement-retract",{"announcement":notice}),(200,{"state":"retracted"}))
                self.assertEqual(submit(),(200,{"state":"retracted"}))
                self.assertEqual(self.dash.view(admin,self.scope)["announcements"],[])
                self.assertEqual(counts(),(before[0],before[1]+1))

            def test_task_creation_lost_ack_after_offboarding(self):
                admin=self.admins[0];task=new_id()
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                payload={"task":task,"dept":self.dept,"assignee":self.am,"title":"Synthetic task"}
                def submit(token=admin,scope=self.scope,value=payload):
                    return provider.invoke(token,scope.org_id,scope.edition_id,"task-create",value)
                self.assertEqual(submit(),(200,{"state":"assigned"}))
                self.assertEqual(self.work.advance(self.a,self.scope,task,0,"in-progress"),"in-progress")
                self.assertEqual(self.auth.offboard(admin,self.scope,self.am),"offboarded")
                def counts():
                    return tuple(self.store.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                                 for table in ("logistics_tasks","logistics_task_history","lfc_audit_v1"))
                before=counts()
                self.assertEqual(submit(),(200,{"state":"in-progress"}))
                self.assertEqual(submit(self.a)[0],403)
                self.assertEqual(submit(self.b)[0],403)
                self.assertEqual(submit(scope=self.other)[0],403)
                self.assertEqual(submit(value={**payload,"title":"Different task"})[0],409)
                self.assertEqual(submit(value={**payload,"task":new_id()})[0],409)
                self.assertEqual(counts(),before)
                self.assertEqual(self.dash.view(admin,self.scope)["tasks"],[
                    {"id":task,"title":"Synthetic task","state":"in-progress","revision":1}])

            def test_task_creation_lost_ack_after_event_closure(self):
                admin=self.admins[0];task=new_id()
                self.assertEqual(self.work.create_task(admin,self.scope,task,self.dept,self.am,"Synthetic task"),"assigned")
                self.assertEqual(self.work.advance(self.a,self.scope,task,0,"in-progress"),"in-progress")
                self.assertEqual(self.work.advance(self.a,self.scope,task,1,"completed"),"completed")
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                audit=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.work.create_task(admin,self.scope,task,self.dept,self.am,"Synthetic task"),"completed")
                self.assertEqual(self.work.create_task(admin,self.scope,task,self.dept,self.am,"Different task"),"unavailable")
                self.assertEqual(self.work.create_task(admin,self.scope,new_id(),self.dept,self.am,"New task"),"unavailable")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                self.assertEqual(self.store.connection.execute("SELECT state,revision FROM logistics_tasks WHERE id=?",(task,)).fetchone(),("completed",2))

            def test_atomic_last_equipment_race(self):
                item=new_id()
                self.assertEqual(self.inventory.create(self.admins[0],self.scope,item,self.dept,"Synthetic radio",1),"created")
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                barrier=Barrier(2)
                def attempt(member):
                    barrier.wait(timeout=4)
                    return provider.invoke(self.admins[0],self.scope.org_id,self.scope.edition_id,"equipment-checkout",
                                           {"loan":new_id(),"item":item,"membership":member,"amount":1})
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(attempt,(self.am,self.bm)))
                self.assertEqual(sorted(status for status,_ in results),[200,409])
                self.assertEqual(self.dash.view(self.admins[0],self.scope)["inventory"][0]["available"],0)

            def test_actual_tls_api(self):
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-logistics","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                provider=LogisticsProvider(self.root,self.trust,self.issuer,profile="test",clock=lambda:1000)
                manifest=json.loads((ROOT/"src/staff_system/logistics/logistics-v1.json").read_text())
                from staff_system.logistics.provider import COMMANDS
                self.assertEqual(manifest["post"],{k:list(v[2]) for k,v in COMMANDS.items()})
                with LogisticsServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    url=f"https://127.0.0.1:{server.server_port}/staff/v1/orgs/{self.scope.org_id}/events/{self.scope.edition_id}/logistics/"
                    context=ssl.create_default_context(cafile=str(cert))
                    def request(route,token=None,payload=None):
                        headers={} if token is None else {"Authorization":"Bearer "+token}
                        if payload is not None:headers["Content-Type"]="application/json"
                        req=urllib.request.Request(url+route,data=None if payload is None else json.dumps(payload).encode(),headers=headers)
                        try:
                            with urllib.request.urlopen(req,context=context,timeout=3) as response:return response.status,json.load(response)
                        except urllib.error.HTTPError as exc:return exc.code,json.load(exc)
                    try:
                        item=new_id();body={"item":item,"dept":self.dept,"name":"Synthetic badge printer","amount":2}
                        self.assertEqual(request("dashboard")[0],403)
                        self.assertEqual(request("item-create",self.a,body)[0],403)
                        self.assertEqual(request("item-create",self.admins[0],{**body,"unknown":1})[0],400)
                        self.assertEqual(request("item-create",self.admins[0],body),(200,{"state":"created"}))
                        self.assertEqual(request("dashboard",self.admins[0])[1]["inventory"][0]["available"],2)
                        self.assertEqual(request("dashboard",self.a)[1]["inventory"],[])
                        task={"task":new_id(),"dept":self.dept,"assignee":self.am,"title":"Synthetic setup"}
                        self.assertEqual(request("task-create",self.admins[0],task),(200,{"state":"assigned"}))
                        self.assertEqual(request("task-advance",self.a,{"task":task["task"],"expected":0,"target":"in-progress"}),(200,{"state":"in-progress"}))
                        self.assertEqual(request("task-advance",self.a,{"task":task["task"],"expected":0,"target":"in-progress"}),(200,{"state":"in-progress"}))
                        self.assertEqual(request("task-advance",self.admins[0],{"task":task["task"],"expected":0,"target":"in-progress"})[0],409)
                        self.assertEqual(self.auth.offboard(self.admins[0],self.scope,self.am),"offboarded")
                        self.assertEqual(request("task-create",self.admins[0],task),(200,{"state":"in-progress"}))
                        self.assertEqual(request("task-create",self.a,task)[0],403)
                        self.assertEqual(request("task-create",self.admins[0],{**task,"task":new_id()})[0],409)
                        notice={"announcement":new_id(),"title":"Synthetic notice","body":"Internal fixture"}
                        self.assertEqual(request("announcement-publish",self.admins[0],notice),(200,{"state":"published"}))
                        repo=StaffRepository(self.store)
                        self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                        self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                        audit=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                        self.assertEqual(request("announcement-publish",self.admins[0],notice),(200,{"state":"published"}))
                        self.assertEqual(request("announcement-publish",self.admins[0],{**notice,"body":"Changed"})[0],409)
                        self.assertEqual(request("announcement-publish",self.b,notice)[0],403)
                        self.assertEqual(request("item-create",self.admins[0],body),(200,{"state":"created"}))
                        self.assertEqual(request("item-create",self.admins[0],{**body,"amount":3})[0],409)
                        self.assertEqual(request("item-create",self.admins[0],{**body,"item":new_id()})[0],409)
                        self.assertEqual(request("dashboard",self.admins[0])[1]["inventory"][0]["available"],2)
                        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                    finally:server.shutdown();thread.join(3)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(LogisticsTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
