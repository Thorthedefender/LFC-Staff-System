from pathlib import Path
import sys,tempfile,subprocess,unittest
from threading import Thread
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.values import new_id
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
        from staff_system.domain import StaffRepository,EventScope,DomainError,migrate
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.program import Programs,PublicProgramProvider,PublicProgramServer

        class ProgramTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.root=Path(self.temp.name);self.store=LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test"));self.addCleanup(self.store.close);migrate(self.store)
                r=StaffRepository(self.store);org,con,venue,e1,e2=[new_id() for _ in range(5)];self.scope,self.other=EventScope(org,e1),EventScope(org,e2)
                r.create_organization(org,"Synthetic org");r.create_convention(org,con,"Synthetic convention");r.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):r.create_edition(scope,con,venue,"Synthetic program","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                r.transition(self.scope,0,"published")
                trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:1000)
                self.auth=StaffAuthority(self.store,trust,issuer,clock=lambda:1000);self.program=Programs(self.auth)
                self.tokens=[]
                for _ in range(3):
                    subject,actor=new_id(),new_id();seed_test_operator(self.store,trust,self.scope,subject,actor,2000)
                    self.tokens.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                self.room1,self.room2=new_id(),new_id()
                for room,name in ((self.room1,"Room One"),(self.room2,"Room Two")):self.assertEqual(self.program.room(self.tokens[0],self.scope,room,name,50),"created")

            def apply(self,index,title):
                app=new_id()
                self.assertEqual(self.program.apply(self.tokens[index],self.scope,app,title,"Synthetic description",60),"pending")
                self.assertEqual(self.program.review(self.tokens[index],self.scope,app,True),"denied")
                self.assertEqual(self.program.review(self.tokens[0],self.scope,app,True),"approved")
                return app

            def schedule(self,app,room,start,end):
                item=new_id();result=self.program.schedule(self.tokens[0],self.scope,item,app,room,f"2027-01-01T{start}:00:00.000Z",f"2027-01-01T{end}:00:00.000Z")
                return item,result

            def test_room_presenter_conflict_and_public_tls(self):
                first=self.apply(1,"First panel");second=self.apply(2,"Second panel");third=self.apply(1,"Another panel")
                item,state=self.schedule(first,self.room1,"09","10");self.assertEqual(state,"scheduled")
                self.assertEqual(self.schedule(second,self.room1,"09","10")[1],"time-conflict")
                self.assertEqual(self.schedule(third,self.room2,"09","10")[1],"time-conflict")
                next_item,state=self.schedule(second,self.room1,"10","11");self.assertEqual(state,"scheduled")
                self.assertEqual(self.program.publish(self.tokens[0],self.scope,item,0),"published")
                self.assertEqual(self.program.publish(self.tokens[0],self.scope,item,0),"conflict")
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-program","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                with PublicProgramServer(PublicProgramProvider(self.root/"staff",profile="test"),TlsServerPolicy(cert,key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=cert)),retry=RetryPolicy(attempts=1))
                        result=client.request("GET",f"/public/v1/events/{self.scope.edition_id}/program",timeout=3).value
                        self.assertEqual([p["title"] for p in result["items"]],["First panel"])
                        self.assertEqual(result["items"][0]["room"],"Room One")
                        self.assertNotIn("applicant",str(result));self.assertNotIn("Second panel",str(result))
                        with self.assertRaises(CommunicationError):client.request("GET",f"/public/v1/events/{self.other.edition_id}/program",timeout=3)
                        self.assertEqual(self.program.cancel(self.tokens[0],self.scope,item,1),"cancelled")
                        updated=client.request("GET",f"/public/v1/events/{self.scope.edition_id}/program",timeout=3).value
                        self.assertEqual(updated["items"],[])
                    finally:server.shutdown();thread.join(3)

            def test_program_room_retries_and_name_conflicts(self):
                room=new_id()
                self.assertEqual(self.program.room(self.tokens[0],self.scope,room,"Another room",75),"created")
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.program.room(self.tokens[0],self.scope,room,"Another room",75),"created")
                self.assertEqual(self.program.room(self.tokens[0],self.scope,room,"Changed room",75),"conflict")
                self.assertEqual(self.program.room(self.tokens[0],self.scope,new_id(),"Another room",75),"conflict")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM program_rooms").fetchone()[0],3)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                StaffRepository(self.store).transition(self.scope,1,"closed")
                self.assertEqual(self.program.room(self.tokens[0],self.scope,room,"Another room",75),"created")
                self.assertEqual(self.program.room(self.tokens[0],self.scope,new_id(),"Fresh room",75),"unavailable")
                with self.assertRaises(DomainError):
                    self.program.room(self.tokens[0],self.other,room,"Another room",75)

            def test_program_schedule_retries_and_conflicts(self):
                first=self.apply(1,"First panel");second=self.apply(2,"Second panel")
                item,state=self.schedule(first,self.room1,"09","10");self.assertEqual(state,"scheduled")
                starts,ends="2027-01-01T09:00:00.000Z","2027-01-01T10:00:00.000Z"
                def retry(app=first,room=self.room1,start=starts,end=ends):
                    return self.program.schedule(self.tokens[0],self.scope,item,app,room,start,end)
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(retry(),"scheduled")
                self.assertEqual(retry(room=self.room2),"conflict")
                self.assertEqual(retry(app=second,room=self.room2),"conflict")
                self.assertEqual(self.schedule(first,self.room2,"10","11")[1],"already-scheduled")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                self.assertEqual(self.program.publish(self.tokens[0],self.scope,item,0),"published")
                self.assertEqual(retry(),"published")
                self.assertEqual(self.program.cancel(self.tokens[0],self.scope,item,1),"cancelled")
                self.assertEqual(retry(),"cancelled")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM program_items").fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before+2)
                StaffRepository(self.store).transition(self.scope,1,"closed")
                self.assertEqual(retry(),"cancelled")
                self.assertEqual(self.schedule(second,self.room2,"10","11")[1],"unavailable")
                with self.assertRaises(DomainError):
                    self.program.schedule(self.tokens[0],self.other,item,first,self.room1,starts,ends)

            def test_exact_panel_application_reconciliation_after_closure(self):
                pending,approved,rejected=(new_id() for _ in range(3))
                def submit(app,title="Synthetic panel",description="Synthetic description",minutes=60,token=None,scope=None):
                    return self.program.apply(token or self.tokens[1],scope or self.scope,app,title,description,minutes)
                for app in (pending,approved,rejected):self.assertEqual(submit(app),"pending")
                self.assertEqual(self.program.review(self.tokens[0],self.scope,approved,True),"approved")
                self.assertEqual(self.program.review(self.tokens[0],self.scope,rejected,False),"rejected")
                self.assertEqual(submit(approved),"approved")
                self.assertEqual(submit(approved,title="Changed"),"conflict")
                self.assertEqual(StaffRepository(self.store).transition(self.scope,1,"closed"),"updated")
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                for app,state in ((pending,"pending"),(approved,"approved"),(rejected,"rejected")):
                    self.assertEqual(submit(app),state)
                for changed in ({"title":"Changed"},{"minutes":90},{"description":"Other"}):
                    self.assertEqual(submit(approved,**changed),"denied")
                self.assertEqual(submit(approved,token=self.tokens[2]),"denied")
                self.assertEqual(submit(approved,scope=self.other),"denied")
                self.assertEqual(submit(new_id()),"denied")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM panel_applications").fetchone()[0],3)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                actor=self.auth.authenticate(self.tokens[1]).actor_id
                member=self.store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND edition_id=?",(actor,self.scope.edition_id)).fetchone()[0]
                self.assertEqual(self.auth.offboard(self.tokens[0],self.scope,member),"offboarded")
                with self.assertRaises(DomainError):submit(approved)

            def test_pending_and_scope_denial(self):
                app=new_id();self.program.apply(self.tokens[1],self.scope,app,"Pending","Synthetic",60)
                self.assertEqual(self.schedule(app,self.room1,"12","13")[1],"unavailable")
                with self.assertRaises(DomainError):self.program.room(self.tokens[0],self.other,new_id(),"Denied",40)
                self.assertEqual(self.program.apply(self.tokens[1],self.other,new_id(),"Denied","Synthetic",60),"denied")
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ProgramTests))
        return 0 if result.wasSuccessful() else 1
if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
