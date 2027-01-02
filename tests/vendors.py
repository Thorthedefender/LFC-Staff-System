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
        from staff_system.program import PublicProgramProvider,PublicProgramServer
        from staff_system.vendors import Vendors

        class VendorTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.root=Path(self.temp.name);self.store=LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test"));self.addCleanup(self.store.close);migrate(self.store)
                r=StaffRepository(self.store);org,con,venue,e1,e2=[new_id() for _ in range(5)];self.scope,self.other=EventScope(org,e1),EventScope(org,e2)
                r.create_organization(org,"Synthetic org");r.create_convention(org,con,"Synthetic convention");r.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):r.create_edition(scope,con,venue,"Synthetic program","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                r.transition(self.scope,0,"published")
                trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:1000)
                self.auth=StaffAuthority(self.store,trust,issuer,clock=lambda:1000);self.vendors=Vendors(self.auth)
                self.tokens=[]
                for _ in range(3):
                    subject,actor=new_id(),new_id();seed_test_operator(self.store,trust,self.scope,subject,actor,2000)
                    self.tokens.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                self.pool=new_id();self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",1,0),"created")

            def test_allocation_capacity_approval_and_public_privacy(self):
                a,b=new_id(),new_id()
                self.assertEqual(self.vendors.apply(self.tokens[1],self.scope,a,self.pool,"Synthetic Artist","artist",1),"pending")
                self.assertEqual(self.vendors.apply(self.tokens[2],self.scope,b,self.pool,"Synthetic Dealer","dealer",1),"pending")
                self.assertEqual(self.vendors.review(self.tokens[1],self.scope,a,True),"denied")
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,a,True),"approved")
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,b,True),"full")
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,a),"published")
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-vendor","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                with PublicProgramServer(PublicProgramProvider(self.root/"staff",profile="test"),TlsServerPolicy(cert,key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=cert)),retry=RetryPolicy(attempts=1))
                        path=f"/public/v1/events/{self.scope.edition_id}/vendors"
                        view=client.request("GET",path,timeout=3).value
                        self.assertEqual(view["vendors"],[{"id":a,"name":"Synthetic Artist","kind":"artist"}])
                        self.assertEqual(self.vendors.cancel(self.tokens[0],self.scope,a),"cancelled")
                        self.assertEqual(client.request("GET",path,timeout=3).value["vendors"],[])
                        self.assertEqual(self.vendors.review(self.tokens[0],self.scope,b,True),"approved")
                    finally:server.shutdown();thread.join(3)
            def test_pool_retry_conflict_and_closed_edition(self):
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",1,0),"created")
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",2,0),"conflict")
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",1,1000),"conflict")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM vendor_pools").fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                StaffRepository(self.store).transition(self.scope,1,"closed")
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",1,0),"created")
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,new_id(),"New booths",1,0),"unavailable")
                self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,self.pool,"Synthetic booths",2,0),"unavailable")
                with self.assertRaises(DomainError):
                    self.vendors.pool(self.tokens[0],self.other,self.pool,"Synthetic booths",1,0)

            def test_pool_id_collision_in_second_authorized_event(self):
                # Separate fixture operator authorized in the other event.
                subject,actor=new_id(),new_id()
                seed_test_operator(self.store,self.auth.trust,self.other,subject,actor,2000)
                token=self.auth.introspector.issue(subject," ".join(ADMIN_ACTIONS)).access
                self.assertEqual(self.vendors.pool(token,self.other,self.pool,"Synthetic booths",1,0),"conflict")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM vendor_pools").fetchone()[0],1)

            def test_concurrent_exact_pool_creation(self):
                from concurrent.futures import ThreadPoolExecutor
                from threading import Barrier
                barrier=Barrier(2);pool_id=new_id()
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                def create(_):
                    with LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test")) as store:
                        authority=StaffAuthority(store,self.auth.trust,self.auth.introspector,clock=lambda:1000)
                        barrier.wait(timeout=3)
                        return Vendors(authority).pool(self.tokens[0],self.scope,pool_id,"Concurrent booths",5,0)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    self.assertEqual(list(pool.map(create,range(2))),["created","created"])
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM vendor_pools WHERE id=?",(pool_id,)).fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before+1)

            def test_exact_vendor_application_reconciliation_after_closure(self):
                pending,approved,rejected=(new_id() for _ in range(3))
                def submit(app,pool=None,name="Synthetic booth",kind="artist",booths=1,token=None,scope=None):
                    return self.vendors.apply(token or self.tokens[1],scope or self.scope,app,pool or self.pool,name,kind,booths)
                for app in (pending,approved,rejected):self.assertEqual(submit(app),"pending")
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,approved,True),"approved")
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,rejected,False),"rejected")
                self.assertEqual(submit(approved),"approved")
                self.assertEqual(submit(approved,name="Changed"),"conflict")
                self.assertEqual(StaffRepository(self.store).transition(self.scope,1,"closed"),"updated")
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                allocations=self.store.connection.execute("SELECT * FROM vendor_allocations").fetchall()
                for app,state in ((pending,"pending"),(approved,"approved"),(rejected,"rejected")):
                    self.assertEqual(submit(app),state)
                for changed in ({"name":"Changed"},{"kind":"dealer"},{"booths":2},{"pool":new_id()}):
                    self.assertEqual(submit(approved,**changed),"unavailable")
                self.assertEqual(submit(approved,token=self.tokens[2]),"unavailable")
                self.assertEqual(submit(approved,scope=self.other),"denied")
                self.assertEqual(submit(new_id()),"unavailable")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM vendor_applications").fetchone()[0],3)
                self.assertEqual(self.store.connection.execute("SELECT * FROM vendor_allocations").fetchall(),allocations)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                actor=self.auth.authenticate(self.tokens[1]).actor_id
                member=self.store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND edition_id=?",(actor,self.scope.edition_id)).fetchone()[0]
                self.assertEqual(self.auth.offboard(self.tokens[0],self.scope,member),"offboarded")
                with self.assertRaises(DomainError):submit(approved)

            def test_closed_publication_retry_never_reopens_public_directory(self):
                pool=new_id();self.assertEqual(self.vendors.pool(self.tokens[0],self.scope,pool,"Two booths",2,0),"created")
                a,b=new_id(),new_id()
                for app in (a,b):
                    self.assertEqual(self.vendors.apply(self.tokens[1],self.scope,app,pool,"Synthetic booth","artist",1),"pending")
                    self.assertEqual(self.vendors.review(self.tokens[0],self.scope,app,True),"approved")
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,a),"published")
                public=PublicProgramProvider(self.root/"staff",profile="test")
                self.assertEqual(public.get(self.scope.edition_id,"vendors")[1]["vendors"][0]["id"],a)
                self.assertEqual(StaffRepository(self.store).transition(self.scope,1,"closed"),"updated")
                before=self.store.connection.execute("SELECT * FROM vendor_allocations ORDER BY application_id").fetchall()
                audit=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,a),"published")
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,b),"event-unpublished")
                with self.assertRaises(DomainError):self.vendors.publish(self.tokens[0],self.other,a)
                self.assertEqual(public.get(self.scope.edition_id,"vendors"),(404,{"code":"NOT_FOUND"}))
                self.assertEqual(self.store.connection.execute("SELECT * FROM vendor_allocations ORDER BY application_id").fetchall(),before)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                # An authorized cancellation remains possible, and the old
                # publication acknowledgement must not revive cancelled stock.
                self.assertEqual(self.vendors.cancel(self.tokens[0],self.scope,a),"cancelled")
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,a),"event-unpublished")
                self.assertEqual(public.get(self.scope.edition_id,"vendors"),(404,{"code":"NOT_FOUND"}))

            def test_publication_rechecks_expiring_grant_before_commit(self):
                from unittest.mock import patch
                from lfc_foundation.data import DataError
                app=new_id();self.assertEqual(self.vendors.apply(self.tokens[1],self.scope,app,self.pool,"Synthetic booth","artist",1),"pending")
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,app,True),"approved")
                before=self.store.connection.execute("SELECT * FROM vendor_allocations").fetchall()
                audit=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                # Synthetic clock observes authority expiry between initial
                # read and owning transaction, without any external account.
                original=self.auth.require
                def initial_then_expire(*args,**kw):
                    result=original(*args,**kw)
                    self.auth.clock=lambda:2000
                    return result
                with patch.object(self.auth,"require",side_effect=initial_then_expire):
                    with self.assertRaises((DataError,DomainError)):self.vendors.publish(self.tokens[0],self.scope,app)
                self.auth.clock=lambda:1000
                self.assertEqual(self.store.connection.execute("SELECT * FROM vendor_allocations").fetchall(),before)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,app),"published")

            def test_paid_publication_requires_settlement_and_scope(self):
                paid=new_id();self.vendors.pool(self.tokens[0],self.scope,paid,"Paid booth",1,1000)
                app=new_id();self.vendors.apply(self.tokens[1],self.scope,app,paid,"Paid fixture","dealer",1)
                self.assertEqual(self.vendors.review(self.tokens[0],self.scope,app,True),"approved")
                self.assertEqual(self.vendors.publish(self.tokens[0],self.scope,app),"settlement-verification-required")
                with self.assertRaises(DomainError):self.vendors.pool(self.tokens[0],self.other,new_id(),"Denied",1,0)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(VendorTests))
        return 0 if result.wasSuccessful() else 1
if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
