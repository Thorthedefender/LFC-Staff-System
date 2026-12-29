"""Owning read-only vendor queue fixture on current synthetic Staff schema."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope,StaffRepository,migrate
from staff_system.console.views import vendor_admin

def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class VendorQueueOrder(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.store=LocalStore(StoreConfig(Path(tmp.name)/"staff","LFC-Staff-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        repo=StaffRepository(self.store)
        org,con,venue=[new_id() for _ in range(3)]
        self.scope,self.other=[EventScope(org,new_id()) for _ in range(2)]
        repo.create_organization(org,"Fixture org");repo.create_convention(org,con,"Fixture convention")
        repo.create_venue(org,venue,"Fixture venue")
        self.actor=new_id();self.pools={}
        with self.store.transaction() as db:db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(self.actor,"fixture",self.actor))
        for scope in (self.scope,self.other):
            event=scope.edition_id
            repo.create_edition(scope,con,venue,"Fixture event","2027-01-01T00:00:00.000Z","2027-01-04T00:00:00.000Z")
            self.pools[event]=new_id()
            with self.store.transaction() as db:
                db.execute("INSERT INTO vendor_pools VALUES(?,?,?,?,?,?)",(self.pools[event],org,event,"Fixture hall",1000,0))
        self.authority=SimpleNamespace(store=self.store,authenticate=lambda _:SimpleNamespace(actor_id=self.actor),require=lambda *args:None)

    def application(self,n,state,allocation=None,scope=None):
        scope=scope or self.scope;event=scope.edition_id;app=ident(n);pool=self.pools[event]
        with self.store.transaction() as db:
            db.execute("INSERT INTO vendor_applications VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (app,scope.org_id,event,pool,self.actor,"Fixture vendor","dealer",1,state,None))
            if allocation is not None:
                db.execute("INSERT INTO vendor_allocations VALUES(?,?,?,?,?,?,?,?,?)",
                           (app,scope.org_id,event,pool,1,0,allocation,None,None))
        return app

    def view(self,scope=None):
        before=self.store.connection.total_changes
        result=vendor_admin(self.authority,"fixture",scope or self.scope)
        self.assertEqual(before,self.store.connection.total_changes)
        return result

    def test_pending_then_allocated_then_history(self):
        published=self.application(1,"approved","published")
        rejected=self.application(2,"rejected")
        cancelled=self.application(3,"approved","cancelled")
        allocated=self.application(4,"approved","allocated")
        pending2=self.application(6,"pending");pending1=self.application(5,"pending")
        self.assertEqual([r["id"] for r in self.view()["applications"]],
                         [pending1,pending2,allocated,published,rejected,cancelled])

    def test_history_does_not_omit_pending_or_allocated(self):
        for n in range(1,102):self.application(n,"rejected")
        allocated=self.application(200,"approved","allocated");pending=self.application(201,"pending")
        result=self.view()
        self.assertEqual([r["id"] for r in result["applications"][:2]],[pending,allocated])
        self.assertTrue(result["truncated"]);self.assertEqual(len(result["applications"]),100)

    def test_exact_limit_not_truncated(self):
        for n in range(1,101):self.application(n,"pending")
        self.assertFalse(self.view()["truncated"]);self.assertEqual(len(self.view()["applications"]),100)

    def test_selected_event_and_empty(self):
        self.assertEqual(self.view(),{"applications":[],"truncated":False})
        one=self.application(1,"pending");two=self.application(2,"pending",scope=self.other)
        self.assertEqual([r["id"] for r in self.view()["applications"]],[one])
        self.assertEqual([r["id"] for r in self.view(self.other)["applications"]],[two])

    def test_returned_contract_unchanged(self):
        allocated=self.application(1,"approved","allocated")
        self.assertEqual(self.view()["applications"],[{"id":allocated,"name":"Fixture vendor","kind":"dealer",
                         "review_state":"approved","allocation_state":"allocated","fee_minor":0}])

if __name__=="__main__":unittest.main()
