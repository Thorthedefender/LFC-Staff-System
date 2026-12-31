"""Actual public vendor directory on a migrated, disposable Staff19 store."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from lfc_foundation.permissions import ProviderPolicy
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope,StaffRepository,migrate
from staff_system.program.public import PublicProgramProvider

def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class PublicVendorDirectory(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)/"staff"
        self.store=LocalStore(StoreConfig(root,"LFC-Staff-System","test"))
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
            repo.transition(scope,0,"published")
            self.pools[event]=new_id()
            with self.store.transaction() as db:
                db.execute("INSERT INTO vendor_pools VALUES(?,?,?,?,?,?)",(self.pools[event],org,event,"Fixture hall",1000,0))
        self.provider=PublicProgramProvider(root,profile="test")

    def add(self,n,name,kind="dealer",state="published",scope=None):
        scope=scope or self.scope;event=scope.edition_id;app=ident(n);pool=self.pools[event]
        with self.store.transaction() as db:
            db.execute("INSERT INTO vendor_applications VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (app,scope.org_id,event,pool,self.actor,name,kind,1,"approved",None))
            db.execute("INSERT INTO vendor_allocations VALUES(?,?,?,?,?,?,?,?,?)",
                       (app,scope.org_id,event,pool,1,0,state,None,None))
        return app

    def rows(self,scope=None):
        status,data=self.provider.get((scope or self.scope).edition_id,"vendors")
        self.assertEqual(status,200)
        return data["vendors"]

    def test_alphabetical_across_case(self):
        a=self.add(3,"aardvark");b=self.add(2,"Beta");c=self.add(1,"Zebra")
        self.assertEqual([r["id"] for r in self.rows()],[a,b,c])

    def test_unicode_equivalent_sort_keys_stable(self):
        a=self.add(1,"Éclair");b=self.add(3,"E\u0301clair");c=self.add(2,"éclair","artist")
        self.assertEqual([r["id"] for r in self.rows()],[a,c,b])
        self.assertEqual([r["name"] for r in self.rows()],["Éclair","éclair","E\u0301clair"])

    def test_equal_case_insensitive_names_use_reference_tie(self):
        a=self.add(3,"ALPHA");b=self.add(1,"alpha");c=self.add(2,"Alpha")
        self.assertEqual([r["id"] for r in self.rows()],[b,c,a])

    def test_existing_scope_and_publication_unchanged(self):
        one=self.add(1,"Only visible","artist")
        self.add(2,"Not published",state="allocated")
        self.add(3,"Cancelled",state="cancelled")
        other=self.add(4,"Other event",scope=self.other)
        self.assertEqual(self.rows(),[{"id":one,"name":"Only visible","kind":"artist"}])
        self.assertEqual([r["id"] for r in self.rows(self.other)],[other])

    def test_full_bound_then_unavailable(self):
        self.assertEqual(self.rows(),[])
        for n in range(1,501):self.add(n,"Fixture vendor "+str(n))
        self.assertEqual(len(self.rows()),500)
        self.add(501,"Additional vendor")
        self.assertEqual(self.provider.get(self.scope.edition_id,"vendors"),(503,{"code":"UNAVAILABLE"}))

    def panel(self):
        event=self.scope.edition_id;org=self.scope.org_id
        room,app,item=[new_id() for _ in range(3)]
        with self.store.transaction() as db:
            db.execute("INSERT INTO program_rooms VALUES(?,?,?,?,?)",(room,org,event,"Fixture room",50))
            db.execute("INSERT INTO panel_applications VALUES(?,?,?,?,?,?,?,?,?)",
                       (app,org,event,self.actor,"Fixture panel","Fixture program",60,"approved",None))
            db.execute("INSERT INTO program_items VALUES(?,?,?,?,?,?,?,?,?)",
                       (item,org,event,app,room,"2027-01-01T09:00:00.000Z","2027-01-01T10:00:00.000Z","published",0))
        return item

    def publication_change(self,kind):
        item=self.add(1000,"Fixture vendor") if kind=="vendors" else self.panel()
        before=self.provider.get(self.scope.edition_id,kind)
        self.assertEqual(before[0],200)
        self.assertEqual(len(before[1][kind if kind=="vendors" else "items"]),1)
        evaluate=ProviderPolicy.evaluate
        called=[]
        def interleave(policy,action,*args,**kwargs):
            decision=evaluate(policy,action,*args,**kwargs)
            if action=="staff.event.public" and not called:
                # Commit an atomic event closure and withdrawal in the separate
                # owner connection after the event was observed.
                with self.store.transaction() as db:
                    db.execute("UPDATE editions SET state='closed',revision=revision+1 WHERE id=?",(self.scope.edition_id,))
                    table,key=("vendor_allocations","application_id") if kind=="vendors" else ("program_items","id")
                    db.execute(f"UPDATE {table} SET state='cancelled' WHERE {key}=?",(item,))
                called.append(True)
            return decision
        with patch.object(ProviderPolicy,"evaluate",interleave):
            actual=self.provider.get(self.scope.edition_id,kind)
        self.assertEqual(called,[True])
        self.assertEqual(actual,before)
        self.assertEqual(self.provider.get(self.scope.edition_id,kind),(404,{"code":"NOT_FOUND"}))

    def test_vendor_rows_and_published_event_are_one_observation(self):
        self.publication_change("vendors")

    def test_program_rows_and_published_event_are_one_observation(self):
        self.publication_change("program")

    def test_published_program_empty_differs_from_closed_event(self):
        status,data=self.provider.get(self.scope.edition_id)
        self.assertEqual(status,200)
        self.assertEqual(data["items"],[])
        self.assertEqual(StaffRepository(self.store).transition(self.scope,1,"closed"),"updated")
        self.assertEqual(self.provider.get(self.scope.edition_id),(404,{"code":"NOT_FOUND"}))

if __name__=="__main__":unittest.main()
