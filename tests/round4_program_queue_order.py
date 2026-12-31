"""Read-only program review ordering on disposable Staff19 data.

Existing authorization is represented by a fixture boundary; no identity
or grant behavior is tested, and no actual operation or service is invoked.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import sqlite3
from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope,StaffRepository,migrate
from staff_system.console.views import program_admin

START="2027-01-01T00:00:00.000Z"
END="2027-01-04T00:00:00.000Z"

def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class ProgramQueueOrder(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.store=LocalStore(StoreConfig(Path(tmp.name)/"staff","LFC-Staff-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        repo=StaffRepository(self.store)
        org,con,venue=[new_id() for _ in range(3)]
        self.scope,self.other=[EventScope(org,new_id()) for _ in range(2)]
        repo.create_organization(org,"Fixture org");repo.create_convention(org,con,"Fixture convention")
        repo.create_venue(org,venue,"Fixture venue")
        self.actor=new_id();self.rooms={}
        for scope in (self.scope,self.other):
            repo.create_edition(scope,con,venue,"Fixture edition",START,END)
            self.rooms[scope.edition_id]=new_id()
            with self.store.transaction() as db:
                db.execute("INSERT INTO program_rooms VALUES(?,?,?,?,?)",(self.rooms[scope.edition_id],org,scope.edition_id,"Fixture room",10))
        with self.store.transaction() as db:db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(self.actor,"fixture",self.actor))
        self.authority=SimpleNamespace(store=self.store,authenticate=lambda _:SimpleNamespace(actor_id=self.actor),require=lambda *args:None)

    def app(self,n,state,scope=None):
        scope=scope or self.scope;app=ident(n)
        with self.store.transaction() as db:
            db.execute("INSERT INTO panel_applications VALUES(?,?,?,?,?,?,?,?,?)",
                       (app,scope.org_id,scope.edition_id,self.actor,"Fixture panel","Fixture summary",60,state,None))
        return app

    def item(self,n,state,start,scope=None):
        scope=scope or self.scope;app=self.app(n+10000,"approved",scope)
        item=ident(n)
        with self.store.transaction() as db:
            db.execute("INSERT INTO program_items VALUES(?,?,?,?,?,?,?,?,?)",
                       (item,scope.org_id,scope.edition_id,app,self.rooms[scope.edition_id],start,END,state,0))
        return item

    def view(self,scope=None):
        before=self.store.connection.total_changes
        result=program_admin(self.authority,"fixture",scope or self.scope)
        self.assertEqual(before,self.store.connection.total_changes)
        return result

    def test_pending_review_retained_above_bound(self):
        for n in range(1,102):self.app(n,"rejected")
        pending=self.app(200,"pending")
        result=self.view()
        self.assertEqual(result["applications"][0]["id"],pending)
        self.assertEqual(len(result["applications"]),100);self.assertTrue(result["truncated"])

    def test_application_groups_and_ties(self):
        rejected=self.app(1,"rejected");approved=self.app(2,"approved")
        b=self.app(4,"pending");a=self.app(3,"pending")
        self.assertEqual([r["id"] for r in self.view()["applications"]],[a,b,approved,rejected])

    def test_items_active_before_cancelled_and_chronological(self):
        dead=self.item(1,"cancelled",START)
        late=self.item(2,"published","2027-01-02T00:00:00.000Z")
        early=self.item(3,"scheduled",START)
        tie=self.item(4,"published",START)
        self.assertEqual([r["id"] for r in self.view()["items"]],[early,tie,late,dead])

    def test_cancelled_history_cannot_crowd_out_schedule(self):
        for n in range(1,102):self.item(n,"cancelled",START)
        live=self.item(200,"scheduled","2027-01-02T00:00:00.000Z")
        result=self.view()
        self.assertEqual(result["items"][0]["id"],live)
        self.assertEqual(len(result["items"]),100);self.assertTrue(result["truncated"])

    def test_unscheduled_approved_not_hidden_by_existing_program_history(self):
        # A cancelled item still owns its application reference; the current
        # schedule command would return already-scheduled, not create another.
        for n in range(1,102):
            self.item(n,("scheduled","published","cancelled")[n%3],START)
        ready=self.app(20000,"approved")
        pending=self.app(20001,"pending")
        result=self.view()
        self.assertEqual([r["id"] for r in result["applications"][:2]],[pending,ready])
        self.assertEqual(len(result["applications"]),100);self.assertTrue(result["truncated"])

    def test_approved_unscheduled_and_existing_items_group_order(self):
        self.item(1,"cancelled",START)
        self.item(2,"published",START)
        self.item(3,"scheduled",START)
        low=self.app(20000,"approved");high=self.app(20001,"approved")
        pending=self.app(20002,"pending");rejected=self.app(20003,"rejected")
        self.item(4,"published",START,self.other)
        result=self.view()
        self.assertEqual([r["id"] for r in result["applications"]],
                         [pending,low,high,ident(10001),ident(10002),ident(10003),rejected])
        self.assertFalse(result["truncated"])
        self.assertEqual(set(result["applications"][0]),{"id","title","state","minutes"})
        self.assertEqual([r["id"] for r in self.view(self.other)["applications"]],[ident(10004)])

    def test_concurrent_program_edit_cannot_mix_review_rows(self):
        item=self.item(1,"scheduled",START)
        room=self.rooms[self.scope.edition_id]
        before=self.view()
        changes=[]
        with sqlite3.connect(self.store.path,timeout=0,isolation_level=None) as writer:
            def change():
                writer.execute("BEGIN IMMEDIATE")
                try:
                    writer.execute("UPDATE program_rooms SET name='Revised room' WHERE id=?",(room,))
                    writer.execute("UPDATE program_items SET state='cancelled',revision=1 WHERE id=?",(item,))
                    writer.commit()
                except BaseException:
                    writer.rollback()
                    raise
            def interleave(sql):
                if "FROM panel_applications a" not in sql or changes:return
                try:change()
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc):raise
                    changes.append("blocked")
                else:changes.append("committed")
            self.store.connection.set_trace_callback(interleave)
            try:actual=program_admin(self.authority,"fixture",self.scope)
            finally:self.store.connection.set_trace_callback(None)
            self.assertEqual(changes,["blocked"])
            self.assertEqual(actual,before)
            # The read completes without changing rows or retaining a lock.
            change()
        after=self.view()
        self.assertEqual(after["rooms"][0]["name"],"Revised room")
        self.assertEqual(after["items"][0]["state"],"cancelled")
        self.assertEqual(after["items"][0]["revision"],1)

    def test_local_grant_rechecked_inside_observation(self):
        observed=[]
        self.authority.require=lambda *args:observed.append(self.store.connection.in_transaction)
        self.view()
        self.assertEqual(observed,[False,True])
        self.assertFalse(self.store.connection.in_transaction)

    def test_independent_event_and_exact_bound(self):
        for n in range(1,101):self.app(n,"pending")
        other=self.app(200,"pending",self.other)
        result=self.view()
        self.assertFalse(result["truncated"]);self.assertEqual(len(result["applications"]),100)
        self.assertEqual([r["id"] for r in self.view(self.other)["applications"]],[other])

if __name__=="__main__":unittest.main()
