"""Cancellation releases unused cross-convention shift commitments, not history."""
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import json
import ssl
import subprocess
import sys
import unittest
import urllib.error
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore, StoreConfig
        from lfc_foundation.identity import TrustPolicy, SyntheticAuthority
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import encode_canonical, new_id
        from staff_system.console import ConsoleProvider, ConsoleServer
        from staff_system.domain import EventScope, StaffRepository, migrate
        from staff_system.identity import StaffAuthority, seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS, insert_grants
        from staff_system.operations.attendance import Attendance
        from staff_system.operations.shifts import Shifts

        class CancelledShifts(unittest.TestCase):
            def setUp(self):
                temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
                self.root=Path(temp.name)
                self.store=LocalStore(StoreConfig(self.root/"staff","LFC-Staff-System","test"))
                self.addCleanup(self.store.close);migrate(self.store)
                self.repo=StaffRepository(self.store)
                org,con,venue=(new_id() for _ in range(3))
                self.repo.create_organization(org,"Synthetic org")
                self.repo.create_convention(org,con,"Synthetic convention")
                self.repo.create_venue(org,venue,"Synthetic venue")
                self.scopes=[EventScope(org,new_id()) for _ in range(3)]
                self.depts=[new_id() for _ in self.scopes]
                for scope,dept in zip(self.scopes,self.depts):
                    self.repo.create_edition(scope,con,venue,"Synthetic event",
                        "2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                    self.repo.create_department(scope,dept,"Synthetic operations")
                    self.assertEqual(self.repo.transition(scope,0,"published"),"updated")
                self.now=int(datetime(2027,1,1,9,10,tzinfo=timezone.utc).timestamp())
                clock=lambda:self.now
                trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",
                                  staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
                self.auth=StaffAuthority(self.store,trust,issuer,clock=clock)
                self.shifts=Shifts(self.auth)
                self.managers=[]
                for scope in self.scopes:
                    subject,actor=new_id(),new_id()
                    seed_test_operator(self.store,trust,scope,subject,actor,self.now+1800)
                    self.managers.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                # Each real fixture identity has separate ordinary memberships
                # for all three events; managers remain event-scoped.
                self.members=[];self.tokens=[]
                for _ in range(4):
                    subject,actor=new_id(),new_id()
                    memberships=[new_id() for _ in self.scopes]
                    with self.store.transaction() as db:
                        db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(actor,trust.issuer,subject))
                        for scope,member in zip(self.scopes,memberships):
                            db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",
                                (member,actor,scope.org_id,scope.edition_id,"volunteer","active"))
                            insert_grants(db,member,("staff.shift.read",),self.now+1800)
                    self.members.append(memberships)
                    self.tokens.append(issuer.issue(subject,"staff.shift.read").access)
                self.shift_ids=[new_id() for _ in self.scopes]
                for scope,dept,shift,token in zip(self.scopes,self.depts,self.shift_ids,self.managers):
                    self.assertEqual(self.shifts.create(token,scope,shift,dept,"Synthetic shift",
                        "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",5),"created")
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256",
                    "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-shifts",
                    "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                    check=True,capture_output=True,timeout=20)
                key.chmod(0o600);self.ctx=ssl.create_default_context(cafile=str(cert))
                self.server=ConsoleServer(ConsoleProvider(self.root/"staff",trust,issuer,profile="test",clock=clock),
                                          TlsServerPolicy(cert,key),profile="test")
                self.thread=Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
                def stop():
                    self.server.shutdown();self.thread.join(3);self.server.server_close()
                self.addCleanup(stop)

            def call(self,index,command,body,token=None):
                scope=self.scopes[index]
                url=f"https://127.0.0.1:{self.server.server_port}/staff/v1/orgs/{scope.org_id}/events/{scope.edition_id}/console/{command}"
                request=urllib.request.Request(url,data=encode_canonical(body),headers={
                    "Authorization":"Bearer "+(token or self.managers[index]),"Content-Type":"application/json"})
                try:
                    with urllib.request.urlopen(request,context=self.ctx,timeout=5) as response:
                        return response.status,json.load(response)
                except urllib.error.HTTPError as error:return error.code,json.load(error)

            def assign(self,person,index,token=None):
                return self.call(index,"shift-assign",{"shift":self.shift_ids[index],
                    "member":self.members[person][index]},token)

            def state(self,person,index):
                return self.assign(person,index)[1]["state"]

            def apply(self,person,index):
                status,payload=self.call(index,"shift-apply",{"shift":self.shift_ids[index]},self.tokens[person])
                self.assertEqual(status,200);return payload["id"]

            def review(self,request):
                status,roster=self.call(1,"hr-roster",{})
                self.assertEqual(status,200)
                return next(row for row in roster["pending"] if row["request_id"]==request)

            def test_cancelled_event_releases_unused_slots_and_hr_rechecks(self):
                # Person 0 has an unused assignment in event A, person 1
                # requests B, person 2 is still checked in at A, person 3
                # has a separate overlapping live assignment in C.
                for i in (0,1,2):self.assertEqual(self.state(i,0),"assigned")
                self.assertEqual(self.state(3,2),"assigned")
                attendance=Attendance(self.auth)
                row=next(r for r in attendance.roster(self.managers[0],self.scopes[0],self.shift_ids[0])["personnel"]
                         if r["membership_id"]==self.members[2][0])
                self.assertEqual(attendance.transition(self.managers[0],self.scopes[0],self.shift_ids[0],
                    self.members[2][0],row["review"],"present"),"present")
                self.assertEqual(self.state(0,1),"conflict")
                request=self.apply(1,1);old=self.review(request)
                self.assertFalse(old["can_approve"])
                before=self.store.connection.execute("SELECT * FROM staff_shift_assignments WHERE edition_id=? ORDER BY membership_id",
                    (self.scopes[0].edition_id,)).fetchall()
                attendance_before=self.store.connection.execute("SELECT * FROM staff_shift_attendance_events").fetchall()
                self.assertEqual(self.repo.transition(self.scopes[0],1,"cancelled"),"updated")
                audit_before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                fresh=self.review(request);self.assertTrue(fresh["can_approve"])
                self.assertNotEqual(old["review"],fresh["review"])
                self.assertEqual(self.call(1,"hr-shift-review",{"request_id":request,"review":old["review"],"approve":True}),
                                 (409,{"code":"conflict"}))
                self.assertEqual(self.state(0,1),"assigned")
                fresh=self.review(request)
                self.assertEqual(self.call(1,"hr-shift-review",{"request_id":request,"review":fresh["review"],"approve":True}),
                                 (200,{"state":"approved"}))
                self.assertEqual(self.state(2,1),"conflict")
                self.assertEqual(self.state(3,1),"conflict")
                self.assertEqual(self.state(0,1),"already-assigned")
                self.assertEqual(self.assign(2,1,self.managers[0])[0],403)
                self.assertEqual(self.state(3,0),"edition-closed")
                self.assertEqual(self.store.connection.execute("SELECT * FROM staff_shift_assignments WHERE edition_id=? ORDER BY membership_id",
                    (self.scopes[0].edition_id,)).fetchall(),before)
                self.assertEqual(self.store.connection.execute("SELECT * FROM staff_shift_attendance_events").fetchall(),attendance_before)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments WHERE edition_id=?",
                    (self.scopes[1].edition_id,)).fetchone()[0],2)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before+2)
                self.assertEqual(self.store.connection.execute("PRAGMA foreign_key_check").fetchall(),[])

            def test_cancelled_event_allows_reviewed_checkout_only(self):
                # A manager must be able to account for staff who were
                # actually present when the convention was cancelled.
                for i in (0,1):self.assertEqual(self.state(i,0),"assigned")
                def row(person):
                    code,roster=self.call(0,"hr-attendance-roster",{"shift_id":self.shift_ids[0]})
                    self.assertEqual(code,200)
                    return next(r for r in roster["personnel"] if r["membership_id"]==self.members[person][0])
                def body(person,review,target):
                    return {"shift_id":self.shift_ids[0],"membership_id":self.members[person][0],
                            "review":review,"target":target}
                self.assertEqual(self.call(0,"hr-attendance-transition",body(0,row(0)["review"],"present")),
                                 (200,{"state":"present"}))
                old=row(0)
                self.assertEqual(old["eligible"],["checked-out"])
                self.assertEqual(self.repo.transition(self.scopes[0],1,"cancelled"),"updated")
                request=self.apply(0,1);held=self.review(request)
                self.assertFalse(held["can_approve"])
                self.assertEqual(self.state(0,1),"conflict")
                self.assertEqual(self.call(0,"hr-attendance-transition",body(0,old["review"],"checked-out")),
                                 (409,{"code":"conflict"}))
                fresh=row(0)
                self.assertEqual(fresh["state"],"present")
                self.assertEqual(fresh["eligible"],["checked-out"])
                self.assertNotEqual(fresh["review"],old["review"])
                untouched=row(1)
                self.assertEqual(untouched["state"],"scheduled")
                self.assertEqual(untouched["eligible"],[])
                for target in ("present","no-show","checked-out"):
                    self.assertEqual(self.call(0,"hr-attendance-transition",body(1,untouched["review"],target))[0],403)
                exact=body(0,fresh["review"],"checked-out")
                self.assertEqual(self.call(0,"hr-attendance-transition",exact,self.managers[1])[0],403)
                self.assertEqual(self.call(0,"hr-attendance-transition",exact,self.tokens[0])[0],403)
                audit_before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                assignments=self.store.connection.execute("SELECT * FROM staff_shift_assignments WHERE edition_id=? ORDER BY membership_id",
                    (self.scopes[0].edition_id,)).fetchall()
                self.now+=1
                self.assertEqual(self.call(0,"hr-attendance-transition",exact),(200,{"state":"checked-out"}))
                self.assertEqual(self.call(0,"hr-attendance-transition",exact)[0],409)
                self.assertEqual(row(0)["eligible"],[])
                self.assertEqual(row(0)["state"],"checked-out")
                self.assertEqual(self.store.connection.execute("SELECT revision,from_state,to_state FROM staff_shift_attendance_events ORDER BY revision").fetchall(),
                                 [(1,"scheduled","present"),(2,"present","checked-out")])
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before+1)
                self.assertEqual(self.store.connection.execute("SELECT * FROM staff_shift_assignments WHERE edition_id=? ORDER BY membership_id",
                    (self.scopes[0].edition_id,)).fetchall(),assignments)
                released=self.review(request)
                self.assertTrue(released["can_approve"])
                self.assertNotEqual(released["review"],held["review"])
                self.assertEqual(self.call(1,"hr-shift-review",{"request_id":request,"review":held["review"],"approve":True}),
                                 (409,{"code":"conflict"}))
                self.assertEqual(self.call(1,"hr-shift-review",{"request_id":request,"review":released["review"],"approve":True}),
                                 (200,{"state":"approved"}))
                self.assertEqual(self.store.connection.execute("PRAGMA foreign_key_check").fetchall(),[])

            def test_closed_event_retains_overlap(self):
                self.assertEqual(self.state(0,0),"assigned")
                self.assertEqual(self.repo.transition(self.scopes[0],1,"closed"),"updated")
                self.assertEqual(self.state(0,1),"conflict")
                req=self.apply(0,1)
                self.assertFalse(self.review(req)["can_approve"])

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CancelledShifts))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).resolve()))
