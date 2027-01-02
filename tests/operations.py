from pathlib import Path
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations import Directory,Shifts
        from staff_system.operations.hr import Personnel

        class OperationsTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.store=LocalStore(StoreConfig(Path(self.temp.name),"LFC-Staff-System","test"))
                self.addCleanup(self.store.close);migrate(self.store);repo=StaffRepository(self.store)
                org,con,ven,one,two,self.dept,other_dept=(new_id() for _ in range(7))
                self.scope,self.other=EventScope(org,one),EventScope(org,two)
                repo.create_organization(org,"Synthetic organization")
                repo.create_convention(org,con,"Synthetic convention")
                repo.create_venue(org,ven,"Synthetic venue")
                for scope,dept in ((self.scope,self.dept),(self.other,other_dept)):
                    repo.create_edition(scope,con,ven,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                    repo.create_department(scope,dept,"Synthetic operations")
                self.other_dept=other_dept
                self.now=1000
                trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:self.now)
                self.trust,self.issuer=trust,issuer
                self.auth=StaffAuthority(self.store,trust,issuer,clock=lambda:self.now)
                self.shifts=Shifts(self.auth);self.directory=Directory(self.auth)
                self.members=[]
                for _ in range(2):
                    s,a=new_id(),new_id()
                    membership=seed_test_operator(self.store,trust,self.scope,s,a,self.now+10000)
                    self.members.append(membership)
                    token=issuer.issue(s," ".join(ADMIN_ACTIONS)).access
                    if len(self.members)==1:self.manager=token
                    else:self.approver=token
                invitation=Invitations(self.auth)
                subject=new_id()
                request=invitation.request(self.manager,self.scope,subject,"volunteer",self.now+100)
                invitation.approve(self.approver,self.scope,request)
                invite=invitation.issue(self.manager,self.scope,request)
                self.volunteer=issuer.issue(subject,"staff.shift.read").access
                self.assertEqual(invitation.accept(invite.secret,self.volunteer),"accepted")
                self.volunteer_member=invite.membership_id

            def create(self,start="09",end="11",capacity=1):
                shift=new_id()
                result=self.shifts.create(self.manager,self.scope,shift,self.dept,"Synthetic shift",
                                          f"2027-01-01T{start}:00:00.000Z",f"2027-01-01T{end}:00:00.000Z",capacity)
                self.assertEqual(result,"created")
                return shift

            def test_directory_and_volunteer_approval(self):
                self.assertEqual(len(self.directory.list_members(self.manager,self.scope)),3)
                with self.assertRaises(DomainError):self.directory.list_members(self.volunteer,self.scope)
                shift=self.create()
                self.assertEqual(len(self.shifts.list_shifts(self.volunteer,self.scope)),1)
                pending=self.shifts.apply(self.volunteer,self.scope,shift)
                self.assertEqual(self.shifts.apply(self.volunteer,self.scope,shift),pending)
                with self.assertRaises(DomainError):self.shifts.review(self.volunteer,self.scope,pending["id"],True)
                self.assertEqual(self.shifts.review(self.manager,self.scope,pending["id"],True),"approved")
                self.assertEqual(self.shifts.review(self.manager,self.scope,pending["id"],True),"approved")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,shift,self.members[0]),"full")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0],1)

            def test_shift_create_exact_retry_and_changed_payload(self):
                shift=self.create(capacity=2)
                args=(self.manager,self.scope,shift,self.dept,"Synthetic shift",
                      "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",2)
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.shifts.create(*args),"created")
                self.assertEqual(self.shifts.create(*args[:-1],3),"conflict")
                with self.assertRaises(DomainError):self.shifts.create(self.volunteer,*args[1:])
                with self.assertRaises(DomainError):self.shifts.create(args[0],self.other,*args[2:])
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shifts").fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                self.assertEqual(self.shifts.list_shifts(self.manager,self.scope)[0]["capacity"],2)

            def test_shift_create_id_collision_in_other_authorized_event(self):
                shift=self.create()
                subject=new_id()
                seed_test_operator(self.store,self.trust,self.other,subject,new_id(),self.now+10000)
                other_manager=self.issuer.issue(subject," ".join(ADMIN_ACTIONS)).access
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.shifts.create(other_manager,self.other,shift,self.other_dept,"Synthetic shift",
                    "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",1),"conflict")
                self.assertEqual(self.shifts.list_shifts(other_manager,self.other),[])
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                self.assertEqual(len(self.shifts.list_shifts(self.manager,self.scope)),1)

            def test_shift_create_retry_after_event_close(self):
                shift=self.create()
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                args=(self.manager,self.scope,shift,self.dept,"Synthetic shift",
                      "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",1)
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(self.shifts.create(*args),"created")
                self.assertEqual(self.shifts.create(*args[:-1],2),"event-unavailable")
                self.assertEqual(self.shifts.create(*args[:2],new_id(),*args[3:]),"event-unavailable")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shifts").fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)

            def test_direct_assignment_ack_after_close_without_pending_approval(self):
                from staff_system.console import ConsoleProvider
                shift=self.create(capacity=2)
                request=self.shifts.apply(self.volunteer,self.scope,shift)["id"]
                provider=ConsoleProvider(Path(self.temp.name),self.trust,self.issuer,profile="test",clock=lambda:self.now)
                def submit(member,token=self.manager,scope=self.scope):
                    return provider.invoke(token,None,scope.org_id,scope.edition_id,
                                           "shift-assign",{"shift":shift,"member":member})
                self.assertEqual(submit(self.volunteer_member),(200,{"state":"assigned"}))
                self.assertEqual(submit(self.volunteer_member),(200,{"state":"already-assigned"}))
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(submit(self.volunteer_member),(200,{"state":"already-assigned"}))
                self.assertEqual(submit(self.members[1]),(200,{"state":"edition-closed"}))
                self.assertEqual(submit(self.volunteer_member,self.volunteer)[0],403)
                self.assertEqual(submit(self.volunteer_member,scope=self.other)[0],403)
                # Observing an existing assignment must not approve a pending
                # volunteer application or relax the active-edition guard.
                self.assertEqual(self.shifts.review(self.manager,self.scope,request,True),"edition-closed")
                self.assertEqual(self.shifts.review(self.manager,self.scope,request,False),"edition-closed")
                self.assertEqual(self.store.connection.execute("SELECT state FROM staff_volunteer_requests WHERE id=?",(request,)).fetchone(),("pending",))
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0],1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                self.assertEqual(self.auth.offboard(self.manager,self.scope,self.volunteer_member),"offboarded")
                self.assertEqual(submit(self.volunteer_member),(200,{"state":"not-found"}))

            def test_hr_named_roster_exact_review_and_actor_binding(self):
                hr=Personnel(self.auth)
                self.assertEqual(hr.set_label(self.manager,self.scope,self.volunteer_member,0,"Synthetic Riley"),"updated")
                self.assertEqual(hr.set_label(self.manager,self.scope,self.volunteer_member,0,"Stale"),"conflict")
                with self.assertRaises(DomainError):hr.roster(self.volunteer,self.scope)
                with self.assertRaises(DomainError):hr.roster(self.manager,self.other)
                shift=self.create(capacity=2)
                request=self.shifts.apply(self.volunteer,self.scope,shift)["id"]
                projection=hr.roster(self.manager,self.scope)
                self.assertEqual(projection["departments"],[{"id":self.dept,"name":"Synthetic operations"}])
                self.assertFalse(projection["limited"])
                self.assertEqual(next(r for r in projection["personnel"] if r["membership_id"]==self.volunteer_member)["display_name"],"Synthetic Riley")
                review=projection["pending"][0];self.assertEqual(review["member"],"Synthetic Riley")
                self.assertEqual(review["shift_name"],"Synthetic shift");self.assertTrue(review["can_approve"])
                self.assertEqual(hr.review(self.approver,self.scope,request,review["review"],True),"conflict")
                self.assertEqual(hr.set_label(self.manager,self.scope,self.volunteer_member,1,"Synthetic Casey"),"updated")
                self.assertEqual(hr.review(self.manager,self.scope,request,review["review"],True),"conflict")
                current=hr.roster(self.manager,self.scope)["pending"][0]
                self.assertEqual(self.shifts.assign(self.manager,self.scope,shift,self.members[1]),"assigned")
                self.assertEqual(hr.review(self.manager,self.scope,request,current["review"],True),"conflict")
                current=hr.roster(self.manager,self.scope)["pending"][0]
                self.assertEqual(current["assigned"],1)
                self.assertEqual(hr.review(self.manager,self.scope,request,current["review"],True),"approved")
                self.assertEqual(hr.review(self.manager,self.scope,request,current["review"],True),"denied")
                self.assertEqual(hr.roster(self.manager,self.scope)["pending"],[])
                self.assertEqual(self.store.connection.execute("SELECT state FROM staff_volunteer_requests WHERE id=?",(request,)).fetchone()[0],"approved")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0],2)

            def test_hr_fresh_rejection_after_edition_close(self):
                hr=Personnel(self.auth)
                shift=self.create()
                request=self.shifts.apply(self.volunteer,self.scope,shift)["id"]
                old=hr.roster(self.manager,self.scope)["pending"][0]
                repo=StaffRepository(self.store)
                self.assertEqual(repo.transition(self.scope,0,"published"),"updated")
                self.assertEqual(repo.transition(self.scope,1,"closed"),"updated")
                fresh=hr.roster(self.manager,self.scope)["pending"][0]
                self.assertFalse(fresh["can_approve"])
                self.assertNotEqual(old["review"],fresh["review"])
                before=self.store.connection.execute("SELECT * FROM staff_volunteer_requests").fetchall()
                audit=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(hr.review(self.manager,self.scope,request,old["review"],False),"conflict")
                self.assertEqual(hr.review(self.manager,self.scope,request,fresh["review"],True),"conflict")
                self.assertEqual(hr.review(self.manager,self.scope,request,fresh["review"],False),"edition-closed")
                self.assertEqual(self.store.connection.execute("SELECT * FROM staff_volunteer_requests").fetchall(),before)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0],0)

            def test_hr_own_request_and_offboard_denial(self):
                hr=Personnel(self.auth);shift=self.create()
                own=self.shifts.apply(self.manager,self.scope,shift)["id"]
                self.assertEqual(hr.roster(self.manager,self.scope)["pending"],[])
                self.assertEqual(hr.review(self.manager,self.scope,own,"0"*64,True),"denied")
                volunteer=self.shifts.apply(self.volunteer,self.scope,shift)["id"]
                item=hr.roster(self.manager,self.scope)["pending"][0]
                self.assertEqual(self.auth.offboard(self.manager,self.scope,self.volunteer_member),"offboarded")
                self.assertEqual(hr.review(self.manager,self.scope,volunteer,item["review"],True),"denied")
                self.assertEqual(hr.set_label(self.manager,self.scope,self.volunteer_member,0,"Denied"),"denied")
                self.assertEqual(hr.roster(self.manager,self.scope)["pending"],[])

            def test_overlap_and_nonoverlap(self):
                first=self.create("09","11",2);overlap=self.create("10","12",2);next_shift=self.create("11","12",2)
                self.assertEqual(self.shifts.assign(self.manager,self.scope,first,self.members[1]),"assigned")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,overlap,self.members[1]),"conflict")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,next_shift,self.members[1]),"assigned")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,next_shift,self.members[1]),"already-assigned")

            def test_scope_and_invalid_department_denied(self):
                shift=self.create()
                self.assertEqual(self.shifts.list_shifts(self.volunteer,self.other),[])
                with self.assertRaises(DomainError):self.shifts.assign(self.manager,self.other,shift,self.volunteer_member)
                self.assertEqual(self.shifts.create(self.manager,self.scope,new_id(),self.other_dept,"Invalid",
                    "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",1),"department-unavailable")
                with self.assertRaises(DomainError):self.shifts.create(self.volunteer,self.scope,new_id(),self.dept,"Invalid",
                    "2027-01-01T09:00:00.000Z","2027-01-01T11:00:00.000Z",1)

            def test_concurrent_capacity(self):
                shift=self.create()
                barrier=Barrier(2)
                def worker(member):
                    with LocalStore(StoreConfig(Path(self.temp.name),"LFC-Staff-System","test")) as store:
                        auth=StaffAuthority(store,self.trust,self.issuer,clock=lambda:self.now)
                        barrier.wait(timeout=3)
                        return Shifts(auth).assign(self.manager,self.scope,shift,member)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(worker,self.members))
                self.assertCountEqual(results,["assigned","full"])
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_shift_assignments").fetchone()[0],1)

            def test_reject_and_offboarding_capacity(self):
                shift=self.create()
                request=self.shifts.apply(self.volunteer,self.scope,shift)
                self.assertEqual(self.shifts.review(self.manager,self.scope,request["id"],False),"rejected")
                self.assertEqual(self.shifts.review(self.manager,self.scope,request["id"],True),"rejected")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,shift,self.volunteer_member),"assigned")
                self.assertEqual(self.auth.offboard(self.manager,self.scope,self.volunteer_member),"offboarded")
                self.assertEqual(self.shifts.assign(self.manager,self.scope,shift,self.members[1]),"assigned")
                with self.assertRaises(DomainError):self.shifts.apply(self.volunteer,self.scope,shift)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(OperationsTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":
    raise SystemExit(run(Path(sys.argv[1]).absolute()))
