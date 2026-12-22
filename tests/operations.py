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
