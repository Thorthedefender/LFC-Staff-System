"""Actual Staff Personnel review queue over migrated synthetic stores."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lfc_foundation.config import Config
from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.identity import TrustPolicy, SyntheticAuthority
from lfc_foundation.values import new_id
from staff_system.domain import EventScope, StaffRepository, migrate
from staff_system.identity import StaffAuthority, seed_test_operator
from staff_system.identity.directory import ADMIN_ACTIONS
from staff_system.operations.hr import Personnel

NOW = 10000
START = "2027-01-01T00:00:00.000Z"
END = "2027-01-02T00:00:00.000Z"

def ident(n):
    return f"00000000-0000-4000-8000-{n:012x}"

class VolunteerReviewQueue(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = LocalStore(StoreConfig(Path(tmp.name)/"staff", "LFC-Staff-System", "test"))
        self.addCleanup(self.store.close)
        migrate(self.store)
        repo = StaffRepository(self.store)
        org, con, venue = new_id(), new_id(), new_id()
        repo.create_organization(org,"Synthetic org")
        repo.create_convention(org,con,"Synthetic convention")
        repo.create_venue(org,venue,"Synthetic venue")
        self.scope,self.other = EventScope(org,new_id()),EventScope(org,new_id())
        self.dept = {}
        for scope in (self.scope,self.other):
            repo.create_edition(scope,con,venue,"Synthetic event",START,END)
            self.dept[scope.edition_id] = new_id()
            repo.create_department(scope,self.dept[scope.edition_id],"Synthetic department")
        trust = TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
        issuer = SyntheticAuthority(Config(profile="test"),trust,clock=lambda:NOW)
        self.actors = [new_id() for _ in range(4)]
        subjects = [new_id() for _ in self.actors]
        self.members = [seed_test_operator(self.store,trust,self.scope if i<3 else self.other,subject,actor,NOW+3600)
                        for i,(subject,actor) in enumerate(zip(subjects,self.actors))]
        self.token = issuer.issue(subjects[0]," ".join(ADMIN_ACTIONS)).access
        self.personnel = Personnel(StaffAuthority(self.store,trust,issuer,clock=lambda:NOW))

    def request(self,n,member=1,hour=12,scope=None,state="pending"):
        scope=scope or self.scope
        shift=ident(10000+n)
        with self.store.transaction() as db:
            db.execute("INSERT INTO staff_shifts VALUES(?,?,?,?,?,?,?,?)",
                (shift,scope.org_id,scope.edition_id,self.dept[scope.edition_id],"Synthetic shift",
                 f"2027-01-01T{hour:02}:00:00.000Z",f"2027-01-01T{hour+1:02}:00:00.000Z",2))
            db.execute("INSERT INTO staff_volunteer_requests VALUES(?,?,?,?,?,?,NULL)",
                (ident(n),shift,self.members[member],scope.org_id,scope.edition_id,state))
        return ident(n)

    def read(self):
        before=self.store.connection.total_changes
        result=self.personnel.roster(self.token,self.scope)
        self.assertEqual(self.store.connection.total_changes,before)
        return result

    def test_self_requests_cannot_hide_independent_review(self):
        for n in range(1,102):
            self.request(n,member=0)
        wanted=self.request(200)
        result=self.read()
        self.assertEqual([r["request_id"] for r in result["pending"]],[wanted])
        self.assertFalse(result["limited"])

    def test_offboarded_requests_cannot_hide_independent_review(self):
        for n in range(1,102):
            self.request(n,member=2)
        with self.store.transaction() as db:
            db.execute("UPDATE staff_memberships SET state='offboarded' WHERE id=?",(self.members[2],))
        wanted=self.request(200)
        result=self.read()
        self.assertEqual([r["request_id"] for r in result["pending"]],[wanted])
        self.assertFalse(result["limited"])

    def test_earliest_shift_before_cap_and_stable_ties(self):
        for n in range(1,102):
            self.request(n,hour=12)
        first=self.request(200,hour=8)
        second=self.request(201,hour=8)
        result=self.read()
        self.assertEqual([r["request_id"] for r in result["pending"][:3]],[first,second,ident(1)])
        self.assertEqual(len(result["pending"]),100)
        self.assertTrue(result["limited"])

    def test_exact_limit_scope_and_review_receipt(self):
        for n in range(1,101):
            self.request(n)
        self.request(200,member=3,scope=self.other)
        self.request(201,state="rejected")
        result=self.read()
        self.assertEqual(len(result["pending"]),100)
        self.assertFalse(result["limited"])
        first=result["pending"][0]
        self.assertTrue(first["can_approve"])
        self.assertEqual(self.personnel.review(self.token,self.scope,first["request_id"],first["review"],True),"approved")
        self.assertEqual(len(self.read()["pending"]),99)

if __name__=="__main__":
    unittest.main()
