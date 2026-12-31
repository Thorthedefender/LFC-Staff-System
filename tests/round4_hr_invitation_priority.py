"""Actual scoped Staff HR invitation roster on migrated disposable data."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from lfc_foundation.config import Config
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
from lfc_foundation.values import new_id
from staff_system.domain import EventScope,StaffRepository,migrate
from staff_system.identity import StaffAuthority,seed_test_operator
from staff_system.identity.directory import ADMIN_ACTIONS
from staff_system.operations.hr_identity import IdentityRoster

NOW=10000
START="2027-01-01T00:00:00.000Z"
END="2027-01-02T00:00:00.000Z"
def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class HRInvitationPriority(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.store=LocalStore(StoreConfig(Path(tmp.name)/"staff","LFC-Staff-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        repo=StaffRepository(self.store);org,con,venue=new_id(),new_id(),new_id()
        repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic convention");repo.create_venue(org,venue,"Synthetic venue")
        self.scope,self.other=EventScope(org,new_id()),EventScope(org,new_id())
        for scope in (self.scope,self.other):repo.create_edition(scope,con,venue,"Synthetic event",START,END)
        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
        self.issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:NOW)
        self.actors=[new_id() for _ in range(4)];subjects=[new_id() for _ in self.actors]
        self.members=[seed_test_operator(self.store,trust,self.scope if i<3 else self.other,subject,actor,NOW+3600)
                   for i,(subject,actor) in enumerate(zip(subjects,self.actors))]
        self.tokens=[self.issuer.issue(subject," ".join(ADMIN_ACTIONS)).access for subject in subjects]
        self.roster=IdentityRoster(StaffAuthority(self.store,trust,self.issuer,clock=lambda:NOW))

    def invite(self,n,*,requester=0,approver=None,expiry=NOW+500,state="pending",scope=None):
        scope=scope or self.scope;r=ident(n);subject=new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO staff_invites VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (r,scope.org_id,scope.edition_id,self.actors[requester],subject,new_id(),"volunteer",expiry,state,
                  self.actors[approver] if approver is not None else None,new_id() if approver is not None else None,None))
            db.execute("INSERT INTO staff_invite_labels VALUES(?,?)",(r,"Synthetic candidate"))
        return r,subject

    def read(self,index=0,scope=None):
        before=self.store.connection.total_changes
        result=self.roster.roster(self.tokens[index],scope or self.scope)
        self.assertEqual(self.store.connection.total_changes,before)
        return result

    def test_current_review_not_hidden_by_own_pending_requests(self):
        for n in range(1,102):self.invite(n,expiry=NOW+100)
        needed,subject=self.invite(200,requester=1,expiry=NOW+500)
        result=self.read()
        self.assertEqual(result["pending"][0]["request_id"],needed)
        self.assertTrue(result["pending"][0]["can_approve"])
        self.assertEqual(len(result["pending"]),100);self.assertTrue(result["limited"])
        self.assertNotIn(subject,str(result))

    def test_issuance_and_independent_review_ordered_by_expiry_with_ties(self):
        own=self.invite(1,expiry=NOW+1)[0]
        other_approved=self.invite(2,requester=1,approver=2,state="approved",expiry=NOW+1)[0]
        later_issue=self.invite(3,approver=1,state="approved",expiry=NOW+400)[0]
        second=self.invite(5,requester=1,expiry=NOW+100)[0]
        first=self.invite(4,requester=2,expiry=NOW+100)[0]
        result=self.read()["pending"]
        self.assertEqual([r["request_id"] for r in result],[first,second,later_issue,own,other_approved])
        self.assertTrue(result[0]["can_approve"]);self.assertTrue(result[2]["can_issue"])
        self.assertFalse(result[3]["can_approve"]);self.assertFalse(result[4]["can_issue"])

    def test_revoked_requester_and_approver_do_not_entice_action(self):
        revoked_request=self.invite(1,requester=2,expiry=NOW+1)[0]
        revoked_approval=self.invite(2,approver=2,state="approved",expiry=NOW+1)[0]
        current=self.invite(3,requester=1,expiry=NOW+500)[0]
        with self.store.transaction() as db:
            db.execute("UPDATE staff_grants SET revoked=1 WHERE membership_id=? AND action='staff.membership.grant'",(self.members[2],))
        result=self.read()["pending"]
        self.assertEqual([r["request_id"] for r in result],[current,revoked_request,revoked_approval])
        self.assertFalse(result[1]["can_approve"]);self.assertFalse(result[2]["can_issue"])

    def test_expired_or_explicitly_denied_manager_is_not_actionable(self):
        denied=self.invite(1,requester=1,expiry=NOW+1)[0]
        expired=self.invite(2,approver=2,state="approved",expiry=NOW+1)[0]
        current=self.invite(3,requester=0,expiry=NOW+500)[0]
        with self.store.transaction() as db:
            db.execute("INSERT INTO staff_grants VALUES(?,?,?,?,0)",(self.members[1],"staff.membership.grant","deny",NOW+100))
            db.execute("UPDATE staff_grants SET expires_at=? WHERE membership_id=? AND action='staff.membership.grant'",(NOW,self.members[2]))
        result=self.read()["pending"]
        self.assertEqual([r["request_id"] for r in result],[denied,expired,current])
        self.assertTrue(all(not r["can_approve"] and not r["can_issue"] for r in result))

    def test_scope_expiry_and_exact_limit(self):
        for n in range(1,101):self.invite(n,requester=1)
        self.invite(200,requester=1,expiry=NOW)
        self.invite(201,requester=1,state="issued")
        other=self.invite(202,requester=3,scope=self.other)[0]
        result=self.read();self.assertEqual(len(result["pending"]),100);self.assertFalse(result["limited"])
        self.assertEqual([r["request_id"] for r in self.read(3,self.other)["pending"]],[other])

if __name__=="__main__":unittest.main()
