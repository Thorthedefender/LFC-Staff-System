"""Restricted records, vetted encryption and actual two-party safety role."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore, StoreConfig
        from lfc_foundation.identity import TrustPolicy, SyntheticAuthority
        from lfc_foundation.security import SecretValue
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope, StaffRepository, DomainError, migrate
        from staff_system.identity import StaffAuthority, Invitations, seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.incidents import Incidents

        class IncidentTests(unittest.TestCase):
            def setUp(self):
                temp = tempfile.TemporaryDirectory()
                self.addCleanup(temp.cleanup)
                self.path = Path(temp.name)
                self.store = LocalStore(StoreConfig(self.path, "LFC-Staff-System", "test"))
                self.addCleanup(self.store.close)
                migrate(self.store)
                repo = StaffRepository(self.store)
                org, con, venue, e1, e2 = [new_id() for _ in range(5)]
                self.scope, self.other = EventScope(org,e1), EventScope(org,e2)
                repo.create_organization(org,"Synthetic org")
                repo.create_convention(org,con,"Synthetic convention")
                repo.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):
                    repo.create_edition(scope,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                self.trust = TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                self.issuer = SyntheticAuthority(Config(profile="test"),self.trust,clock=lambda:1000)
                self.auth = StaffAuthority(self.store,self.trust,self.issuer,clock=lambda:1000)
                self.inv = Invitations(self.auth)
                self.admins = []
                for _ in range(2):
                    subject = new_id()
                    seed_test_operator(self.store,self.trust,self.scope,subject,new_id(),2000)
                    self.admins.append(self.issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                self.reporter, _ = self.invite("volunteer","staff.shift.read staff.incident.read")
                self.safety, self.safety_membership = self.invite("safety-handler","staff.incident.read staff.incident.manage")
                self.key = SecretValue(os.urandom(32))
                self.incidents = Incidents(self.auth,self.scope,self.key)

            def invite(self, role, actions):
                subject = new_id()
                request = self.inv.request(self.admins[0],self.scope,subject,role,1800)
                self.assertEqual(self.inv.approve(self.admins[1],self.scope,request),"approved")
                invite = self.inv.issue(self.admins[0],self.scope,request)
                access = self.issuer.issue(subject,actions).access
                self.assertEqual(self.inv.accept(invite.secret,access),"accepted")
                return access,invite.membership_id

            def report(self, severity="critical"):
                incident = new_id()
                self.assertEqual(self.incidents.report(self.reporter,incident,severity,"synthetic private narrative","fixture detail only"),"reported")
                return incident

            def test_restriction_escalation_audit_and_revoke(self):
                incident = self.report()
                for token in (self.reporter,self.admins[0]):
                    with self.assertRaises(DomainError):
                        self.incidents.read(token,incident)
                    with self.assertRaises(DomainError):
                        self.incidents.queue(token)
                    with self.assertRaises(DomainError):
                        self.incidents.transition(token,incident,0,"triaged")
                cross = Incidents(self.auth,self.other,SecretValue(os.urandom(32)))
                with self.assertRaises(DomainError):
                    cross.read(self.safety,incident)
                with self.assertRaises(DomainError):
                    cross.report(self.reporter,new_id(),"routine","synthetic","only")
                self.assertEqual(self.incidents.queue(self.safety),[{"id":incident,"severity":"critical","state":"reported","revision":0}])
                self.assertEqual(self.incidents.read(self.safety,incident)["summary"],"synthetic private narrative")
                self.assertEqual(self.incidents.transition(self.safety,incident,0,"triaged"),"triaged")
                self.assertEqual(self.incidents.transition(self.safety,incident,0,"escalated"),"conflict")
                self.assertEqual(self.incidents.transition(self.safety,incident,1,"resolved"),"escalation-required")
                self.assertEqual(self.incidents.transition(self.safety,incident,1,"escalated"),"escalated")
                self.assertEqual(self.incidents.transition(self.safety,incident,2,"resolved"),"resolved")
                self.assertEqual(self.incidents.queue(self.safety),[])
                history=self.store.connection.execute("SELECT state,revision FROM staff_incident_history WHERE incident_id=? ORDER BY revision",(incident,)).fetchall()
                self.assertEqual(history,[("reported",0),("triaged",1),("escalated",2),("resolved",3)])
                audit=self.store.connection.execute("SELECT payload FROM lfc_audit_v1").fetchall()
                self.assertGreaterEqual(sum(b"staff.incident.read" in bytes(item[0]) for item in audit),3)
                self.assertEqual(sum(b"staff.incident.manage" in bytes(item[0]) for item in audit),3)
                self.assertEqual(self.auth.offboard(self.admins[0],self.scope,self.safety_membership),"offboarded")
                with self.assertRaises(DomainError):
                    self.incidents.read(self.safety,incident)

            def test_ciphertext_no_plaintext_and_tamper(self):
                incident = self.report("routine")
                row = self.store.connection.execute("SELECT narrative FROM staff_incidents WHERE id=?",(incident,)).fetchone()[0]
                self.assertNotIn(b"synthetic private narrative",row)
                for file in self.path.iterdir():
                    if file.is_file():
                        self.assertNotIn(b"synthetic private narrative",file.read_bytes())
                        self.assertNotIn(b"fixture detail only",file.read_bytes())
                wrong=Incidents(self.auth,self.scope,SecretValue(os.urandom(32)))
                with self.assertRaisesRegex(DomainError,"INCIDENT_INTEGRITY"):
                    wrong.read(self.safety,incident)
                with self.store.transaction() as db:
                    db.execute("UPDATE staff_incidents SET narrative=? WHERE id=?",(row[:-1]+bytes([row[-1]^1]),incident))
                with self.assertRaisesRegex(DomainError,"INCIDENT_INTEGRITY"):
                    self.incidents.read(self.safety,incident)
                with self.assertRaisesRegex(DomainError,"INCIDENT_INTEGRITY"):
                    self.incidents.transition(self.safety,incident,0,"triaged")
                self.assertEqual(self.store.connection.execute("SELECT state FROM staff_incidents WHERE id=?",(incident,)).fetchone()[0],"reported")

        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(IncidentTests))
        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(run(Path(sys.argv[1]).absolute()))
