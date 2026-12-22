"""Real Staff membership storage and Foundation identity/policy tests, synthetic proofs only."""
from pathlib import Path
import sys
import tempfile
import unittest
import json
import subprocess
from threading import Thread
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore, StoreConfig, DataError
        from lfc_foundation.identity import TrustPolicy, SyntheticAuthority, HttpsIntrospectionClient
        from lfc_foundation.security import TlsClientPolicy, TlsServerPolicy
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope, StaffRepository, DomainError, migrate
        from staff_system.identity import StaffAuthority, Invitations, seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS

        class IdentityTests(unittest.TestCase):
            def setUp(self):
                self.temp = tempfile.TemporaryDirectory()
                self.addCleanup(self.temp.cleanup)
                self.store = LocalStore(StoreConfig(Path(self.temp.name), "LFC-Staff-System", "test"))
                self.addCleanup(self.store.close)
                migrate(self.store)
                self.repo = StaffRepository(self.store)
                org, con, venue, e1, e2 = [new_id() for _ in range(5)]
                self.scope, self.other = EventScope(org,e1), EventScope(org,e2)
                self.repo.create_organization(org,"Synthetic org")
                self.repo.create_convention(org,con,"Synthetic convention")
                self.repo.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):
                    self.repo.create_edition(scope,con,venue,"Synthetic edition",
                        "2027-01-01T12:00:00.000Z","2027-01-02T12:00:00.000Z")
                self.now = 10000
                self.trust = TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                self.synthetic = SyntheticAuthority(Config(profile="test"),self.trust,clock=lambda:self.now)
                self.auth = StaffAuthority(self.store,self.trust,self.synthetic,clock=lambda:self.now)
                self.inv = Invitations(self.auth)
                self.admin1,self.admin2,self.new_subject = [new_id() for _ in range(3)]
                for subject in (self.admin1,self.admin2):
                    seed_test_operator(self.store,self.trust,self.scope,subject,new_id(),self.now+10000)
                self.a = self.synthetic.issue(self.admin1," ".join(ADMIN_ACTIONS)).access
                self.b = self.synthetic.issue(self.admin2," ".join(ADMIN_ACTIONS)).access
                self.new_token = self.synthetic.issue(self.new_subject,"staff.event.publish staff.membership.grant").access

            def issue(self):
                request_id = self.inv.request(self.a,self.scope,self.new_subject,"event-director",self.now+500)
                self.assertIsNone(self.inv.issue(self.a,self.scope,request_id))
                self.assertEqual(self.inv.approve(self.a,self.scope,request_id),"denied")
                self.assertEqual(self.inv.approve(self.b,self.scope,request_id),"approved")
                invitation = self.inv.issue(self.a,self.scope,request_id)
                self.assertIsNotNone(invitation)
                self.assertIsNone(self.inv.issue(self.a,self.scope,request_id))
                return invitation

            def test_two_person_invite_mfa_accept_replay_and_publish(self):
                invitation = self.issue()
                self.assertNotIn(invitation.secret,repr(invitation))
                with self.assertRaises(DomainError):
                    self.auth.authenticate(self.new_token)
                with self.assertRaises(DomainError):
                    self.inv.accept(invitation.secret,self.a)
                self.assertEqual(self.inv.accept(invitation.secret,self.new_token),"accepted")
                with self.assertRaises(DomainError):
                    self.inv.accept(invitation.secret,self.new_token)
                self.assertTrue(self.auth.authorize(self.new_token,self.scope,"staff.event.publish",self.scope.edition_id,"event"))
                self.assertFalse(self.auth.authorize(self.new_token,self.other,"staff.event.publish",self.other.edition_id,"event"))
                with self.assertRaises(DomainError):
                    self.inv.request(self.new_token,self.scope,new_id(),"event-director",self.now+300)
                self.assertEqual(self.auth.publish_edition(self.new_token,self.scope,0),"published")
                self.assertEqual(self.repo.edition(self.scope)["state"],"published")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],2)
                self.assertNotIn(invitation.secret,str(self.store.connection.execute("SELECT * FROM staff_invites").fetchall()))

            def test_offboarding_revokes_cached_subject_and_scoped_permission(self):
                invitation=self.issue(); self.inv.accept(invitation.secret,self.new_token)
                with self.assertRaises(DomainError):
                    self.auth.offboard(self.a,self.other,invitation.membership_id)
                self.assertEqual(self.auth.offboard(self.a,self.scope,invitation.membership_id),"offboarded")
                with self.assertRaises(DomainError):
                    self.auth.publish_edition(self.new_token,self.scope,0)
                self.assertEqual(self.repo.edition(self.scope)["state"],"draft")
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],2)

            def test_mfa_denied_expired_and_attendee_issuer(self):
                invitation=self.issue()
                class NoMfa:
                    def inspect(_, token):
                        claims=self.synthetic.inspect(token)
                        claims["acr"]="not-assured"
                        return claims
                broken=Invitations(StaffAuthority(self.store,self.trust,NoMfa(),clock=lambda:self.now))
                with self.assertRaises(DomainError):
                    broken.accept(invitation.secret,self.new_token)
                class OtherIssuer:
                    def inspect(_, token):
                        claims=self.synthetic.inspect(token)
                        claims["iss"]="https://attendee.synthetic.invalid"
                        return claims
                other=StaffAuthority(self.store,self.trust,OtherIssuer(),clock=lambda:self.now)
                with self.assertRaises(DomainError):
                    other.authenticate(self.a)
                self.now += 501
                with self.assertRaises(DomainError):
                    self.inv.accept(invitation.secret,self.new_token)

            def test_verified_https_federation_backend(self):
                cert = Path(self.temp.name) / "cert.pem"
                key = Path(self.temp.name) / "key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes",
                    "-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-staff",
                    "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                    check=True,capture_output=True,timeout=20)
                synthetic = self.synthetic
                credential = "synthetic-local-introspection"
                class Handler(BaseHTTPRequestHandler):
                    def log_message(self,*args):pass
                    def do_POST(self):
                        length=int(self.headers.get("Content-Length","0"))
                        form=parse_qs(self.rfile.read(length).decode("ascii"))
                        valid=self.headers.get("Authorization")=="Bearer "+credential and self.path=="/introspect"
                        data=synthetic.inspect(form["token"][0]) if valid and form.get("token") else {"active":False}
                        payload=json.dumps(data).encode()
                        self.send_response(200); self.send_header("Content-Type","application/json")
                        self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
                with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
                    server.socket=TlsServerPolicy(cert,key).context().wrap_socket(server.socket,server_side=True)
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        url=f"https://127.0.0.1:{server.server_port}/introspect"
                        untrusted=StaffAuthority(self.store,self.trust,HttpsIntrospectionClient(url,lambda:credential,timeout=3),clock=lambda:self.now)
                        with self.assertRaises(DomainError):
                            untrusted.publish_edition(self.a,self.scope,0)
                        trusted=StaffAuthority(self.store,self.trust,HttpsIntrospectionClient(url,lambda:credential,timeout=3,
                            tls_policy=TlsClientPolicy(ca_file=cert)),clock=lambda:self.now)
                        self.assertEqual(trusted.publish_edition(self.a,self.scope,0),"published")
                    finally:
                        server.shutdown();thread.join(3)

            def test_approval_revocation_and_transactional_audit_failure(self):
                request_id=self.inv.request(self.a,self.scope,self.new_subject,"event-director",self.now+300)
                self.assertEqual(self.inv.approve(self.b,self.scope,request_id),"approved")
                approver=self.auth.authenticate(self.b)
                membership=self.store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=?",(approver.actor_id,)).fetchone()[0]
                self.assertEqual(self.auth.offboard(self.a,self.scope,membership),"offboarded")
                self.assertIsNone(self.inv.issue(self.a,self.scope,request_id))
                with self.store.transaction() as db:
                    db.execute("CREATE TRIGGER synthetic_audit_failure BEFORE INSERT ON lfc_audit_v1 BEGIN SELECT RAISE(ABORT,'synthetic'); END")
                with self.assertRaises(DataError):
                    self.auth.publish_edition(self.a,self.scope,0)
                self.assertEqual(self.repo.edition(self.scope)["state"],"draft")

            def test_cross_event_request_and_no_approval(self):
                with self.assertRaises(DomainError):
                    self.inv.request(self.a,self.other,self.new_subject,"event-director",self.now+300)
                request_id=self.inv.request(self.a,self.scope,self.new_subject,"event-director",self.now+300)
                self.assertIsNone(self.inv.issue(self.a,self.scope,request_id))

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(IdentityTests))
        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(run(Path(sys.argv[1]).absolute()))
