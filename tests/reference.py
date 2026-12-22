"""Actual Staff service-realm TLS provider reference test against owning DB."""
from pathlib import Path
import sys
import tempfile
import subprocess
from threading import Thread
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
        from lfc_foundation.communication import HttpTransport,ApiClient,RetryPolicy,CommunicationError
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer

        class ReferenceTests(unittest.TestCase):
            def test_actual_tls_scoped_reference(self):
                with tempfile.TemporaryDirectory() as temp:
                    root=Path(temp);store_root=root/"staff"
                    org,con,venue,e1,e2,e3,subject,actor=[new_id() for _ in range(8)]
                    with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                        migrate(store);r=StaffRepository(store)
                        r.create_organization(org,"Synthetic organization");r.create_convention(org,con,"Synthetic convention")
                        r.create_venue(org,venue,"Synthetic venue")
                        for event in (e1,e2,e3):
                            r.create_edition(EventScope(org,event),con,venue,"Synthetic edition",
                                "2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                        r.transition(EventScope(org,e1),0,"published")
                        r.transition(EventScope(org,e2),0,"cancelled")
                        r.transition(EventScope(org,e3),0,"published")
                    now=1000
                    trust=TrustPolicy("https://service.synthetic.invalid","lfc-staff-api","service")
                    issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:now)
                    token=issuer.issue(subject,"staff.event.reference").access
                    grant=Grant(actor,"service",org,e1,"staff.event.reference","allow",now+300)
                    draft_grant=Grant(actor,"service",org,e2,"staff.event.reference","allow",now+300)
                    provider=EventReferenceProvider(store_root,trust,issuer,ServiceDirectory(trust.issuer,subject,actor),(grant,draft_grant),profile="test",clock=lambda:now)
                    cert,key=root/"cert.pem",root/"key.pem"
                    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                                    "-subj","/CN=synthetic-reference","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                                   check=True,capture_output=True,timeout=20)
                    with ReferenceServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                        try:
                            origin=f"https://127.0.0.1:{server.server_port}"
                            client=ApiClient(HttpTransport(origin,tls_policy=TlsClientPolicy(ca_file=cert)),retry=RetryPolicy(attempts=1))
                            path=f"/internal/v1/orgs/{org}/events/{e1}/reference"
                            result=client.request("GET",path,authorization="Bearer "+token,timeout=3).value
                            self.assertEqual(result["event_id"],e1);self.assertEqual(result["revision"],1)
                            self.assertNotIn("venue_id",result)
                            with self.assertRaises(CommunicationError) as denied:
                                client.request("GET",f"/internal/v1/orgs/{org}/events/{e3}/reference",authorization="Bearer "+token,timeout=3)
                            self.assertEqual(denied.exception.status,403)
                            with self.assertRaises(CommunicationError) as hidden:
                                client.request("GET",f"/internal/v1/orgs/{org}/events/{e2}/reference",authorization="Bearer "+token,timeout=3)
                            self.assertEqual(hidden.exception.status,404)
                            with self.assertRaises(CommunicationError):
                                client.request("GET",path,authorization="Bearer invalid",timeout=3)
                            untrusted=ApiClient(HttpTransport(origin),retry=RetryPolicy(attempts=1))
                            with self.assertRaises(CommunicationError):
                                untrusted.request("GET",path,authorization="Bearer "+token,timeout=3)
                            with LocalStore(StoreConfig(store_root,"LFC-Staff-System","test")) as store:
                                StaffRepository(store).transition(EventScope(org,e1),1,"closed")
                            closed=client.request("GET",path,authorization="Bearer "+token,timeout=3).value
                            self.assertEqual(closed["state"],"closed");self.assertEqual(closed["revision"],2)
                        finally:
                            server.shutdown();thread.join(3)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReferenceTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
