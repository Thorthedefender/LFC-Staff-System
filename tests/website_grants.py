"""Actual Staff-issued editorial grant projection, self-only and scoped."""
from pathlib import Path
import sys,tempfile,subprocess,unittest,json
from threading import Thread

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
        from lfc_foundation.values import new_id
        from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
        from staff_system.domain import EventScope,StaffRepository,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.integration.website_grants import WebsiteGrantProvider
        from staff_system.integration.website_grants_server import WebsiteGrantServer

        class GrantTests(unittest.TestCase):
            def test_scoped_current_grant_projection(self):
                with tempfile.TemporaryDirectory() as temp:
                    root=Path(temp)
                    with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
                        migrate(store);repo=StaffRepository(store)
                        org,con,venue,e1,e2=[new_id() for _ in range(5)]
                        scope,other=EventScope(org,e1),EventScope(org,e2)
                        repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic con");repo.create_venue(org,venue,"Synthetic venue")
                        for s in (scope,other):repo.create_edition(s,con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:1000)
                        authority=StaffAuthority(store,trust,issuer,clock=lambda:1000);inv=Invitations(authority)
                        admins=[]
                        for _ in range(2):
                            subject=new_id();seed_test_operator(store,trust,scope,subject,new_id(),2000)
                            admins.append(issuer.issue(subject," ".join(ADMIN_ACTIONS)).access)
                        def invite(role):
                            subject=new_id();request=inv.request(admins[0],scope,subject,role,1800)
                            self.assertEqual(inv.approve(admins[1],scope,request),"approved")
                            invitation=inv.issue(admins[0],scope,request)
                            token=issuer.issue(subject,"website.content.edit website.content.publish staff.shift.read").access
                            self.assertEqual(inv.accept(invitation.secret,token),"accepted")
                            return token,subject,invitation.membership_id
                        edit,subject,member=invite("editor")
                        publish,_,_=invite("publisher")
                        ordinary,_,_=invite("volunteer")
                        cert,key=root/"cert.pem",root/"key.pem"
                        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-website-grants","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                        provider=WebsiteGrantProvider(root,trust,issuer,profile="test",clock=lambda:1000)
                        manifest=json.loads((ROOT/"src/staff_system/integration/website-grants-v1.json").read_text())
                        with WebsiteGrantServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                            try:
                                client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=cert)),retry=RetryPolicy(attempts=1))
                                def call(token,s=scope):
                                    return client.request("GET",f"/internal/v1/orgs/{s.org_id}/events/{s.edition_id}/website-grants",authorization="Bearer "+token,timeout=3).value
                                projected=call(edit)
                                self.assertEqual(set(projected),set(manifest["fields"]))
                                self.assertEqual(projected["subject"],subject)
                                self.assertEqual(projected["actor_id"],authority.authenticate(edit).actor_id)
                                self.assertEqual([g["action"] for g in projected["grants"]],["website.content.edit"])
                                self.assertEqual([g["action"] for g in call(publish)["grants"]],["website.content.publish"])
                                self.assertLessEqual(projected["grants"][0]["expires_at"],projected["expires_at_epoch"])
                                for token,index in ((ordinary,scope),(admins[0],scope),(edit,other)):
                                    with self.assertRaises(CommunicationError):call(token,index)
                                self.assertEqual(authority.offboard(admins[0],scope,member),"offboarded")
                                with self.assertRaises(CommunicationError):call(edit)
                            finally:server.shutdown();thread.join(3)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(GrantTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
