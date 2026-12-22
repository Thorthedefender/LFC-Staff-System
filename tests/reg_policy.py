"""Actual independently pinned Staff->Reg policy API and owning receipts."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import json
import sys
import tempfile
import subprocess
from threading import Thread
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate,reg_package):
    pin=json.loads((ROOT/"src/staff_system/integration/reg-provider-pin.json").read_text())
    raw=reg_package.read_bytes()
    if sha256(raw).hexdigest()!=pin["artifact_sha256"]:raise RuntimeError("Reg artifact pin mismatch.")
    with ZipFile(reg_package) as archive:
        contract=archive.read("reg_system/catalog/policy-v1.json")
        if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/"src/staff_system/integration/reg-policy-v1.json").read_bytes():
            raise RuntimeError("Reg contract mismatch.")
    with tempfile.TemporaryDirectory() as work, verified_foundation(candidate):
        reg=Path(work)/"reg.pyz";reg.write_bytes(raw);sys.path.insert(0,str(reg))
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.integration.policy_client import RegPolicyClient,RegistrationPolicy
        from reg_system.domain import EventScope as RegScope,RegRepository,migrate as reg_migrate
        from reg_system.integration import StaffEventClient
        from reg_system.catalog import CatalogStaffDirectory
        from reg_system.catalog.provider import CatalogPolicyProvider
        from reg_system.catalog.server import PolicyServer

        class IntegrationTests(unittest.TestCase):
            def test_actual_staff_reg_policy_and_audit(self):
                with tempfile.TemporaryDirectory() as d:
                    root=Path(d);staff_root=root/"staff";reg_root=root/"reg";now=1000
                    org,con,venue,event,other,subject,actor,service_subject,service_actor=[new_id() for _ in range(9)]
                    scope=EventScope(org,event)
                    staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                    reg_trust=TrustPolicy(staff_trust.issuer,"lfc-reg-api","staff",staff_acr=staff_trust.staff_acr)
                    staff_issuer=SyntheticAuthority(Config(profile="test"),staff_trust,clock=lambda:now)
                    reg_issuer=SyntheticAuthority(Config(profile="test"),reg_trust,clock=lambda:now)
                    service_trust=TrustPolicy("https://service.synthetic.invalid","lfc-staff-api","service")
                    service_issuer=SyntheticAuthority(Config(profile="test"),service_trust,clock=lambda:now)
                    cert,key=root/"cert.pem",root/"key.pem"
                    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                        "-subj","/CN=synthetic-interop","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                    tls=TlsClientPolicy(ca_file=cert)
                    with LocalStore(StoreConfig(staff_root,"LFC-Staff-System","test")) as staff:
                        migrate(staff);repo=StaffRepository(staff)
                        repo.create_organization(org,"Synthetic org");repo.create_convention(org,con,"Synthetic convention");repo.create_venue(org,venue,"Synthetic venue")
                        for e in (event,other):
                            repo.create_edition(EventScope(org,e),con,venue,"Synthetic edition","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                            repo.transition(EventScope(org,e),0,"published")
                        seed_test_operator(staff,staff_trust,scope,subject,actor,now+1000)
                        authority=StaffAuthority(staff,staff_trust,staff_issuer,clock=lambda:now)
                        staff_token=SecretValue(staff_issuer.issue(subject,"staff.event.publish").access.encode())
                        reg_token=SecretValue(reg_issuer.issue(subject,"reg.catalog.manage").access.encode())
                        svc_token=SecretValue(service_issuer.issue(service_subject,"staff.event.reference").access.encode())
                        reference=EventReferenceProvider(staff_root,service_trust,service_issuer,ServiceDirectory(service_trust.issuer,service_subject,service_actor),
                            (Grant(service_actor,"service",org,event,"staff.event.reference","allow",now+500),),profile="test",clock=lambda:now)
                        with ReferenceServer(reference,TlsServerPolicy(cert,key),profile="test") as reference_server:
                            thread=Thread(target=reference_server.serve_forever,daemon=True);thread.start()
                            try:
                                with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as reg_store:
                                    reg_migrate(reg_store)
                                    client=StaffEventClient(f"https://127.0.0.1:{reference_server.server_port}",lambda:svc_token,tls,profile="test")
                                    self.assertEqual(RegRepository(reg_store).refresh_event(RegScope(org,event),client,"2026-12-22T07:00:00.000Z"),"created")
                            finally:reference_server.shutdown();thread.join(3)
                        provider=CatalogPolicyProvider(reg_root,reg_trust,reg_issuer,CatalogStaffDirectory(reg_trust.issuer,subject,actor),
                            (Grant(actor,"staff",org,event,"reg.catalog.manage","allow",now+500),),profile="test",clock=lambda:now)
                        with PolicyServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                            port=server.server_port
                            # Server bound but not serving: short connection timeout may produce unknown.
                            # Start actual provider before exercising normal idempotent request.
                            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                            try:
                                client=RegPolicyClient(f"https://127.0.0.1:{port}",tls,profile="test")
                                service=RegistrationPolicy(authority,reg_trust,reg_issuer,client)
                                pool,tier,discount=(new_id() for _ in range(3))
                                pool_body={"name":"Synthetic pool","capacity":2}
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"pools",pool,pool_body)["status"],"confirmed")
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"pools",pool,pool_body)["status"],"confirmed")
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"pools",pool,{"name":"Synthetic pool","capacity":3})["status"],"conflict")
                                with self.assertRaises(DomainError):service.submit(staff_token,reg_token,EventScope(org,other),"pools",new_id(),pool_body)
                                wrong=SecretValue(reg_issuer.issue(new_id(),"reg.catalog.manage").access.encode())
                                with self.assertRaises(DomainError):service.submit(staff_token,wrong,scope,"pools",new_id(),pool_body)
                                sale={"sale_starts":"2027-01-01T00:00:00.000Z","sale_ends":"2027-01-02T00:00:00.000Z"}
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"tiers",tier,{"pool_id":pool,"name":"Synthetic tier","price_minor":1000,"eligibility":"verified-attendee",**sale})["status"],"confirmed")
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"discounts",discount,{"tier_id":tier,"code":"SAVE10","kind":"basis-points","value":1000,"max_uses":1,**sale})["status"],"confirmed")
                                retry_id=new_id()
                                untrusted=RegistrationPolicy(authority,reg_trust,reg_issuer,RegPolicyClient(f"https://127.0.0.1:{port}",TlsClientPolicy(),profile="test"))
                                self.assertEqual(untrusted.submit(staff_token,reg_token,scope,"pools",retry_id,{"name":"Retry pool","capacity":1})["status"],"unknown")
                                self.assertEqual(service.submit(staff_token,reg_token,scope,"pools",retry_id,{"name":"Retry pool","capacity":1})["status"],"confirmed")
                            finally:server.shutdown();thread.join(3)
                        self.assertEqual(staff.connection.execute("SELECT count(*) FROM staff_reg_policy_receipts WHERE state='confirmed'").fetchone()[0],4)
                        self.assertEqual(staff.connection.execute("SELECT count(*) FROM staff_reg_policy_events").fetchone()[0],10)
                        with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as reg_store:
                            self.assertEqual(reg_store.connection.execute("SELECT capacity FROM ticket_pools ORDER BY capacity").fetchall(),[(1,),(2,)])
                            self.assertEqual(reg_store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],4)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(IntegrationTests))
        sys.path.remove(str(reg))
        return 0 if result.wasSuccessful() else 1

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
