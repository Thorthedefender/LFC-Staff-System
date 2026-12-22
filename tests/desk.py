"""Actual independently pinned Reg desk provider consumed by Staff, no shared data authority."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json,sys,tempfile,subprocess
from threading import Thread
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate,reg_package,finance_mode=False,privacy_mode=False):
    pin=json.loads((ROOT/("src/staff_system/integration/reg-privacy-pin.json" if privacy_mode else "src/staff_system/integration/reg-finance-pin.json" if finance_mode else "src/staff_system/integration/reg-desk-pin.json")).read_text());raw=reg_package.read_bytes()
    if sha256(raw).hexdigest()!=pin["artifact_sha256"]:raise RuntimeError("Reg provider artifact pin mismatch.")
    with ZipFile(reg_package) as archive:
        contract=archive.read("reg_system/desk/desk-v1.json")
        if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/("src/staff_system/integration/reg-desk-v1.2.json" if privacy_mode else "src/staff_system/integration/reg-desk-v1.1.json" if finance_mode else "src/staff_system/integration/reg-desk-v1.json")).read_bytes():raise RuntimeError("Reg desk contract pin mismatch.")
    with tempfile.TemporaryDirectory() as artifact_root,verified_foundation(candidate):
        reg=Path(artifact_root)/"reg.pyz";reg.write_bytes(raw);sys.path.insert(0,str(reg))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,SubjectBinding
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.integration.desk_client import RegDeskClient,StaffDesk
        from staff_system.vendors import Vendors
        from staff_system.finance import StaffFinance
        from reg_system.domain import EventScope as RegScope,RegRepository,migrate as reg_migrate
        from reg_system.integration import StaffEventClient
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.identity import AttendeeAuthority
        from reg_system.orders import Orders
        from reg_system.payments import SyntheticRail,Settlement,Checkout
        from reg_system.badges import Badges
        from reg_system.badges.credential import BadgeCredential
        from reg_system.desk import DeskProvider,DeskServer
        from reg_system.portal.domain import Portal

        class DeskIntegration(unittest.TestCase):
            def test_real_reg_desk_consumer_with_role_and_audit(self):
                with tempfile.TemporaryDirectory() as d:
                    root=Path(d);staff_root=root/"staff";reg_root=root/"reg";now=1800000000
                    org,con,venue,e1,e2,service_subject,service_actor=[new_id() for _ in range(7)]
                    scope=EventScope(org,e1);regscope=RegScope(org,e1)
                    staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                    reg_trust=TrustPolicy(staff_trust.issuer,"lfc-reg-api","staff",staff_acr=staff_trust.staff_acr)
                    staff_issuer=SyntheticAuthority(Config(profile="test"),staff_trust,clock=lambda:now)
                    reg_issuer=SyntheticAuthority(Config(profile="test"),reg_trust,clock=lambda:now)
                    service_trust=TrustPolicy("https://service.synthetic.invalid","lfc-staff-api","service")
                    service_issuer=SyntheticAuthority(Config(profile="test"),service_trust,clock=lambda:now)
                    cert,key=root/"ca.pem",root/"key.pem"
                    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-desk","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                    tls=TlsClientPolicy(ca_file=cert)
                    with LocalStore(StoreConfig(staff_root,"LFC-Staff-System","test")) as staff:
                        migrate(staff);r=StaffRepository(staff);r.create_organization(org,"Synthetic org")
                        r.create_convention(org,con,"Synthetic convention");r.create_venue(org,venue,"Synthetic venue")
                        for event in (e1,e2):
                            r.create_edition(EventScope(org,event),con,venue,"Synthetic event","2027-01-15T00:00:00.000Z","2027-01-16T00:00:00.000Z")
                            r.transition(EventScope(org,event),0,"published")
                        subjects=[new_id(),new_id()];actors=[new_id(),new_id()]
                        for subject,actor in zip(subjects,actors,strict=True):
                            seed_test_operator(staff,staff_trust,scope,subject,actor,now+1000)
                        authority=StaffAuthority(staff,staff_trust,staff_issuer,clock=lambda:now)
                        reg_actions=("reg.catalog.manage","reg.attendee.lookup","reg.registration.manage","reg.badge.checkin","reg.badge.reprint","reg.finance.read","reg.refund.request","reg.refund.execute","reg.export.private")
                        staff_tokens=[SecretValue(staff_issuer.issue(s," ".join(ADMIN_ACTIONS)).access.encode()) for s in subjects]
                        reg_tokens=[SecretValue(reg_issuer.issue(s," ".join(reg_actions)).access.encode()) for s in subjects]
                        mapping=dict(zip(subjects,actors,strict=True))
                        class Directory:
                            def resolve(self,issuer,subject):return SubjectBinding(mapping[subject],"staff",True) if issuer==reg_trust.issuer and subject in mapping else None
                        grants=tuple(Grant(a,"staff",org,e1,action,"allow",now+1000) for a in actors for action in reg_actions)
                        reference=EventReferenceProvider(staff_root,service_trust,service_issuer,ServiceDirectory(service_trust.issuer,service_subject,service_actor),(Grant(service_actor,"service",org,e1,"staff.event.reference","allow",now+500),),profile="test",clock=lambda:now)
                        service_token=SecretValue(service_issuer.issue(service_subject,"staff.event.reference").access.encode())
                        with ReferenceServer(reference,TlsServerPolicy(cert,key),profile="test") as ref:
                            ref_thread=Thread(target=ref.serve_forever,daemon=True);ref_thread.start()
                            try:
                                staff_client=StaffEventClient(f"https://127.0.0.1:{ref.server_port}",lambda:service_token,tls,profile="test")
                                buyer_trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
                                buyer_issuer=SyntheticAuthority(Config(profile="test"),buyer_trust,clock=lambda:now)
                                class BuyerProof:
                                    def inspect(self,token):
                                        claims=buyer_issuer.inspect(token);claims["lfc_account_verified"]=True;return claims
                                sign=Ed25519PrivateKey.generate()
                                rail=SyntheticRail(root/"rail",SecretValue(sign.private_bytes_raw()),profile="test")
                                badge_key=Ed25519PrivateKey.generate()
                                credential=BadgeCredential(SecretValue(badge_key.private_bytes_raw()),badge_key.public_key().public_bytes_raw(),profile="test")
                                with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as rs:
                                    reg_migrate(rs);reg_repo=RegRepository(rs)
                                    reg_repo.refresh_event(regscope,staff_client,"2027-01-15T00:00:00.000Z")
                                    catalog=CatalogAdmin(rs,reg_trust,reg_issuer,CatalogStaffDirectory(reg_trust.issuer,subjects[0],actors[0]),(Grant(actors[0],"staff",org,e1,"reg.catalog.manage","allow",now+1000),),clock=lambda:now)
                                    pool,tier=new_id(),new_id()
                                    catalog.pool(reg_tokens[0].reveal_text(),regscope,pool,"Synthetic pool",2)
                                    catalog.tier(reg_tokens[0].reveal_text(),regscope,tier,pool,"Synthetic tier",1000,"2027-01-01T00:00:00.000Z","2027-02-01T00:00:00.000Z","verified-attendee")
                                    catalog.fee_policy(reg_tokens[0].reveal_text(),regscope,1,0,0)
                                    buyer=AttendeeAuthority(rs,buyer_trust,BuyerProof(),clock=lambda:now)
                                    token=buyer_issuer.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
                                    buyer_actor=buyer.onboard(token);session=buyer.open_session(token,"website-attendee")
                                    attendee=new_id();reg_repo.create_profile(regscope,attendee,buyer_actor,"Synthetic attendee","2027-12-01T00:00:00.000Z","2027-01-01T00:00:00.000Z")
                                    sales=CatalogSales(rs,buyer,staff_client,clock=lambda:now)
                                    hold,cart,order,payment=[new_id() for _ in range(4)]
                                    self.assertEqual(sales.reserve(session.secret,token,session.client,regscope,hold,tier,1)["status"],"held")
                                    orders=Orders(rs,buyer,staff_client,clock=lambda:now)
                                    orders.create_cart(session.secret,token,session.client,regscope,cart);orders.add(session.secret,token,session.client,regscope,cart,hold)
                                    self.assertEqual(orders.checkout(session.secret,token,session.client,regscope,cart,order)["state"],"pending")
                                    checkout=Checkout(rs,buyer,Settlement(rs,sign.public_key().public_bytes_raw(),profile="test"),rail,staff_client,clock=lambda:now)
                                    self.assertEqual(checkout.pay(session.secret,token,session.client,regscope,order,payment)["state"],"captured")
                                    badge=Badges(rs,buyer,None,staff_client,credential,clock=lambda:now).issue(session.secret,token,session.client,regscope,order,hold,1)
                                    privacy_request=new_id()
                                    if privacy_mode:self.assertEqual(Portal(buyer,clock=lambda:now).privacy(session.secret,token,session.client,regscope,attendee,privacy_request,"delete-review")["status"],"pending")

                                provider=DeskProvider(reg_root,reg_trust,reg_issuer,Directory(),grants,staff_client,credential,rail,sign.public_key().public_bytes_raw(),profile="test",clock=lambda:now)
                                with DeskServer(provider,TlsServerPolicy(cert,key),profile="test") as desk_server:
                                    thread=Thread(target=desk_server.serve_forever,daemon=True);thread.start()
                                    try:
                                        desk=StaffDesk(authority,reg_trust,reg_issuer,RegDeskClient(f"https://127.0.0.1:{desk_server.server_port}",tls,profile="test",api_version="1.2.0" if privacy_mode else "1.1.0" if finance_mode else "1.0.0"))
                                        def call(action,rid,body=None,index=0,operation=None):
                                            result=desk.invoke(staff_tokens[index],reg_tokens[index],scope,action,rid,body or {},operation or new_id())
                                            self.assertEqual(result["delivery"],"responded")
                                            return result["result"]
                                        self.assertEqual(call("lookup",attendee)["display_name"],"Synthetic attendee")
                                        self.assertEqual(call("adjust",attendee,{"display_name":"Corrected","expected_revision":0})["status"],"updated")
                                        reprint=call("reissue",badge["badge_id"],{"request_id":new_id()})
                                        scan,op=new_id(),new_id()
                                        self.assertEqual(call("checkin",scan,{"credential":reprint["credential"]},operation=op)["status"],"confirmed")
                                        self.assertEqual(call("checkin",scan,{"credential":reprint["credential"]},operation=op)["status"],"confirmed")
                                        with self.assertRaises(DomainError):desk.invoke(staff_tokens[0],reg_tokens[1],scope,"lookup",attendee,{},new_id())
                                        with self.assertRaises(DomainError):desk.invoke(staff_tokens[0],reg_tokens[0],EventScope(org,e2),"lookup",attendee,{},new_id())
                                        vendors=Vendors(authority);pool_vendor,application=new_id(),new_id()
                                        self.assertEqual(vendors.pool(staff_tokens[0].reveal_text(),scope,pool_vendor,"Synthetic fee",1,1000),"created")
                                        self.assertEqual(vendors.apply(staff_tokens[1].reveal_text(),scope,application,pool_vendor,"Synthetic vendor","dealer",1),"pending")
                                        self.assertEqual(vendors.review(staff_tokens[0].reveal_text(),scope,application,True),"approved")
                                        self.assertEqual(vendors.link_order(desk,staff_tokens[0],reg_tokens[0],scope,application,attendee,new_id(),new_id()),"reference-denied")
                                        self.assertEqual(vendors.link_order(desk,staff_tokens[0],reg_tokens[0],scope,application,attendee,order,new_id()),"reference-linked")
                                        if finance_mode:
                                            finance=StaffFinance(desk)
                                            self.assertEqual(finance.reconciliation(staff_tokens[0],reg_tokens[0],scope)["report"]["net_minor"],1000)
                                            from staff_system.console import ConsoleProvider,ConsoleServer
                                            import urllib.request,urllib.error,ssl,json
                                            from lfc_foundation.values import encode_canonical
                                            gateway=ConsoleProvider(staff_root,staff_trust,staff_issuer,profile="test",clock=lambda:now,
                                                reg_trust=reg_trust,reg_introspector=reg_issuer,reg_client=desk.client)
                                            with ConsoleServer(gateway,TlsServerPolicy(cert,key),profile="test") as gateway_server:
                                                gt=Thread(target=gateway_server.serve_forever,daemon=True);gt.start()
                                                def console(action,body=None,reg_index=0):
                                                    req=urllib.request.Request(f"https://127.0.0.1:{gateway_server.server_port}/staff/v1/orgs/{org}/events/{e1}/console/{action}",
                                                        data=encode_canonical(body or {}),headers={"Authorization":"Bearer "+staff_tokens[0].reveal_text(),
                                                        "X-LFC-Reg-Proof":reg_tokens[reg_index].reveal_text(),"Content-Type":"application/json"})
                                                    try:
                                                        with urllib.request.urlopen(req,context=ssl.create_default_context(cafile=str(cert)),timeout=3) as r:return r.status,json.load(r)
                                                    except urllib.error.HTTPError as exc:return exc.code,json.load(exc)
                                                try:
                                                    self.assertEqual(console("finance")[1]["report"]["net_minor"],1000)
                                                    self.assertEqual(console("finance",reg_index=1)[0],403)
                                                    result=console("desk",{"action":"lookup","resource":attendee,"body":{},"operation_id":new_id()})
                                                    self.assertEqual(result[1]["result"]["attendee_id"],attendee)
                                                    if privacy_mode:
                                                        result=console("desk",{"action":"privacy-queue","resource":e1,"body":{},"operation_id":new_id()})
                                                        self.assertEqual(result[1]["result"]["requests"][0]["request_id"],privacy_request)
                                                        result=console("desk",{"action":"privacy-review","resource":privacy_request,"body":{"decision":"refer-to-owner"},"operation_id":new_id()})
                                                        self.assertEqual(result[1]["result"]["status"],"reviewed")

                                                finally:gateway_server.shutdown();gt.join(3)

                                            self.assertEqual(finance.verify_vendor(staff_tokens[0],reg_tokens[0],scope,application),"eligible-review")
                                            with self.assertRaises(DomainError):finance.verify_vendor(staff_tokens[0],reg_tokens[1],scope,application)
                                        refund=new_id()
                                        self.assertEqual(call("refund-request",refund,{"payment_id":payment,"amount_minor":100})["status"],"requested")
                                        self.assertEqual(call("refund-approve",refund,index=1)["status"],"approved")
                                        self.assertEqual(call("refund-execute",refund)["status"],"settled")
                                        self.assertEqual(call("finance",e1)["refunded_minor"],100)
                                        if finance_mode:
                                            self.assertEqual(finance.verify_vendor(staff_tokens[0],reg_tokens[0],scope,application),"denied")
                                            self.assertEqual(finance.reconciliation(staff_tokens[0],reg_tokens[0],scope)["report"]["net_minor"],900)
                                            checks=staff.connection.execute("SELECT state,proof_sha256 FROM vendor_settlement_checks ORDER BY rowid").fetchall()
                                            self.assertEqual([r[0] for r in checks],["eligible-review","denied"])
                                            self.assertTrue(all(len(r[1])==64 for r in checks))
                                            export=new_id()
                                            self.assertEqual(call("export-request",export)["status"],"requested")
                                            self.assertEqual(desk.invoke(staff_tokens[0],reg_tokens[0],scope,"export",export,{},new_id())["delivery"],"rejected")
                                            self.assertEqual(call("export-approve",export,index=1)["status"],"approved")
                                            roster=call("export",export)
                                            self.assertEqual(set(roster["attendees"][0]),{"attendee_id","display_name"})
                                            self.assertEqual(desk.invoke(staff_tokens[0],reg_tokens[0],scope,"export",export,{},new_id())["delivery"],"rejected")

                                        self.assertEqual(vendors.publish(staff_tokens[0].reveal_text(),scope,application),"settlement-verification-required")
                                        self.assertEqual(vendors.cancel(staff_tokens[0].reveal_text(),scope,application),"reg-reconciliation-required")
                                    finally:desk_server.shutdown();thread.join(3)
                                self.assertNotIn(reprint["credential"],str(staff.connection.execute("SELECT * FROM staff_desk_receipts").fetchall()))
                                self.assertGreater(staff.connection.execute("SELECT count(*) FROM staff_desk_events WHERE state='responded'").fetchone()[0],5)
                            finally:ref.shutdown();ref_thread.join(3)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DeskIntegration))
        sys.path.remove(str(reg));return 0 if result.wasSuccessful() else 1

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),("--finance" in sys.argv[3:] or "--privacy" in sys.argv[3:]),"--privacy" in sys.argv[3:]))
