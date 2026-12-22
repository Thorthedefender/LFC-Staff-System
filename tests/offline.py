"""Actual independent Reg offline transport and Staff device cache."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json,sys,tempfile,subprocess,ssl,urllib.request,urllib.error
from threading import Thread
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from staff_system.bootstrap import verified_foundation


def run(candidate,reg_package,native=False):
    pinfile="reg-android-offline-pin.json" if native else "reg-offline-pin.json"
    contractfile="android-offline-v1.json" if native else "offline-v1.json"
    localfile="reg-android-offline-v1.json" if native else "reg-offline-v1.json"
    pin=json.loads((ROOT/"src/staff_system/offline"/pinfile).read_text());raw=reg_package.read_bytes()
    if sha256(raw).hexdigest()!=pin["artifact_sha256"]:raise RuntimeError("Reg provider artifact pin mismatch.")
    with ZipFile(reg_package) as archive:
        contract=archive.read("reg_system/offline/"+contractfile)
        if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/"src/staff_system/offline"/localfile).read_bytes():raise RuntimeError("Reg desk contract pin mismatch.")
    with tempfile.TemporaryDirectory() as artifact_root,verified_foundation(candidate):
        reg=Path(artifact_root)/"reg.pyz";reg.write_bytes(raw);sys.path.insert(0,str(reg))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,SubjectBinding
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.offline import RegOfflineClient,StaffOffline,VenueQueue
        from staff_system.offline.gateway import OfflineGateway
        from staff_system.offline.gateway_server import OfflineGatewayServer
        from staff_system.console import ConsoleProvider,ConsoleServer
        from staff_system.integration.desk_client import RegDeskClient
        from reg_system.desk import DeskProvider,DeskServer
        from reg_system.offline.transport import OfflineProvider,OfflineServer
        from lfc_foundation.offline import SyncUnavailable,OfflineError
        import os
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

        class OfflineIntegration(unittest.TestCase):
            def test_actual_reg_offline_consumer(self):
                with tempfile.TemporaryDirectory() as d:
                    root=Path(d);staff_root=root/"staff";reg_root=root/"reg";now=1800000000
                    org,con,venue,e1,e2,service_subject,service_actor=[new_id() for _ in range(7)]
                    scope=EventScope(org,e1);regscope=RegScope(org,e1)
                    staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-android-api" if native else "lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
                    reg_trust=TrustPolicy(staff_trust.issuer,"lfc-reg-android-staff-api" if native else "lfc-reg-api","staff",staff_acr=staff_trust.staff_acr)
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

                                offline_key=Ed25519PrivateKey.generate()
                                provider=OfflineProvider(reg_root,reg_trust,reg_issuer,Directory(),grants,staff_client,credential,
                                    SecretValue(offline_key.private_bytes_raw()),profile="test",clock=lambda:now)
                                with OfflineServer(provider,TlsServerPolicy(cert,key),profile="test") as offline_server:
                                    thread=Thread(target=offline_server.serve_forever,daemon=True);thread.start()
                                    try:
                                        client=RegOfflineClient(f"https://127.0.0.1:{offline_server.server_port}",tls,profile="test",native=native)
                                        owner=StaffOffline(authority,reg_trust,reg_issuer,client,offline_key.public_key().public_bytes_raw())
                                        device=new_id()
                                        with self.assertRaises(DomainError):owner.enroll(staff_tokens[0],reg_tokens[1],scope,device)
                                        with self.assertRaises(DomainError):owner.enroll(staff_tokens[0],reg_tokens[0],EventScope(org,e2),device)
                                        self.assertEqual(owner.enroll(staff_tokens[0],reg_tokens[0],scope,device),"enrolled")
                                        gate=OfflineGateway(staff_root,staff_trust,staff_issuer,reg_trust,reg_issuer,client,offline_key.public_key().public_bytes_raw(),profile="test",clock=lambda:now)
                                        status,current=gate.invoke(staff_tokens[0].reveal_text(),reg_tokens[0].reveal_text(),org,e1,device,"lease",{"ttl":300})
                                        self.assertEqual(status,200)
                                        self.assertEqual(current["badges"],[{"badge_id":badge["badge_id"],"revision":badge["revision"]*2,"token_sha256":sha256(badge["credential"].encode()).hexdigest()}])
                                        lease,bundle=owner.lease(staff_tokens[0],reg_tokens[0],scope,device,300)
                                        ckey,qkey=SecretValue(os.urandom(32)),SecretValue(os.urandom(32))
                                        device_root=root/"venue-device"
                                        q=VenueQueue(device_root,lease,offline_key.public_key().public_bytes_raw(),ckey,qkey,bundle=bundle,profile="test")
                                        self.assertIsNone(q.scan(badge["credential"],now=lease.expires_at))
                                        with self.assertRaises(DomainError):
                                            VenueQueue(root/"wrong-signing-key",lease,bytes(32),ckey,qkey,bundle=bundle,profile="test")
                                        op=q.scan(badge["credential"],now=now)
                                        self.assertEqual(op.status,"pending")
                                        self.assertEqual(q.scan(badge["credential"],now=now).id,op.id)
                                        self.assertNotIn(badge["badge_id"].encode(),(device_root/"reg-dataset.lfc").read_bytes())
                                        self.assertNotIn(badge["badge_id"].encode(),(device_root/"queue.lfc").read_bytes())
                                        q=VenueQueue(device_root,lease,offline_key.public_key().public_bytes_raw(),ckey,qkey,profile="test")
                                        with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as rs:
                                            self.assertIsNone(rs.connection.execute("SELECT checked_in_at FROM badges WHERE id=?",(badge["badge_id"],)).fetchone()[0])
                                        remote=owner.sync(staff_tokens[0],reg_tokens[0],scope,device)
                                        class Down:
                                            def apply(self,*args,**kwargs):raise SyncUnavailable()
                                        self.assertEqual(q.queue.sync(Down(),now=now)["pending"],1)
                                        class Lost:
                                            def apply(self,*args,**kwargs):
                                                remote.apply(*args,**kwargs);raise SyncUnavailable()
                                        self.assertEqual(q.queue.sync(Lost(),now=now)["pending"],1)
                                        gateway=OfflineGateway(staff_root,staff_trust,staff_issuer,reg_trust,reg_issuer,client,offline_key.public_key().public_bytes_raw(),profile="test",clock=lambda:now)
                                        with OfflineGatewayServer(gateway,TlsServerPolicy(cert,key),profile="test") as server:
                                            gt=Thread(target=server.serve_forever,daemon=True);gt.start()
                                            try:
                                                ctx=ssl.create_default_context(cafile=str(cert))
                                                def call(dev,command,body,other=False,event=e1):
                                                    url=f"https://127.0.0.1:{server.server_port}/{'android-staff' if native else 'staff'}/v1/orgs/{org}/events/{event}/offline-console/{dev}/{command}"
                                                    req=urllib.request.Request(url,data=encode_canonical(body),headers={"Authorization":"Bearer "+staff_tokens[0].reveal_text(),"X-LFC-Reg-Proof":reg_tokens[int(other)].reveal_text(),"Content-Type":"application/json"})
                                                    try:
                                                        with urllib.request.urlopen(req,context=ctx,timeout=5) as result:return result.status,json.loads(result.read())
                                                    except urllib.error.HTTPError as exc:return exc.code,json.loads(exc.read())
                                                device2=new_id()
                                                self.assertEqual(call(device2,"enroll",{},other=True)[0],403)
                                                self.assertEqual(call(device2,"enroll",{},event=e2)[0],403)
                                                self.assertEqual(call(device2,"enroll",{}),(200,{"state":"enrolled"}))
                                                state,projection=call(device2,"lease",{"ttl":300});self.assertEqual(state,200)
                                                self.assertEqual(projection["lease"]["scope"]["device_id"],device2)
                                                self.assertEqual(projection["badges"],[])  # approved scan already committed
                                                state,ack=call(device,"sync",{"lease":lease.wire(),"operation":op.wire()})
                                                self.assertEqual(state,200);self.assertEqual(ack["status"],"confirmed")
                                                self.assertEqual(call(device2,"revoke",{}),(200,{"state":"revoked"}))
                                            finally:server.shutdown();gt.join(3)
                                        self.assertEqual(q.queue.sync(remote,now=now)["pending"],0)
                                        self.assertEqual(q.queue.snapshot()[0].status,"confirmed")
                                        with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as rs:
                                            self.assertEqual(rs.connection.execute("SELECT count(*) FROM offline_sync_results").fetchone()[0],1)
                                        if native:
                                            desk_pin=json.loads((ROOT/"src/staff_system/integration/reg-android-desk-pin.json").read_text())
                                            self.assertEqual(sha256(reg_package.read_bytes()).hexdigest(),desk_pin["artifact_sha256"])
                                            with ZipFile(reg_package) as z:
                                                self.assertEqual(sha256(z.read("reg_system/desk/android-desk-v1.json")).hexdigest(),desk_pin["contract_sha256"])
                                            native_desk=DeskProvider(reg_root,reg_trust,reg_issuer,Directory(),grants,staff_client,credential,rail,sign.public_key().public_bytes_raw(),profile="test",clock=lambda:now)
                                            with DeskServer(native_desk,TlsServerPolicy(cert,key),profile="test") as ds:
                                                dt=Thread(target=ds.serve_forever,daemon=True);dt.start()
                                                try:
                                                    desk_client=RegDeskClient(f"https://127.0.0.1:{ds.server_port}",tls,profile="test",api_version="1.2.0",native=True)
                                                    console=ConsoleProvider(staff_root,staff_trust,staff_issuer,profile="test",clock=lambda:now,reg_trust=reg_trust,reg_introspector=reg_issuer,reg_client=desk_client)
                                                    with ConsoleServer(console,TlsServerPolicy(cert,key),profile="test") as cs:
                                                        ct=Thread(target=cs.serve_forever,daemon=True);ct.start()
                                                        try:
                                                            ctx=ssl.create_default_context(cafile=str(cert))
                                                            def console_call(action,body,route="android-staff",other=False,event=e1):
                                                                url=f"https://127.0.0.1:{cs.server_port}/{route}/v1/orgs/{org}/events/{event}/console/{action}"
                                                                req=urllib.request.Request(url,data=encode_canonical(body),headers={"Authorization":"Bearer "+staff_tokens[0].reveal_text(),"X-LFC-Reg-Proof":reg_tokens[int(other)].reveal_text(),"Content-Type":"application/json"})
                                                                try:
                                                                    with urllib.request.urlopen(req,context=ctx,timeout=5) as result:return result.status,json.loads(result.read())
                                                                except urllib.error.HTTPError as exc:return exc.code,json.loads(exc.read())
                                                            status,profile=console_call("session-info",{});self.assertEqual(status,200);self.assertTrue(profile["staff_mfa"]);self.assertEqual(profile["actor_id"],actors[0])
                                                            self.assertEqual(console_call("session-info",{},route="staff")[0],404)
                                                            self.assertEqual(console_call("session-info",{},event=e2)[0],403)
                                                            self.assertEqual(console_call("finance",{})[0],404)
                                                            checkin={"action":"checkin","resource":new_id(),"body":{"credential":badge["credential"]},"operation_id":new_id()}
                                                            self.assertEqual(console_call("desk",checkin,other=True)[0],403)
                                                            status,result=console_call("desk",checkin);self.assertEqual(status,200);self.assertEqual(result["result"]["status"],"already-confirmed")
                                                            self.assertEqual(console_call("desk",{"action":"export","resource":new_id(),"body":{},"operation_id":new_id()})[0],400)
                                                        finally:cs.shutdown();ct.join(3)
                                                finally:ds.shutdown();dt.join(3)
                                        self.assertEqual(owner.revoke(staff_tokens[0],reg_tokens[0],scope,device),"revoked")
                                        path=device_root/"reg-dataset.lfc";b=path.read_bytes();path.write_bytes(b[:-1]+bytes([b[-1]^1]))
                                        with self.assertRaises(OfflineError):
                                            VenueQueue(device_root,lease,offline_key.public_key().public_bytes_raw(),ckey,qkey,profile="test")
                                    finally:offline_server.shutdown();thread.join(3)
                            finally:ref.shutdown();ref_thread.join(3)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(OfflineIntegration))
        sys.path.remove(str(reg));return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),"--native" in sys.argv[3:]))
