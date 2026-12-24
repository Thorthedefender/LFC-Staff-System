"""Isolated actual Staff-owned invited account and MFA core regression."""
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(sys.argv[2]).resolve() if len(sys.argv)>2 else ROOT/"src"))
from staff_system.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority
        from lfc_foundation.security import SecretValue
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope,StaffRepository,DomainError,migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.identity.local_credentials import LocalStaffCredentials,ISSUER,BROWSER_CLIENT,BROWSER_AUDIENCE,BROWSER_SCOPE
        from staff_system.identity.browser_credentials import BrowserStaffCredentials
        from staff_system.identity.local_mfa import otp

        class Tests(unittest.TestCase):
            def setUp(self):
                temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
                self.store=LocalStore(StoreConfig(Path(temp.name),"LFC-Staff-System","test"))
                self.addCleanup(self.store.close);migrate(self.store)
                repo=StaffRepository(self.store)
                org,con,venue,e1,e2=[new_id() for _ in range(5)]
                self.scope,self.other=EventScope(org,e1),EventScope(org,e2)
                repo.create_organization(org,"Synthetic org")
                repo.create_convention(org,con,"Synthetic convention")
                repo.create_venue(org,venue,"Synthetic venue")
                for scope in (self.scope,self.other):
                    repo.create_edition(scope,con,venue,"Synthetic edition","2027-01-01T12:00:00.000Z","2027-01-02T12:00:00.000Z")
                self.now=30000
                self.key=SecretValue(b"K"*32)
                self.creds=LocalStaffCredentials(self.store,self.key,clock=lambda:self.now)
                self.trust=self.creds.trust("windows-staff")
                self.synthetic=SyntheticAuthority(Config(profile="test"),self.trust,clock=lambda:self.now)
                self.admin=StaffAuthority(self.store,self.trust,self.synthetic,clock=lambda:self.now)
                self.auth=StaffAuthority(self.store,self.trust,self.creds.introspector("windows-staff"),clock=lambda:self.now)
                self.inv=Invitations(self.admin)
                self.admin_tokens=[]
                for _ in range(2):
                    subject=new_id()
                    seed_test_operator(self.store,self.trust,self.scope,subject,new_id(),self.now+10000)
                    self.admin_tokens.append(self.synthetic.issue(subject," ".join(ADMIN_ACTIONS)).access)
                self.password=SecretValue(b"Synthetic-passphrase-legal-only")
                self.seed=SecretValue(b"S"*32)

            def code(self):return SecretValue(otp(self.seed.reveal_bytes(),self.now//30).encode("ascii"))
            def issue(self,role="volunteer"):
                a,b=self.admin_tokens
                request=self.inv.request(a,self.scope,new_id(),role,self.now+100,display_name="Synthetic invited person")
                self.assertEqual(self.inv.approve(a,self.scope,request),"denied")
                self.assertEqual(self.inv.approve(b,self.scope,request),"approved")
                return self.inv.issue(a,self.scope,request)
            def enroll(self,inv=None,handle="test-alice"):
                inv=inv or self.issue()
                return inv,self.creds.enroll(inv.secret,handle,self.password,self.seed,self.code())
            def login(self,client="windows-staff",password=None,code=None):
                return self.creds.login("test-alice",password or self.password,code or self.code(),client)

            def test_reviewed_invitation_mfa_scope_and_logout(self):
                inv,actor=self.enroll()
                self.assertEqual(self.store.connection.execute("SELECT state,secret_hash FROM staff_invites WHERE id=?",(inv.membership_id,)).fetchone(),("accepted",None))
                with self.assertRaises(DomainError):self.creds.enroll(inv.secret,"test-another",self.password,self.seed,self.code())
                with self.assertRaises(DomainError):self.login() # Enrollment consumed this step.
                self.now+=30
                a=self.login()
                self.assertNotIn(a.token,repr(a))
                self.assertEqual(a.expires_at-self.now,1600)
                self.assertEqual(self.auth.authenticate(a.token).actor_id,actor)
                self.assertTrue(self.auth.authorize(a.token,self.scope,"staff.shift.read",self.scope.edition_id,"shift"))
                self.assertFalse(self.auth.authorize(a.token,self.other,"staff.shift.read",self.other.edition_id,"shift"))
                self.assertFalse(self.auth.authorize(a.token,self.scope,"staff.membership.grant",actor,"membership"))
                self.assertEqual(self.creds.inspect(a.token,"android-staff"),{"active":False})
                self.assertEqual(self.creds.inspect(self.admin_tokens[0],"windows-staff"),{"active":False})
                with self.assertRaises(DomainError):self.login("android-staff")
                self.now+=30
                b=self.login("android-staff")
                self.assertEqual(self.creds.inspect(b.token,"windows-staff"),{"active":False})
                self.creds.logout(a.token,"windows-staff")
                self.assertEqual(self.creds.inspect(a.token,"windows-staff"),{"active":False})
                self.assertTrue(self.creds.inspect(b.token,"android-staff")["active"])
                self.now+=1600
                self.assertEqual(self.creds.inspect(b.token,"android-staff"),{"active":False})

            def test_invalid_enroll_and_no_raw_secret(self):
                inv=self.issue()
                with self.assertRaises(DomainError):self.creds.enroll("A"*43,"test-alice",self.password,self.seed,self.code())
                with self.assertRaises(DomainError):self.creds.enroll(inv.secret,"test-alice",self.password,self.seed,SecretValue(b"not-otp"))
                privileged=self.issue("event-director")
                with self.assertRaises(DomainError):self.creds.enroll(privileged.secret,"test-privileged",self.password,self.seed,self.code())
                _,actor=self.enroll(inv)
                row=self.store.connection.execute("SELECT verifier,mfa_cipher FROM staff_local_credentials WHERE actor_id=?",(actor,)).fetchone()
                self.assertNotEqual(row[0],self.password.reveal_bytes());self.assertNotIn(self.seed.reveal_bytes(),row[1])
                self.now+=30;a=self.login()
                self.assertNotIn(a.token,str(self.store.connection.execute("SELECT * FROM staff_local_access").fetchall()))
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_local_credentials").fetchone()[0],1)

            def test_reopen_lockout_and_offboard(self):
                inv,_=self.enroll();self.now+=30
                for _ in range(5):
                    with self.assertRaises(DomainError):self.login(password=SecretValue(b"Another-wrong-passphrase"))
                self.creds=LocalStaffCredentials(self.store,self.key,clock=lambda:self.now)
                self.now+=30
                with self.assertRaises(DomainError):self.login()
                self.now+=120
                a=self.login()
                with self.assertRaises(DomainError):self.login()
                self.assertEqual(self.admin.offboard(self.admin_tokens[0],self.scope,inv.membership_id),"offboarded")
                self.assertEqual(self.creds.inspect(a.token,"windows-staff"),{"active":False})
                self.now+=30
                with self.assertRaises(DomainError):self.login()

            def test_reviewed_role_change_revokes_proofs_and_limits_fresh_scope(self):
                from staff_system.operations.roles import RoleChanges
                inv,actor=self.enroll()
                self.now+=30;old=self.login()
                a,b=self.admin_tokens
                roles=RoleChanges(self.admin)
                preview=roles.preview(a,self.scope,inv.membership_id,"registration-desk")
                request=roles.request(a,self.scope,inv.membership_id,"registration-desk",preview["review"])
                req=request["request_id"]
                review=roles.review(b,self.scope,req)
                self.assertEqual(roles.approve(b,self.scope,req,review["review"]),"approved")
                review=roles.review(a,self.scope,req)
                self.assertEqual(roles.commit(a,self.scope,req,review["review"]),"updated")
                self.assertEqual(self.creds.inspect(old.token,"windows-staff"),{"active":False})
                self.now+=30;fresh=self.login()
                principal=self.auth.authenticate(fresh.token)
                self.assertEqual(principal.actor_id,actor)
                self.assertFalse(self.auth.authorize(fresh.token,self.scope,"staff.shift.read",self.scope.edition_id,"shift"))
                self.assertEqual(self.creds.inspect(fresh.token,"windows-staff")["scope"],"reg.attendee.lookup reg.badge.checkin")

            def test_expiry_and_global_rate_budget(self):
                inv=self.issue()
                self.now+=101
                with self.assertRaises(DomainError):self.creds.enroll(inv.secret,"test-alice",self.password,self.seed,self.code())
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM staff_local_credentials").fetchone()[0],0)
                for _ in range(19):
                    with self.assertRaises(DomainError):self.login()
                valid=self.issue()
                with self.assertRaises(DomainError):self.creds.enroll(valid.secret,"test-alice",self.password,self.seed,self.code())
                self.now+=60
                _,_=self.enroll(valid)
                self.now+=30;a=self.login()
                reopened=LocalStaffCredentials(self.store,self.key,clock=lambda:self.now)
                with self.assertRaises(DomainError):reopened.login("test-alice",self.password,self.code(),"android-staff")
                self.assertTrue(reopened.inspect(a.token,"windows-staff")["active"])

            def test_password_rotation_fresh_mfa_revokes_both_clients(self):
                _,actor=self.enroll()
                self.now+=30;a=self.login()
                self.now+=30;b=self.login("android-staff")
                new=SecretValue(b"Synthetic-replacement-passphrase")
                with self.assertRaises(DomainError):
                    self.creds.change_password(a.token,"android-staff",self.password,new,self.code())
                with self.assertRaises(DomainError):
                    self.creds.change_password(b.token,"android-staff",self.password,new,self.code())
                self.now+=30
                with self.assertRaises(DomainError):
                    self.creds.change_password(a.token,"windows-staff",self.password,self.password,self.code())
                self.creds.change_password(a.token,"windows-staff",self.password,new,self.code())
                for access in (a,b):
                    self.assertEqual(self.creds.inspect(access.token,access.client),{"active":False})
                self.assertEqual(self.store.connection.execute("SELECT actor_id,kind FROM staff_local_password_events").fetchall(),[(actor,"password-changed")])
                self.now+=30
                with self.assertRaises(DomainError):self.login()
                fresh=self.login(password=new)
                self.assertTrue(self.creds.inspect(fresh.token,"windows-staff")["active"])
                row=self.store.connection.execute("SELECT salt,verifier FROM staff_local_credentials").fetchone()
                self.assertNotIn(new.reveal_bytes(),row)

            def test_distinct_browser_self_account_proof_and_rotation(self):
                inv,actor=self.enroll()
                browser=BrowserStaffCredentials(self.store,self.key,clock=lambda:self.now)
                self.now+=30;native=self.login()
                with self.assertRaises(DomainError):browser.account(native.token)
                with self.assertRaises(DomainError):browser.login("test-alice",self.password,self.code())
                self.now+=30
                with self.assertRaises(DomainError):self.login(BROWSER_CLIENT)
                web=browser.login("test-alice",self.password,self.code())
                self.assertEqual(web.client,BROWSER_CLIENT)
                self.assertEqual(browser.account(web.token),{"actor_id":actor,"handle":"test-alice","client":BROWSER_CLIENT,
                    "audience":BROWSER_AUDIENCE,"org_id":self.scope.org_id,"event_id":self.scope.edition_id,
                    "role":"volunteer","expires_at":web.expires_at})
                self.assertEqual(self.store.connection.execute("SELECT scopes FROM staff_local_access WHERE client=?",(BROWSER_CLIENT,)).fetchone(),(BROWSER_SCOPE,))
                for client in ("windows-staff","android-staff",BROWSER_CLIENT):
                    self.assertEqual(self.creds.inspect(web.token,client),{"active":False})
                    with self.assertRaises(DomainError):self.creds.account(web.token,client)
                with self.assertRaises(DomainError):self.creds.trust(BROWSER_CLIENT)
                with self.assertRaises(DomainError):self.creds.introspector(BROWSER_CLIENT)
                self.assertTrue(self.creds.inspect(native.token,"windows-staff")["active"])
                self.now+=30
                new=SecretValue(b"New-synthetic-web-passphrase")
                browser.change_password(web.token,self.password,new,self.code())
                self.assertEqual(self.creds.inspect(native.token,"windows-staff"),{"active":False})
                with self.assertRaises(DomainError):browser.account(web.token)
                self.now+=30
                with self.assertRaises(DomainError):browser.login("test-alice",self.password,self.code())
                fresh=browser.login("test-alice",new,self.code())
                self.assertEqual(browser.account(fresh.token)["actor_id"],actor)
                browser.logout(fresh.token)
                with self.assertRaises(DomainError):browser.account(fresh.token)

            def test_browser_role_epoch_and_grant_expiry(self):
                from staff_system.operations.roles import RoleChanges
                inv,actor=self.enroll()
                browser=BrowserStaffCredentials(self.store,self.key,clock=lambda:self.now)
                self.now+=30;web=browser.login("test-alice",self.password,self.code())
                a,b=self.admin_tokens;roles=RoleChanges(self.admin)
                preview=roles.preview(a,self.scope,inv.membership_id,"registration-desk")
                request=roles.request(a,self.scope,inv.membership_id,"registration-desk",preview["review"])
                req=request["request_id"];review=roles.review(b,self.scope,req)
                self.assertEqual(roles.approve(b,self.scope,req,review["review"]),"approved")
                review=roles.review(a,self.scope,req)
                self.assertEqual(roles.commit(a,self.scope,req,review["review"]),"updated")
                with self.assertRaises(DomainError):browser.account(web.token)
                self.now+=30
                fresh=browser.login("test-alice",self.password,self.code())
                self.assertEqual(browser.account(fresh.token)["role"],"registration-desk")
                # Isolated fixture: expire all grants while bearer is still
                # within its 1600-second lifetime, without changing the role.
                expiry=self.now+10
                with self.store.transaction() as db:
                    db.execute("UPDATE staff_grants SET expires_at=? WHERE membership_id=? AND revoked=0",(expiry,inv.membership_id))
                self.now=expiry
                self.assertLess(self.now,fresh.expires_at)
                with self.assertRaises(DomainError):browser.account(fresh.token)
                with self.assertRaises(DomainError):browser.login("test-alice",self.password,self.code())

            def test_wrong_vault_and_clock_rollback(self):
                self.enroll();self.now+=30
                wrong=LocalStaffCredentials(self.store,SecretValue(b"Z"*32),clock=lambda:self.now)
                with self.assertRaises(DomainError):wrong.login("test-alice",self.password,self.code(),"windows-staff")
                a=self.login()
                self.now-=30
                self.assertEqual(self.creds.inspect(a.token,"windows-staff"),{"active":False})
                with self.assertRaises(DomainError):self.login()

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return result.wasSuccessful()

if __name__=="__main__":raise SystemExit(0 if run(Path(sys.argv[1]).absolute()) else 1)
