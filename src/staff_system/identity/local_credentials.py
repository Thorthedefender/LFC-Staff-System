"""Owning Staff synthetic credentials, strictly invited and independently MFA-bound.

No self-registration, public endpoint, external credential import, arbitrary
scope selection or production identity authority. Recovery is a separate optional
TEST-only provider that retains the existing authenticator.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from secrets import token_urlsafe
from time import time
import re

from lfc_foundation.identity import TrustPolicy
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id
from ..domain import DomainError,EventScope,verify_schema
from .directory import INVITABLE
from .invitations import digest as invitation_digest,_activate_issued
from .local_password import SCHEME,DUMMY_SALT,normalized,fresh,matches
from .local_mfa import SeedVault,check

ISSUER="https://staff-local-account.synthetic.invalid"
ACR="urn:lfc:test:staff-password-totp"
AUDIENCES={"windows-staff":"lfc-staff-api","android-staff":"lfc-staff-android-api"}
# A distinct account-only browser proof is never admitted by the native
# endpoint or the native Staff authority introspector.
BROWSER_CLIENT="website-staff"
BROWSER_AUDIENCE="lfc-staff-website-local-api"
BROWSER_SCOPE="staff.account.self"
# Initial reviewed ordinary roles only; privileged invitations remain federated.
ROLES=frozenset(("volunteer","registration-desk","badge-operator"))
ACCESS_SECONDS=1600
MAX_ACCOUNTS=128
MAX_ACTIVE=8
MAX_FAILURES=5
LOCK_SECONDS=120
_HANDLE=re.compile(r"test-[a-z0-9][a-z0-9._-]{2,31}")
_TOKEN=re.compile(r"[A-Za-z0-9_-]{43}")

def _deny():
    raise DomainError("LOCAL_CREDENTIAL_DENIED")

def _handle(value):
    if type(value) is not str or not value.isascii() or not _HANDLE.fullmatch(value.lower()):_deny()
    return value.lower()

def _client(value):
    if type(value) is not str or value not in AUDIENCES:_deny()
    return value

def _digest(token):
    if type(token) is not str or not _TOKEN.fullmatch(token):_deny()
    return sha256(token.encode("ascii")).hexdigest()

@dataclass(frozen=True)
class LocalStaffAccess:
    token:str=field(repr=False)
    client:str
    expires_at:int

class LocalStaffIntrospector:
    def __init__(self,credentials,client):
        self.credentials,self.client=credentials,_client(client)
    def inspect(self,token):
        return self.credentials.inspect(token,self.client)

class LocalStaffCredentials:
    def __init__(self,store,key,*,clock=time):
        if store.config.profile!="test" or not verify_schema(store):
            raise DomainError("STAFF_TEST_STORE_REQUIRED")
        self.store,self.clock,self.vault=store,clock,SeedVault(key)

    def _now(self):
        try:now=int(self.clock())
        except (ValueError,TypeError,OverflowError):raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE") from None
        if not 0<=now<=2**53-1-ACCESS_SECONDS:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        return now

    def trust(self,client):
        return TrustPolicy(ISSUER,AUDIENCES[_client(client)],"staff",staff_acr=ACR,max_access_seconds=ACCESS_SECONDS)

    def introspector(self,client):
        return LocalStaffIntrospector(self,client)

    @staticmethod
    def _event(db,actor,kind,now):
        db.execute("INSERT INTO staff_local_events VALUES(?,?,?,?)",(new_id(),actor,kind,now))

    @staticmethod
    def _budget(db,now):
        row=db.execute("SELECT started_at,attempts FROM staff_local_budget WHERE id=1").fetchone()
        if row is None:
            db.execute("INSERT INTO staff_local_budget VALUES(1,?,1)",(now,));return True
        start,count=row
        if now<start:return False
        if now-start>=60:
            db.execute("UPDATE staff_local_budget SET started_at=?,attempts=1 WHERE id=1",(now,));return True
        if count>=20:return False
        db.execute("UPDATE staff_local_budget SET attempts=attempts+1 WHERE id=1");return True

    @staticmethod
    def _issued(db,hashed,now):
        return db.execute("""SELECT v.id,v.actor_id,v.org_id,v.edition_id,v.role
            FROM staff_invites v JOIN staff_identities i ON i.actor_id=v.actor_id
            JOIN staff_memberships m ON m.id=v.id AND m.actor_id=v.actor_id
            AND m.org_id=v.org_id AND m.edition_id=v.edition_id AND m.role=v.role
            WHERE v.secret_hash=? AND v.state='issued' AND v.expires_at>?
            AND v.requester_id<>v.approver_id AND v.approval_id IS NOT NULL
            AND i.issuer=? AND i.subject=v.subject AND i.active=0 AND m.state='pending'
            AND EXISTS (SELECT 1 FROM staff_grants g WHERE g.membership_id=m.id
                AND g.effect='allow' AND g.revoked=0 AND g.expires_at>?)""",
            (hashed,now,ISSUER,now)).fetchone()

    def enroll(self,invitation,handle,password,seed,code):
        """Explicit private TEST enrollment with a separately supplied synthetic MFA seed."""
        hashed=invitation_digest(invitation);handle=_handle(handle);password=normalized(password)
        if type(seed) is not SecretValue or len(seed.reveal_bytes())!=32:_deny()
        now=self._now();actor=None
        with self.store.transaction() as db:
            if self._budget(db,now):
                # Derive even for unknown/duplicate invitation to avoid a cheap enumeration path.
                salt,verifier=fresh(password);step=check(seed.reveal_bytes(),code,now,-1)
                row=self._issued(db,hashed,now)
                count=db.execute("SELECT count(*) FROM staff_local_credentials").fetchone()[0]
                if (row is not None and row[4] in ROLES and step is not None and count<MAX_ACCOUNTS
                        and db.execute("SELECT 1 FROM staff_local_credentials WHERE handle=? OR actor_id=?",(handle,row[1])).fetchone() is None):
                    invite,actor,org,event,_=row
                    cipher=self.vault.seal(seed,actor,invite)
                    db.execute("INSERT INTO staff_local_credentials VALUES(?,?,?,?,?,?,?,0,0,?,?)",
                               (actor,invite,handle,SCHEME,salt,verifier,cipher,step,now))
                    if _activate_issued(db,hashed,invite,actor,EventScope(org,event),now)!="accepted":
                        raise DomainError("INVITATION_STATE_CONFLICT")
                    self._event(db,actor,"enrolled",now)
        if actor is None:_deny()
        return actor

    @staticmethod
    def _row(db,handle):
        return db.execute("""SELECT c.actor_id,c.invite_id,c.scheme,c.salt,c.verifier,c.mfa_cipher,
            c.failures,c.locked_until,c.last_step,c.last_clock,i.active,m.role,m.state
            FROM staff_local_credentials c JOIN staff_identities i ON i.actor_id=c.actor_id
            JOIN staff_memberships m ON m.id=c.invite_id AND m.actor_id=i.actor_id
            WHERE c.handle=? AND i.issuer=?""",(handle,ISSUER)).fetchone()

    @staticmethod
    def _scopes(db,invite,role,now):
        if role not in ROLES:return ""
        allowed=set(INVITABLE[role])
        grants=db.execute("SELECT action,effect FROM staff_grants WHERE membership_id=? AND revoked=0 AND expires_at>?",(invite,now)).fetchall()
        return " ".join(sorted((allowed & {a for a,e in grants if e=="allow"})-{a for a,e in grants if e=="deny"}))

    def _authenticate(self,db,handle,password,code,now):
        row=self._row(db,handle)
        if row is None:
            matches(password,DUMMY_SALT,b"\0"*32);return None
        actor,invite,scheme,salt,verifier,cipher,failures,locked,last_step,last_clock,active,role,state=row
        if scheme!=SCHEME:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        password_ok=matches(password,salt,verifier)
        try:otp_step=check(self.vault.open(cipher,actor,invite),code,now,last_step)
        except DomainError:return None
        if not active or state!="active" or role not in ROLES or now<last_clock or now<locked:return None
        if not password_ok or otp_step is None:
            failures=(0 if locked else failures)+1
            db.execute("UPDATE staff_local_credentials SET failures=?,locked_until=?,last_clock=? WHERE actor_id=?",
                       (failures,now+LOCK_SECONDS if failures>=MAX_FAILURES else 0,now,actor))
            return None
        if db.execute("SELECT 1 FROM staff_role_change_events WHERE membership_id=? AND timestamp>=?",(invite,now)).fetchone():return None
        scopes=self._scopes(db,invite,role,now)
        if not scopes:return None
        db.execute("UPDATE staff_local_credentials SET failures=0,locked_until=0,last_step=?,last_clock=? WHERE actor_id=?",
                   (otp_step,now,actor))
        return actor,scopes

    def login(self,handle,password,code,client):
        return self._login(handle,password,code,_client(client))

    def _login(self,handle,password,code,client):
        if client not in (*AUDIENCES,BROWSER_CLIENT):_deny()
        handle=_handle(handle);password=normalized(password);now=self._now();access=None
        with self.store.transaction() as db:
            if self._budget(db,now):
                result=self._authenticate(db,handle,password,code,now)
                if result is not None:
                    actor,scopes=result
                    db.execute("DELETE FROM staff_local_access WHERE expires_at<=?",(now,))
                    count=db.execute("SELECT count(*) FROM staff_local_access WHERE actor_id=? AND revoked=0 AND expires_at>?",(actor,now)).fetchone()[0]
                    if count<MAX_ACTIVE:
                        token=token_urlsafe(32);expires=now+ACCESS_SECONDS
                        # Browser access is intentionally only a self-account
                        # proof, not a Staff operations, HR or Reg proof.
                        if client==BROWSER_CLIENT:scopes=BROWSER_SCOPE
                        db.execute("INSERT INTO staff_local_access VALUES(?,?,?,?,?,?,0)",(_digest(token),actor,client,now,expires,scopes))
                        self._event(db,actor,"login",now);access=LocalStaffAccess(token,client,expires)
        if access is None:_deny()
        return access

    def _live(self,db,token,client,now):
        row=db.execute("""SELECT p.actor_id,i.subject,p.issued_at,p.expires_at,p.scopes,c.invite_id,c.mfa_cipher
            FROM staff_local_access p JOIN staff_local_credentials c ON c.actor_id=p.actor_id
            JOIN staff_identities i ON i.actor_id=p.actor_id
            JOIN staff_memberships m ON m.id=c.invite_id AND m.actor_id=i.actor_id
            WHERE p.digest=? AND p.client=? AND p.revoked=0 AND p.issued_at<=? AND p.expires_at>?
            AND i.issuer=? AND i.active=1 AND m.state='active' AND c.last_clock<=?
            AND NOT EXISTS (SELECT 1 FROM staff_role_change_events r WHERE r.membership_id=m.id AND r.timestamp>=p.issued_at)""",
            (_digest(token),client,now,now,ISSUER,now)).fetchone()
        if row is None:return None
        try:self.vault.open(row[6],row[0],row[5])
        except DomainError:return None
        return row[:5]

    def inspect(self,token,client):
        try:
            client=_client(client)
            row=self._live(self.store.connection,token,client,self._now())
        except DomainError:return {"active":False}
        if row is None:return {"active":False}
        _,subject,issued,expires,scopes=row
        return {"active":True,"iss":ISSUER,"aud":AUDIENCES[client],"sub":subject,"token_type":"Bearer",
                "iat":issued,"exp":expires,"auth_time":issued,"acr":ACR,"scope":scopes}

    def account(self,token,client):
        client=_client(client)
        row=self._live(self.store.connection,token,client,self._now())
        if row is None:_deny()
        actor,_,_,expires,_=row
        handle=self.store.connection.execute("SELECT handle FROM staff_local_credentials WHERE actor_id=?",(actor,)).fetchone()
        if handle is None:_deny()
        return {"actor_id":actor,"handle":handle[0],"client":client,"expires_at":expires}

    def logout(self,token,client):
        return self._logout(token,_client(client))

    def _logout(self,token,client):
        if client not in (*AUDIENCES,BROWSER_CLIENT):_deny()
        now=self._now();hashed=_digest(token);logged_out=False
        with self.store.transaction() as db:
            row=self._live(db,token,client,now)
            if row is not None and (client!=BROWSER_CLIENT or row[4]==BROWSER_SCOPE):
                db.execute("UPDATE staff_local_access SET revoked=1 WHERE digest=?",(hashed,))
                self._event(db,row[0],"logout",now);logged_out=True
        if not logged_out:_deny()

    def change_password(self,token,client,current,new,code):
        return self._change_password(token,_client(client),current,new,code)

    def _change_password(self,token,client,current,new,code):
        if client not in (*AUDIENCES,BROWSER_CLIENT):_deny()
        _digest(token);now=self._now()
        current=normalized(current);new=normalized(new)
        if current==new:_deny()
        changed=False
        with self.store.transaction() as db:
            if self._budget(db,now):
                row=self._live(db,token,client,now)
                if row is not None and (client!=BROWSER_CLIENT or row[4]==BROWSER_SCOPE):
                    actor=row[0]
                    handle=db.execute("SELECT handle FROM staff_local_credentials WHERE actor_id=?",(actor,)).fetchone()
                    if handle is not None:
                        proof=self._authenticate(db,handle[0],current,code,now)
                        if proof is not None and proof[0]==actor:
                            salt,verifier=fresh(new)
                            db.execute("UPDATE staff_local_credentials SET salt=?,verifier=? WHERE actor_id=?",(salt,verifier,actor))
                            db.execute("UPDATE staff_local_access SET revoked=1 WHERE actor_id=?",(actor,))
                            db.execute("UPDATE staff_local_recovery_codes SET consumed=1 WHERE actor_id=?",(actor,))
                            db.execute("INSERT INTO staff_local_password_events VALUES(?,?,?,?)",(new_id(),actor,now,"password-changed"))
                            changed=True
        if not changed:_deny()
