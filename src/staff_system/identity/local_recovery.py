"""Owning invited ordinary Staff TEST password recovery; no MFA replacement.

Current password, a fresh existing authenticator and active exact client
bearer issue one high-entropy code. Reset requires that code AND a later
fresh authenticator. No role/seed changes or ordinary password bypass.
"""
from dataclasses import dataclass,field
from hashlib import sha256
from hmac import compare_digest
from secrets import token_urlsafe
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id
from .local_credentials import (LocalStaffCredentials,AUDIENCES,BROWSER_CLIENT,BROWSER_SCOPE,ROLES,
    MAX_FAILURES,LOCK_SECONDS,_deny,_digest,_handle)
from .local_password import SCHEME,normalized,matches,fresh
from .local_mfa import check

RECOVERY_SECONDS=86400
DOMAIN=b"LFC-STAFF-LOCAL-TEST-RECOVERY-V1\0"


def _client(client):
    if type(client) is not str or client not in (*AUDIENCES,BROWSER_CLIENT):_deny()
    return client


def _code_digest(secret):
    if type(secret) is not SecretValue:_deny()
    try:raw=secret.reveal_text()
    except (ValueError,RuntimeError):_deny()
    _digest(raw)
    return sha256(DOMAIN+raw.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class RecoveryCode:
    code:SecretValue=field(repr=False)
    client:str
    expires_at:int


class LocalStaffRecovery:
    def __init__(self,store,key,*,clock):
        self.core=LocalStaffCredentials(store,key,clock=clock)
        self.store=store

    def _now(self):
        now=self.core._now()
        if now>2**53-1-RECOVERY_SECONDS:_deny()
        return now

    @staticmethod
    def _event(db,actor,client,kind,now):
        db.execute("INSERT INTO staff_local_recovery_events VALUES(?,?,?,?,?)",(new_id(),actor,client,kind,now))

    def issue(self,token,client,current,otp):
        client=_client(client);_digest(token);current=normalized(current);now=self._now();result=None
        core=self.core
        with self.store.transaction() as db:
            if core._budget(db,now):
                live=core._live(db,token,client,now)
                if live is not None and (client!=BROWSER_CLIENT or live[4]==BROWSER_SCOPE):
                    actor=live[0]
                    handle=db.execute("SELECT handle FROM staff_local_credentials WHERE actor_id=?",(actor,)).fetchone()
                    if handle is not None:
                        authenticated=core._authenticate(db,handle[0],current,otp,now)
                        if authenticated is not None and authenticated[0]==actor:
                            code=SecretValue(token_urlsafe(32).encode("ascii"));expires=now+RECOVERY_SECONDS
                            db.execute("""INSERT INTO staff_local_recovery_codes VALUES(?,?,?,?,?,0)
                                ON CONFLICT(actor_id) DO UPDATE SET client=excluded.client,digest=excluded.digest,
                                issued_at=excluded.issued_at,expires_at=excluded.expires_at,consumed=0""",
                                (actor,client,_code_digest(code),now,expires))
                            self._event(db,actor,client,"issued",now)
                            result=RecoveryCode(code,client,expires)
        if result is None:_deny()
        return result

    def recover(self,handle,client,code,new,otp):
        handle=_handle(handle);client=_client(client);hashed=_code_digest(code);new=normalized(new)
        now=self._now();core=self.core;done=False
        with self.store.transaction() as db:
            if core._budget(db,now):
                row=core._row(db,handle)
                saved=None if row is None else db.execute(
                    "SELECT client,digest,issued_at,expires_at,consumed FROM staff_local_recovery_codes WHERE actor_id=?",
                    (row[0],)).fetchone()
                match=compare_digest(saved[1] if saved is not None else "0"*64,hashed)
                if row is not None and saved is not None and match:
                    actor,invite,scheme,salt,verifier,cipher,failures,locked,last_step,last_clock,active,role,state=row
                    if (scheme==SCHEME and active and state=="active" and role in ROLES
                            and saved[0]==client and saved[2]<=now<saved[3] and saved[4]==0
                            and now>=last_clock and now>=locked
                            and not db.execute("SELECT 1 FROM staff_role_change_events WHERE membership_id=? AND timestamp>=?",
                                               (invite,saved[2])).fetchone()
                            and not db.execute("SELECT 1 FROM staff_local_password_events WHERE actor_id=? AND timestamp>=?",
                                               (actor,saved[2])).fetchone()
                            and core._scopes(db,invite,role,now)):
                        # Same independent wrapped seed and durable replay
                        # clock; a recovery code alone cannot reset MFA.
                        step=check(core.vault.open(cipher,actor,invite),otp,now,last_step)
                        if step is None:
                            failures=(0 if locked else failures)+1
                            db.execute("UPDATE staff_local_credentials SET failures=?,locked_until=?,last_clock=? WHERE actor_id=?",
                                       (failures,now+LOCK_SECONDS if failures>=MAX_FAILURES else 0,now,actor))
                        elif not matches(new,salt,verifier):
                            if db.execute("UPDATE staff_local_recovery_codes SET consumed=1 WHERE actor_id=? AND digest=? AND consumed=0",
                                          (actor,hashed)).rowcount!=1:_deny()
                            salt,verifier=fresh(new)
                            db.execute("""UPDATE staff_local_credentials SET salt=?,verifier=?,failures=0,locked_until=0,
                                last_step=?,last_clock=? WHERE actor_id=?""",(salt,verifier,step,now,actor))
                            db.execute("UPDATE staff_local_access SET revoked=1 WHERE actor_id=?",(actor,))
                            db.execute("INSERT INTO staff_local_password_events VALUES(?,?,?,?)",(new_id(),actor,now,"password-changed"))
                            self._event(db,actor,client,"recovered",now);done=True
        if not done:_deny()
