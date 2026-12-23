"""Two-person scoped invitation provisioning and one-time MFA-verified acceptance."""
from dataclasses import dataclass, field
from hashlib import sha256
import secrets
from lfc_foundation.identity import IdentityValidator, IdentityError, SubjectBinding
from lfc_foundation.permissions import Approval
from lfc_foundation.values import new_id, parse_id
from ..domain import DomainError, EventScope
from ..domain.model import label
from .hr_reviews import invitation_snapshot,compare_review
from .authority import GRANT
from .directory import INVITABLE, insert_grants


@dataclass(frozen=True)
class Invitation:
    membership_id: str
    secret: str = field(repr=False)


class PendingDirectory:
    """Accept path only: temporary exact invited identity binding, never general access."""
    def __init__(self, issuer, subject, actor):
        self.issuer, self.subject, self.actor = issuer, subject, actor

    def resolve(self, issuer, subject):
        if (issuer, subject) == (self.issuer, self.subject):
            return SubjectBinding(self.actor, "staff", True)
        return None


def digest(secret):
    if type(secret) is not str or not secret.isascii() or len(secret) != 43:
        raise DomainError("INVITATION_DENIED")
    return sha256(secret.encode("ascii")).hexdigest()


class Invitations:
    def __init__(self, authority):
        self.authority = authority
        self.store = authority.store

    def _event(self, db, kind, actor, scope, request_id):
        db.execute("INSERT INTO staff_identity_events VALUES(?,?,?,?,?,?,?)",
                   (new_id(), kind, actor, scope.org_id, scope.edition_id, request_id, self.authority.now()))

    def request(self, token, scope: EventScope, subject, role, expires, *, display_name=None):
        principal = self.authority.authenticate(token)
        parse_id(subject)
        if display_name is not None:label(display_name)
        now = self.authority.now()
        if role not in INVITABLE or type(expires) is not int or not now < expires <= now + 86400:
            raise DomainError("INVALID_INVITATION")
        request_id, actor_id = new_id(), new_id()
        self.authority.require(principal, scope, GRANT, request_id, "membership", pending=True)
        with self.store.transaction() as db:
            self.authority.require(principal, scope, GRANT, request_id, "membership", pending=True)
            if display_name is not None:
                self.authority.require(principal,scope,"staff.membership.read",request_id,"membership")
                state=db.execute("SELECT state FROM editions WHERE org_id=? AND id=?",(scope.org_id,scope.edition_id)).fetchone()
                if state is None or state[0] not in ("draft","published"):return "denied"
            if db.execute("SELECT 1 FROM staff_identities WHERE issuer=? AND subject=?", (self.authority.trust.issuer, subject)).fetchone():
                return "subject-already-bound"
            if db.execute("SELECT 1 FROM staff_invites WHERE subject=? AND org_id=? AND edition_id=? AND state IN ('pending','approved','issued') AND expires_at>?",
                          (subject,scope.org_id,scope.edition_id,self.authority.now())).fetchone():
                return "conflict"
            db.execute("INSERT INTO staff_invites(id,org_id,edition_id,requester_id,subject,actor_id,role,expires_at,state) VALUES(?,?,?,?,?,?,?,?,?)",
                       (request_id, scope.org_id, scope.edition_id, principal.actor_id, subject, actor_id, role, expires, "pending"))
            if display_name is not None:db.execute("INSERT INTO staff_invite_labels VALUES(?,?)",(request_id,display_name))
            self._event(db, "requested", principal.actor_id, scope, request_id)
        return request_id

    def approve(self, token, scope: EventScope, request_id, *, review=None):
        principal = self.authority.authenticate(token)
        self.authority.require(principal, scope, GRANT, request_id, "membership", pending=True)
        with self.store.transaction() as db:
            self.authority.require(principal, scope, GRANT, request_id, "membership", pending=True)
            if review is not None:
                self.authority.require(principal,scope,"staff.membership.read",request_id,"membership")
                item=invitation_snapshot(db,principal,scope,request_id,self.authority.now())
                if item is None or not item["can_approve"]:return "denied"
                if not compare_review(review,item["review"]):return "conflict"
            row = db.execute("SELECT requester_id,expires_at,state FROM staff_invites WHERE id=? AND org_id=? AND edition_id=?",
                             (request_id, scope.org_id, scope.edition_id)).fetchone()
            if row is None or row[0] == principal.actor_id or row[1] <= self.authority.now() or row[2] != "pending":
                return "denied"
            db.execute("UPDATE staff_invites SET state='approved',approver_id=?,approval_id=? WHERE id=?",
                       (principal.actor_id, new_id(), request_id))
            self._event(db, "approved", principal.actor_id, scope, request_id)
            return "approved"

    def issue(self, token, scope: EventScope, request_id, *, review=None):
        principal = self.authority.authenticate(token)
        self.authority.require(principal, scope, GRANT, request_id, "membership", pending=True)
        with self.store.transaction() as db:
            if review is not None:
                self.authority.require(principal,scope,"staff.membership.read",request_id,"membership")
                item=invitation_snapshot(db,principal,scope,request_id,self.authority.now())
                if item is None or not item["can_issue"]:return "denied"
                if not compare_review(review,item["review"]):return "conflict"
            row = db.execute("SELECT requester_id,approver_id,approval_id,subject,actor_id,role,expires_at,state "
                             "FROM staff_invites WHERE id=? AND org_id=? AND edition_id=?",
                             (request_id, scope.org_id, scope.edition_id)).fetchone()
            if row is None or row[7] != "approved" or row[6] <= self.authority.now() or row[0] != principal.actor_id:
                return None
            requester, approver, approval_id, subject, actor, role, expires, _ = row
            # An approver offboarded before consumption cannot authorize the grant.
            still_approved = db.execute("SELECT 1 FROM staff_memberships m JOIN staff_grants g ON g.membership_id=m.id JOIN staff_identities i ON i.actor_id=m.actor_id WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1 AND g.action=? AND g.effect='allow' AND g.revoked=0 AND g.expires_at>?",
                                        (approver, scope.org_id, scope.edition_id, GRANT, self.authority.now())).fetchone()
            deny = db.execute("SELECT 1 FROM staff_memberships m JOIN staff_grants g ON g.membership_id=m.id WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=? AND m.state='active' AND g.action=? AND g.effect='deny' AND g.revoked=0 AND g.expires_at>?", (approver, scope.org_id, scope.edition_id, GRANT, self.authority.now())).fetchone()
            if not still_approved or deny:
                return None
            proof = Approval(approval_id, requester, approver, scope.org_id, scope.edition_id,
                             request_id, GRANT, expires, "approved")
            self.authority.require(principal, scope, GRANT, request_id, "membership", approval=proof)
            if db.execute("SELECT 1 FROM staff_identities WHERE issuer=? AND subject=?", (self.authority.trust.issuer, subject)).fetchone():
                return None
            secret = secrets.token_urlsafe(32)
            db.execute("INSERT INTO staff_identities VALUES(?,?,?,0)", (actor, self.authority.trust.issuer, subject))
            db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",
                       (request_id, actor, scope.org_id, scope.edition_id, role, "pending"))
            named=db.execute("SELECT display_name FROM staff_invite_labels WHERE invite_id=?",(request_id,)).fetchone()
            if named:db.execute("INSERT INTO staff_personnel_labels VALUES(?,?,?,?,1)",(request_id,scope.org_id,scope.edition_id,named[0]))
            # Role grants remain ineffective until membership is active.
            insert_grants(db, request_id, INVITABLE[role], expires + 86400)
            db.execute("UPDATE staff_invites SET state='issued',secret_hash=? WHERE id=? AND state='approved'",
                       (digest(secret), request_id))
            self.authority.audit(db, principal, scope, GRANT, request_id, approval_id=approval_id)
            self._event(db, "issued", principal.actor_id, scope, request_id)
            return Invitation(request_id, secret)

    def accept(self, secret, access_token):
        hashed = digest(secret)
        row = self.store.connection.execute("SELECT id,org_id,edition_id,subject,actor_id,expires_at,state FROM staff_invites WHERE secret_hash=?",
                                            (hashed,)).fetchone()
        if row is None or row[6] != "issued" or row[5] <= self.authority.now():
            raise DomainError("INVITATION_DENIED")
        request_id, org, event, subject, actor, _, _ = row
        scope = EventScope(org, event)
        directory = PendingDirectory(self.authority.trust.issuer, subject, actor)
        validator = IdentityValidator(self.authority.trust, self.authority.introspector, directory, clock=self.authority.clock)
        try:
            principal = validator.authenticate(access_token)
        except IdentityError as exc:
            raise DomainError("INVITATION_DENIED") from exc
        if principal.actor_id != actor or not principal.staff_assured:
            raise DomainError("INVITATION_DENIED")
        with self.store.transaction() as db:
            return _activate_issued(db,hashed,request_id,actor,scope,self.authority.now())


def _activate_issued(db,hashed,request_id,actor,scope,now):
    """Shared atomic owning transition; callers must already verify exact MFA and invitation."""
    updated = db.execute("UPDATE staff_invites SET state='accepted',secret_hash=NULL WHERE id=? AND actor_id=? AND org_id=? AND edition_id=? AND state='issued' AND secret_hash=? AND expires_at>?",
                         (request_id,actor,scope.org_id,scope.edition_id,hashed,now))
    if updated.rowcount != 1:
        return "denied"
    identity = db.execute("UPDATE staff_identities SET active=1 WHERE actor_id=? AND active=0", (actor,))
    membership = db.execute("UPDATE staff_memberships SET state='active' WHERE id=? AND state='pending'", (request_id,))
    if identity.rowcount != 1 or membership.rowcount != 1:
        raise DomainError("INVITATION_STATE_CONFLICT")
    db.execute("INSERT INTO staff_identity_events VALUES(?,?,?,?,?,?,?)",
               (new_id(),"accepted",actor,scope.org_id,scope.edition_id,request_id,now))
    return "accepted"
