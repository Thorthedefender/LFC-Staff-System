"""Backend authority checks fresh verified access and persisted provider-local grants."""
from datetime import datetime, timezone
from time import time
from lfc_foundation.identity import IdentityError, IdentityValidator, TrustPolicy
from lfc_foundation.permissions import ProviderPolicy, RequestScope, Resource
from lfc_foundation.diagnostic import AuditRecord, SqliteAudit
from lfc_foundation.values import new_id, format_timestamp
from ..domain import DomainError, EventScope
from .directory import StaffDirectory

PROVIDER = "LFC-Staff-System"
GRANT = "staff.membership.grant"
REVOKE = "staff.membership.revoke"
PUBLISH = "staff.event.publish"


class StaffAuthority:
    def __init__(self, store, trust: TrustPolicy, introspector, *, clock=time):
        if store.config.profile != "test" or type(trust) is not TrustPolicy or trust.realm != "staff":
            raise DomainError("TEST_AUTHORITY_REQUIRED")
        self.store, self.trust, self.introspector, self.clock = store, trust, introspector, clock
        self.directory = StaffDirectory(store)
        self.validator = IdentityValidator(trust, introspector, self.directory, clock=clock)
        self.policy = ProviderPolicy(PROVIDER, trust.audience, {"staff": trust.issuer})

    def authenticate(self, token):
        try:
            return self.validator.authenticate(token)
        except IdentityError as exc:
            raise DomainError("STAFF_AUTHENTICATION_DENIED") from exc

    def now(self):
        return int(self.clock())

    def decision(self, principal, scope: EventScope, action, resource_id, kind, approval=None):
        resource = Resource(PROVIDER, kind, scope.org_id, scope.edition_id, resource_id)
        return self.policy.evaluate(action, RequestScope(scope.org_id, scope.edition_id), resource,
                                    principal, self.directory.grants(principal, scope),
                                    now=self.now(), approval=approval)

    def require(self, principal, scope, action, resource, kind, *, approval=None, pending=False):
        decision = self.decision(principal, scope, action, resource, kind, approval)
        if pending and decision.code == "APPROVAL_REQUIRED":
            return decision
        if approval is not None and decision.require_approval_consume:
            return decision
        if decision.allowed:
            return decision
        raise DomainError("STAFF_PERMISSION_DENIED")

    def audit(self, db, principal, scope, action, resource, *, approval_id=None):
        stamp = datetime.fromtimestamp(self.now(), tz=timezone.utc)
        rec = AuditRecord(new_id(), PROVIDER, action, principal.actor_id, scope.org_id,
                          scope.edition_id, resource, new_id(), format_timestamp(stamp),
                          "committed", "DOMAIN_COMMITTED", approval_id=approval_id)
        SqliteAudit(db, PROVIDER).append(rec)

    def authorize(self, token, scope, action, resource_id, kind):
        principal = self.authenticate(token)
        return self.decision(principal, scope, action, resource_id, kind).allowed

    def publish_edition(self, token, scope: EventScope, revision: int):
        principal = self.authenticate(token)
        if type(revision) is not int or revision < 0:
            raise DomainError("INVALID_REVISION")
        self.require(principal, scope, PUBLISH, scope.edition_id, "event")
        with self.store.transaction() as db:
            # Re-evaluate persisted grants inside owning transaction.
            self.require(principal, scope, PUBLISH, scope.edition_id, "event")
            result = db.execute("UPDATE editions SET state='published',revision=revision+1 WHERE org_id=? AND id=? AND revision=? AND state='draft'",
                                (scope.org_id, scope.edition_id, revision))
            if result.rowcount != 1:
                return "revision-or-state-conflict"
            self.audit(db, principal, scope, PUBLISH, scope.edition_id)
            return "published"

    def offboard(self, token, scope: EventScope, membership_id, *, review=None):
        principal = self.authenticate(token)
        self.require(principal, scope, REVOKE, membership_id, "membership")
        with self.store.transaction() as db:
            self.require(principal, scope, REVOKE, membership_id, "membership")
            if review is not None:
                self.require(principal,scope,"staff.membership.read",membership_id,"membership")
                from .hr_reviews import offboard_snapshot,compare_review
                item=offboard_snapshot(db,principal,scope,membership_id,self.now())
                if item is None or not item["can_offboard"]:return "denied"
                if not compare_review(review,item["review"]):return "conflict"
            row = db.execute("SELECT actor_id,state FROM staff_memberships WHERE id=? AND org_id=? AND edition_id=?",
                             (membership_id, scope.org_id, scope.edition_id)).fetchone()
            if row is None or row[1] != "active" or row[0] == principal.actor_id:
                return "denied"
            db.execute("UPDATE staff_memberships SET state='offboarded' WHERE id=?", (membership_id,))
            db.execute("UPDATE staff_grants SET revoked=1 WHERE membership_id=?", (membership_id,))
            active = db.execute("SELECT 1 FROM staff_memberships WHERE actor_id=? AND state='active'", (row[0],)).fetchone()
            if not active:
                db.execute("UPDATE staff_identities SET active=0 WHERE actor_id=?", (row[0],))
            self.audit(db, principal, scope, REVOKE, membership_id)
            return "offboarded"
