"""Persisted issuer/subject bindings and event-scoped role/action grants."""
from lfc_foundation.identity import SubjectBinding, TrustPolicy
from lfc_foundation.permissions import Grant
from lfc_foundation.permissions.vocabulary import ROLE_TEMPLATES, VOCABULARY
from lfc_foundation.values import new_id, parse_id
from ..domain import EventScope, DomainError, verify_schema

ADMIN_ACTIONS = ("staff.membership.read", "staff.membership.grant", "staff.membership.revoke", "staff.event.publish", "staff.shift.read", "staff.shift.manage", "staff.program.manage", "staff.vendor.manage", "staff.inventory.manage", "reg.attendee.lookup", "reg.registration.manage", "reg.badge.checkin", "reg.badge.reprint", "reg.finance.read", "reg.refund.request", "reg.refund.execute", "reg.export.private")
INVITABLE = {name: tuple(actions) for name, actions in ROLE_TEMPLATES.items()}
# Explicit initial volunteer role for approved scoped invitations; no administrative authority.
INVITABLE["volunteer"] = ("staff.shift.read",)


class StaffDirectory:
    def __init__(self, store):
        if not verify_schema(store):
            raise DomainError("SCHEMA_NOT_READY")
        self.store = store

    def resolve(self, issuer, subject):
        row = self.store.connection.execute("SELECT actor_id,active FROM staff_identities WHERE issuer=? AND subject=?",
                                            (issuer, subject)).fetchone()
        return SubjectBinding(row[0], "staff", bool(row[1])) if row else None

    def grants(self, principal, scope):
        if type(scope) is not EventScope:
            raise DomainError("INVALID_SCOPE")
        rows = self.store.connection.execute(
            "SELECT g.action,g.effect,g.expires_at,g.revoked FROM staff_grants g JOIN staff_memberships m ON m.id=g.membership_id "
            "JOIN staff_identities i ON i.actor_id=m.actor_id WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1 "
            "AND NOT EXISTS (SELECT 1 FROM staff_role_change_events r WHERE r.membership_id=m.id AND r.timestamp>=?)",
            (principal.actor_id, scope.org_id, scope.edition_id, principal.issued_at)).fetchall()
        return tuple(Grant(principal.actor_id, "staff", scope.org_id, scope.edition_id, action, effect, expires, revoked=bool(revoked))
                     for action, effect, expires, revoked in rows)


def insert_grants(db, membership, actions, expires):
    db.executemany("INSERT INTO staff_grants VALUES(?,?,?,?,0)",
                   ((membership, action, "allow", expires) for action in actions))


def seed_test_operator(store, policy: TrustPolicy, scope: EventScope, subject: str, actor: str, expires: int):
    """Explicit isolated fixture bootstrap. Never exposed by service/HTTP or an invitation."""
    if not verify_schema(store) or policy.realm != "staff" or store.config.profile != "test":
        raise DomainError("TEST_BOOTSTRAP_REQUIRED")
    parse_id(subject); parse_id(actor)
    if type(expires) is not int or expires <= 0:
        raise DomainError("INVALID_EXPIRY")
    membership = new_id()
    with store.transaction() as db:
        db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)", (actor, policy.issuer, subject))
        db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",
                   (membership, actor, scope.org_id, scope.edition_id, "fixture-admin", "active"))
        insert_grants(db, membership, ADMIN_ACTIONS, expires)
    return membership
