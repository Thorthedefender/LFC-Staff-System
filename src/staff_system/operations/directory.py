"""Provider-authorized directory projection, no issuer/subject or credentials."""
from ..domain import DomainError


class Directory:
    def __init__(self, authority):
        self.authority = authority

    def list_members(self, token, scope):
        principal = self.authority.authenticate(token)
        rows = self.authority.store.connection.execute(
            "SELECT id,actor_id,role,state FROM staff_memberships WHERE org_id=? AND edition_id=? ORDER BY id",
            (scope.org_id, scope.edition_id)).fetchall()
        result = []
        for membership, actor, role, state in rows:
            decision = self.authority.decision(principal, scope, "staff.membership.read", membership, "membership")
            if decision.allowed:
                result.append({"membership_id": membership, "actor_id": actor, "role": role, "state": state})
        if not result:
            raise DomainError("STAFF_PERMISSION_DENIED")
        return result
