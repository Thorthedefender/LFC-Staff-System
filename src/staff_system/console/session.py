"""Own verified staff membership context; clients cannot grant permissions."""
from ..domain import DomainError
from lfc_foundation.permissions.vocabulary import VOCABULARY


def session_context(authority,token,scope):
    p=authority.authenticate(token);now=authority.now()
    row=authority.store.connection.execute(
        "SELECT m.id,m.role,e.name,e.state FROM staff_memberships m JOIN editions e ON e.id=m.edition_id AND e.org_id=m.org_id "
        "WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=? AND m.state='active'",
        (p.actor_id,scope.org_id,scope.edition_id)).fetchone()
    if not row:raise DomainError("STAFF_SESSION_DENIED")
    grants=authority.directory.grants(p,scope)
    current=[g for g in grants if not g.revoked and g.expires_at>now and g.action in p.scopes]
    deny={g.action for g in current if g.effect=="deny"}
    # Navigation hints only, provider policies always independently recheck actual requested action.
    allowed=sorted({g.action for g in current if g.effect=="allow" and g.action not in deny and g.action in VOCABULARY})
    if not allowed:raise DomainError("STAFF_SESSION_DENIED")
    return {"actor_id":p.actor_id,"org_id":scope.org_id,"event_id":scope.edition_id,"event_label":row[2],"event_state":row[3],
            "role":row[1],"scope_hints":allowed,"issued_at_epoch":p.issued_at,"expires_at_epoch":min(p.expires_at,min(g.expires_at for g in current if g.action in allowed)),
            "staff_mfa":p.staff_assured}
