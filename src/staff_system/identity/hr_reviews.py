"""Actor-bound exact HR identity snapshots; private fields never leave the provider."""
from hashlib import sha256
from hmac import compare_digest
from lfc_foundation.values import encode_canonical
from ..domain import DomainError

GRANT="staff.membership.grant"
REVOKE="staff.membership.revoke"


def _digest(principal,scope,kind,data):
    return sha256(encode_canonical([kind,principal.actor_id,scope.org_id,scope.edition_id,data])).hexdigest()


def compare_review(review,expected):
    if type(review) is not str or len(review)!=64 or any(c not in "0123456789abcdef" for c in review):
        raise DomainError("INVALID_REVIEW")
    return compare_digest(review,expected)


def _member_state(db,scope,actor):
    if actor is None:return None
    row=db.execute(
        "SELECT m.id,m.state,m.role,i.active,l.display_name,l.revision FROM staff_memberships m "
        "JOIN staff_identities i ON i.actor_id=m.actor_id LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id "
        "WHERE m.actor_id=? AND m.org_id=? AND m.edition_id=?",
        (actor,scope.org_id,scope.edition_id)).fetchone()
    if row is None:return None
    grants=db.execute("SELECT action,effect,expires_at,revoked FROM staff_grants WHERE membership_id=? ORDER BY action,effect",(row[0],)).fetchall()
    return [list(row),[list(g) for g in grants]]


def _name(state):
    if state is None:return "Unavailable staff"
    m=state[0]
    return m[4] or f"Unlabeled {m[2]} ({m[0][:8]})"


def _grant_active(state,now):
    if state is None or state[0][1]!="active" or not state[0][3]:return False
    current=[g for g in state[1] if g[0]==GRANT and g[2]>now and not g[3]]
    return any(g[1]=="allow" for g in current) and not any(g[1]=="deny" for g in current)


def invitation_snapshot(db,principal,scope,request,now):
    item=db.execute("SELECT v.id,v.requester_id,v.approver_id,v.approval_id,v.subject,v.actor_id,v.role,v.expires_at,v.state,l.display_name "
                    "FROM staff_invites v LEFT JOIN staff_invite_labels l ON l.invite_id=v.id WHERE v.id=? AND v.org_id=? AND v.edition_id=?",
                    (request,scope.org_id,scope.edition_id)).fetchone()
    if item is None or item[8] not in ("pending","approved") or item[7]<=now:return None
    requester=_member_state(db,scope,item[1]);approver=_member_state(db,scope,item[2])
    event=db.execute("SELECT state,revision FROM editions WHERE org_id=? AND id=?",(scope.org_id,scope.edition_id)).fetchone()
    if not event or event[0] not in ("draft","published"):return None
    review=_digest(principal,scope,"hr-invitation",[list(item),requester,approver,list(event)])
    return {"request_id":item[0],"display_name":item[9] or f"Unlabeled invitation ({item[0][:8]})","role":item[6],
            "state":item[8],"expires_at":item[7],"requester":_name(requester),"approver":_name(approver) if item[2] else None,
            "can_approve":item[8]=="pending" and item[1]!=principal.actor_id and _grant_active(requester,now),
            "can_issue":item[8]=="approved" and item[1]==principal.actor_id and _grant_active(approver,now),"review":review}


def offboard_snapshot(db,principal,scope,membership,now):
    item=db.execute("SELECT actor_id FROM staff_memberships WHERE id=? AND org_id=? AND edition_id=?",
                    (membership,scope.org_id,scope.edition_id)).fetchone()
    if not item or item[0]==principal.actor_id:return None
    state=_member_state(db,scope,item[0])
    if state is None or state[0][1]!="active" or not state[0][3]:return None
    # A reviewed offboard must not remove the last current scoped grant manager.
    manager_count=db.execute(
        "SELECT count(*) FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
        "WHERE m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1 "
        "AND EXISTS (SELECT 1 FROM staff_grants g WHERE g.membership_id=m.id AND g.action=? AND g.effect='allow' AND g.revoked=0 AND g.expires_at>?) "
        "AND NOT EXISTS (SELECT 1 FROM staff_grants g WHERE g.membership_id=m.id AND g.action=? AND g.effect='deny' AND g.revoked=0 AND g.expires_at>?)",
        (scope.org_id,scope.edition_id,GRANT,now,GRANT,now)).fetchone()[0]
    possible=not _grant_active(state,now) or manager_count>1
    review=_digest(principal,scope,"hr-offboard",[membership,item[0],state,manager_count])
    return {"membership_id":membership,"display_name":_name(state),"role":state[0][2],"state":"active","can_offboard":possible,"review":review}
