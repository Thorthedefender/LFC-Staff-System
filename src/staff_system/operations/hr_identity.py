"""Bounded reviewed staffing identity workflow, separate from shift privileges."""
from ..domain import DomainError
from ..domain.model import identifier,label
from ..identity.invitations import Invitations
from ..identity.directory import INVITABLE
from ..identity.hr_reviews import GRANT,REVOKE,invitation_snapshot,offboard_snapshot,compare_review

READ="staff.membership.read"
LIMIT=100


class IdentityRoster:
    def __init__(self,authority):
        self.authority=authority
        self.store=authority.store
        self.invitations=Invitations(authority)

    def _capabilities(self,p,scope,target):
        self.authority.require(p,scope,READ,target,"membership")
        grant=self.authority.decision(p,scope,GRANT,target,"membership")
        revoke=self.authority.decision(p,scope,REVOKE,target,"membership")
        return grant.allowed or grant.code=="APPROVAL_REQUIRED",revoke.allowed

    def roster(self,token,scope):
        p=self.authority.authenticate(token)
        with self.store.transaction() as db:
            grant,revoke=self._capabilities(p,scope,scope.edition_id)
            if not (grant or revoke):raise DomainError("STAFF_PERMISSION_DENIED")
            now=self.authority.now()
            event=db.execute("SELECT state FROM editions WHERE org_id=? AND id=?",(scope.org_id,scope.edition_id)).fetchone()
            can_request=grant and event is not None and event[0] in ("draft","published")
            # Rank actionable review/issuance candidates before the existing
            # bounded probe, then earliest expiry and exact ID. Active scoped
            # grant checks mirror invitation_snapshot's _grant_active; this
            # ranking never grants authority or changes a review receipt.
            invites=db.execute(
                "WITH managers(actor_id) AS ("
                "SELECT m.actor_id FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
                "WHERE m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1 "
                "AND EXISTS (SELECT 1 FROM staff_grants g WHERE g.membership_id=m.id AND g.action=? "
                "AND g.effect='allow' AND g.revoked=0 AND g.expires_at>?) "
                "AND NOT EXISTS (SELECT 1 FROM staff_grants g WHERE g.membership_id=m.id AND g.action=? "
                "AND g.effect='deny' AND g.revoked=0 AND g.expires_at>?)) "
                "SELECT id FROM staff_invites WHERE org_id=? AND edition_id=? AND state IN ('pending','approved') "
                "AND expires_at>? ORDER BY CASE "
                "WHEN state='pending' AND requester_id!=? AND requester_id IN managers THEN 0 "
                "WHEN state='approved' AND requester_id=? AND approver_id IN managers THEN 0 ELSE 1 END, "
                "expires_at,id LIMIT ?",
                (scope.org_id,scope.edition_id,GRANT,now,GRANT,now,scope.org_id,scope.edition_id,now,
                 p.actor_id,p.actor_id,LIMIT+1)).fetchall() if grant else []
            members=db.execute("SELECT id FROM staff_memberships WHERE org_id=? AND edition_id=? AND state='active' ORDER BY id LIMIT ?",
                (scope.org_id,scope.edition_id,LIMIT+1)).fetchall() if revoke else []
            pending=[]
            for (target,) in invites[:LIMIT]:
                if not self.authority.decision(p,scope,READ,target,"membership").allowed:continue
                item=invitation_snapshot(db,p,scope,target,now)
                if item is not None:pending.append(item)
            active=[]
            for (target,) in members[:LIMIT]:
                if not self.authority.decision(p,scope,READ,target,"membership").allowed:continue
                item=offboard_snapshot(db,p,scope,target,now)
                if item is not None:active.append(item)
            return {"limited":len(invites)>LIMIT or len(members)>LIMIT,"can_request":can_request,
                    "roles":sorted(INVITABLE) if can_request else [],"pending":pending,"offboard":active}

    def request(self,token,scope,subject,display_name,role,expires):
        identifier(subject);label(display_name)
        p=self.authority.authenticate(token)
        self._capabilities(p,scope,scope.edition_id)
        return self.invitations.request(token,scope,subject,role,expires,display_name=display_name)

    def approve(self,token,scope,request_id,review):
        identifier(request_id);compare_review(review,"0"*64)
        self._capabilities(self.authority.authenticate(token),scope,request_id)
        return self.invitations.approve(token,scope,request_id,review=review)

    def issue(self,token,scope,request_id,review):
        identifier(request_id);compare_review(review,"0"*64)
        self._capabilities(self.authority.authenticate(token),scope,request_id)
        return self.invitations.issue(token,scope,request_id,review=review)

    def offboard(self,token,scope,membership_id,review):
        identifier(membership_id);compare_review(review,"0"*64)
        self._capabilities(self.authority.authenticate(token),scope,membership_id)
        return self.authority.offboard(token,scope,membership_id,review=review)
