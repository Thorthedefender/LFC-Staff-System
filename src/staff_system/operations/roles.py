"""Two distinct reviewers, immutable exact role review and atomic scoped commit."""
from lfc_foundation.permissions import Approval
from lfc_foundation.values import new_id
from ..domain import DomainError
from ..domain.model import identifier
from ..identity.hr_reviews import compare_review
from ..identity.role_reviews import (ROLES, READ, GRANT, REVOKE, MAX_REVIEW_SECONDS,
                                     digest, reviewer_snapshot, target_snapshot)

LIMIT = 100


class RoleChanges:
    def __init__(self, authority):
        self.auth, self.store = authority, authority.store

    def _require(self, p, scope, member):
        self.auth.require(p, scope, READ, member, "membership")
        self.auth.require(p, scope, REVOKE, member, "membership")
        self.auth.require(p, scope, GRANT, member, "membership", pending=True)

    def _target(self, db, p, scope, member, role, now):
        self._require(p, scope, member)
        count = db.execute("SELECT count(*) FROM staff_memberships WHERE org_id=? AND edition_id=? AND state='active'",
                           (scope.org_id, scope.edition_id)).fetchone()[0]
        if count > LIMIT:
            return None
        row = target_snapshot(db, scope, member, role, now)
        if row is None or row["actor"] == p.actor_id:
            return None
        return row

    def _preview(self, db, p, scope, member, role, now):
        row = self._target(db, p, scope, member, role, now)
        reviewer = reviewer_snapshot(db, scope, p.actor_id, now)
        if row is None or reviewer is None:
            return None
        return row, reviewer, digest("role-preview-v1", p.actor_id, scope.org_id, scope.edition_id,
                                     p.issued_at, p.expires_at, row["snapshot"], reviewer)

    @staticmethod
    def _public(row):
        return {k: v for k, v in row.items() if k not in ("actor", "snapshot")}

    def preview(self, token, scope, membership_id, role):
        identifier(membership_id)
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            item = self._preview(db, p, scope, membership_id, role, self.auth.now())
            return {**self._public(item[0]), "review": item[2]} if item else "denied"

    def roster(self, token, scope):
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            self._require(p, scope, scope.edition_id)
            now = self.auth.now()
            rows = db.execute("SELECT id,role FROM staff_memberships WHERE org_id=? AND edition_id=? AND state='active' ORDER BY id LIMIT ?",
                              (scope.org_id, scope.edition_id, LIMIT + 1)).fetchall()
            out = []
            for member, current in rows[:LIMIT]:
                if current not in ROLES:
                    continue
                options = []
                for role in sorted(set(ROLES) - {current}):
                    item = self._preview(db, p, scope, member, role, now)
                    if item:
                        options.append({**self._public(item[0]), "review": item[2]})
                if options:
                    out.append({"membership_id": member, "display_name": options[0]["display_name"],
                                "role": current, "options": options if len(rows) <= LIMIT else []})
            requests = db.execute("SELECT id FROM staff_role_change_requests WHERE org_id=? AND edition_id=? "
                                  "AND state IN ('pending','approved') AND expires_at>? ORDER BY id LIMIT ?",
                                  (scope.org_id, scope.edition_id, now, LIMIT + 1)).fetchall()
            limited = len(rows) > LIMIT or len(requests) > LIMIT
            pending = []
            if not limited:
                for (request_id,) in requests:
                    item = self._request_review(db, p, scope, request_id, now)
                    if item is not None:
                        pending.append({**self._public(item[1]), "request_id": request_id, "state": item[0][12],
                                        "expires_at": item[0][11], "review": item[3]})
            return {"limited": limited, "personnel": out if not limited else [], "pending": pending}

    def request(self, token, scope, membership_id, role, review):
        identifier(membership_id)
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            now = self.auth.now()
            item = self._preview(db, p, scope, membership_id, role, now)
            if item is None or not compare_review(review, item[2]):
                return "conflict"
            row, requester, _ = item
            # Retain history; only expiry can retire a pending/approved request.
            db.execute("UPDATE staff_role_change_requests SET state='expired' WHERE membership_id=? AND org_id=? AND edition_id=? "
                       "AND state IN ('pending','approved') AND expires_at<=?",
                       (membership_id, scope.org_id, scope.edition_id, now))
            if db.execute("SELECT 1 FROM staff_role_change_requests WHERE membership_id=? AND org_id=? AND edition_id=? "
                          "AND state IN ('pending','approved')", (membership_id, scope.org_id, scope.edition_id)).fetchone():
                return "conflict"
            expires = min(now + MAX_REVIEW_SECONDS, p.expires_at, row["grant_expires_at"])
            if expires <= now:
                return "denied"
            request_id = new_id()
            db.execute("INSERT INTO staff_role_change_requests(id,membership_id,org_id,edition_id,requester_id,from_role,to_role,"
                       "target_sha256,requester_sha256,grant_expires_at,created_at,expires_at,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (request_id, membership_id, scope.org_id, scope.edition_id, p.actor_id, row["before"], role,
                        row["snapshot"], requester, row["grant_expires_at"], now, expires, "pending"))
            return {"request_id": request_id, "state": "pending", "expires_at": expires}

    def _request_review(self, db, p, scope, request_id, now):
        row = db.execute("SELECT membership_id,requester_id,approver_id,approval_id,from_role,to_role,target_sha256,requester_sha256,"
                         "approver_sha256,grant_expires_at,created_at,expires_at,state,approved_at FROM staff_role_change_requests "
                         "WHERE id=? AND org_id=? AND edition_id=?", (request_id, scope.org_id, scope.edition_id)).fetchone()
        if row is None or row[12] not in ("pending", "approved") or not row[10] <= now < row[11]:
            return None
        member, requester, approver, approval_id, before, role, expected, requester_hash, approver_hash, expiry, created, expires, state, approved_at = row
        target = self._target(db, p, scope, member, role, now)
        if (target is None or target["actor"] in (requester, approver) or target["snapshot"] != expected
                or (target["before"], target["grant_expires_at"]) != (before, expiry)
                or reviewer_snapshot(db, scope, requester, now) != requester_hash):
            return None
        current = reviewer_snapshot(db, scope, p.actor_id, now)
        if current is None:
            return None
        if state == "pending":
            if p.actor_id == requester or any(v is not None for v in (approver, approval_id, approver_hash, approved_at)):
                return None
        elif (p.actor_id != requester or approver is None or approver == requester or approval_id is None
              or approver_hash is None or type(approved_at) is not int or not created <= approved_at <= now < expires
              or reviewer_snapshot(db, scope, approver, now) != approver_hash):
            return None
        review = digest("role-request-v1", p.actor_id, scope.org_id, scope.edition_id, p.issued_at, p.expires_at,
                        request_id, list(row), target["snapshot"], current)
        return row, target, current, review

    def review(self, token, scope, request_id):
        identifier(request_id)
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            item = self._request_review(db, p, scope, request_id, self.auth.now())
            if item is None:
                return "denied"
            return {**self._public(item[1]), "request_id": request_id, "state": item[0][12],
                    "expires_at": item[0][11], "review": item[3]}

    def approve(self, token, scope, request_id, review):
        identifier(request_id)
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            now = self.auth.now()
            item = self._request_review(db, p, scope, request_id, now)
            if item is None or item[0][12] != "pending" or not compare_review(review, item[3]):
                return "conflict"
            expires = min(item[0][11], p.expires_at)
            if expires <= now:
                return "denied"
            db.execute("UPDATE staff_role_change_requests SET approver_id=?,approval_id=?,approver_sha256=?,expires_at=?,approved_at=?,state='approved' "
                       "WHERE id=? AND state='pending'", (p.actor_id, new_id(), item[2], expires, now, request_id))
            return "approved"

    def commit(self, token, scope, request_id, review):
        identifier(request_id)
        p = self.auth.authenticate(token)
        with self.store.transaction() as db:
            now = self.auth.now()
            item = self._request_review(db, p, scope, request_id, now)
            if item is None or item[0][12] != "approved" or not compare_review(review, item[3]):
                return "conflict"
            row, target, _, _ = item
            member, requester, approver, approval_id, before, after = row[:6]
            expiry = target["grant_expires_at"]
            proof = Approval(approval_id, requester, approver, scope.org_id, scope.edition_id,
                             member, GRANT, row[11], "approved")
            self.auth.require(p, scope, GRANT, member, "membership", approval=proof)
            self.auth.require(p, scope, REVOKE, member, "membership")
            # No user-supplied action or expiry. The verified target snapshot
            # established exact provenance of every active/revoked grant row.
            for action in ROLES[before] - ROLES[after]:
                db.execute("UPDATE staff_grants SET revoked=1 WHERE membership_id=? AND action=? AND effect='allow'",
                           (member, action))
            for action in ROLES[after] - ROLES[before]:
                db.execute("INSERT INTO staff_grants VALUES(?,?, 'allow',?,0) ON CONFLICT(membership_id,action,effect) "
                           "DO UPDATE SET revoked=0", (member, action, expiry))
            db.execute("UPDATE staff_memberships SET role=? WHERE id=? AND org_id=? AND edition_id=?",
                       (after, member, scope.org_id, scope.edition_id))
            db.execute("UPDATE staff_role_change_requests SET state='consumed' WHERE id=? AND state='approved'", (request_id,))
            db.execute("INSERT INTO staff_role_change_events VALUES(?,?,?,?,?,?,?,?,?)",
                       (request_id, member, scope.org_id, scope.edition_id, target["revision"] + 1, before, after, expiry, now))
            self.auth.audit(db, p, scope, GRANT, member, approval_id=approval_id)
            return "updated"
