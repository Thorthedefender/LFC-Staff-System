"""Exact clean invitation-derived role snapshots. No custom authority."""
from hashlib import sha256
from types import MappingProxyType
from lfc_foundation.values import encode_canonical
from .directory import INVITABLE
from .hr_reviews import _member_state, GRANT, REVOKE

ROLES = MappingProxyType({name: frozenset(INVITABLE[name]) for name in ("volunteer", "registration-desk", "badge-operator")})
READ = "staff.membership.read"
MAX_REVIEW_SECONDS = 120


def digest(*parts):
    return sha256(encode_canonical(list(parts))).hexdigest()


def reviewer_snapshot(db, scope, actor, now):
    state = _member_state(db, scope, actor)
    if state is None or state[0][1] != "active" or not state[0][3]:
        return None
    for action in (READ, GRANT, REVOKE):
        grants = [g for g in state[1] if g[0] == action and g[2] > now and not g[3]]
        if not any(g[1] == "allow" for g in grants) or any(g[1] == "deny" for g in grants):
            return None
    return digest("role-reviewer-v1", scope.org_id, scope.edition_id, actor, state)


def target_snapshot(db, scope, member, role, now):
    if type(role) is not str or role not in ROLES:
        return None
    row = db.execute(
        "SELECT m.actor_id,m.role,m.state,i.active,l.display_name,l.revision,v.role,v.expires_at,v.state,v.actor_id,v.requester_id,v.approver_id,v.approval_id,v.secret_hash "
        "FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
        "JOIN staff_invites v ON v.id=m.id AND v.org_id=m.org_id AND v.edition_id=m.edition_id "
        "LEFT JOIN staff_personnel_labels l ON l.membership_id=m.id "
        "WHERE m.id=? AND m.org_id=? AND m.edition_id=?", (member, scope.org_id, scope.edition_id)).fetchone()
    event = db.execute("SELECT state,revision FROM editions WHERE org_id=? AND id=?",
                       (scope.org_id, scope.edition_id)).fetchone()
    if (row is None or row[2:4] != ("active", 1) or row[8] != "accepted" or row[9] != row[0]
            or row[10] == row[11] or row[11] is None or row[12] is None or row[13] is not None
            or row[1] not in ROLES or row[6] not in ROLES or role == row[1]
            or not event or event[0] not in ("draft", "published")):
        return None
    expiry = row[7] + 86400  # Original invitation grant lifetime, never extended.
    if expiry <= now:
        return None
    # Exact chain of committed owning role changes proves which revoked allows
    # were previously role-managed; no unrelated/custom/deny row may be reused.
    history = db.execute(
        "SELECT e.revision,e.from_role,e.to_role,e.grant_expires_at,e.timestamp,r.from_role,r.to_role,r.grant_expires_at,r.state "
        "FROM staff_role_change_events e JOIN staff_role_change_requests r ON r.id=e.request_id "
        "WHERE e.membership_id=? AND e.org_id=? AND e.edition_id=? "
        "AND r.membership_id=e.membership_id AND r.org_id=e.org_id AND r.edition_id=e.edition_id ORDER BY e.revision",
        (member, scope.org_id, scope.edition_id)).fetchall()
    count = db.execute("SELECT count(*) FROM staff_role_change_events WHERE membership_id=?", (member,)).fetchone()[0]
    consumed = db.execute("SELECT count(*) FROM staff_role_change_requests WHERE membership_id=? AND state='consumed'",
                          (member,)).fetchone()[0]
    if count != len(history) or consumed != len(history):
        return None
    current, seen = row[6], set(ROLES[row[6]])
    previous_stamp = 0
    for rev, prior, after, end, stamp, rprior, rafter, rend, state in history:
        if (rev < 1 or prior != current or after not in ROLES or after == prior or end != expiry
                or (rprior, rafter, rend, state) != (prior, after, expiry, "consumed") or not previous_stamp <= stamp <= now):
            return None
        seen.update(ROLES[after]); current = after; previous_stamp = stamp
    if current != row[1] or [h[0] for h in history] != list(range(1, len(history) + 1)):
        return None
    grants = db.execute("SELECT action,effect,expires_at,revoked FROM staff_grants WHERE membership_id=? ORDER BY action,effect",
                        (member,)).fetchall()
    expected = sorted((action, "allow", expiry, int(action not in ROLES[current])) for action in seen)
    if grants != expected:
        return None
    return {
        "actor": row[0], "membership_id": member, "display_name": row[4] or f"Unlabeled {current} ({member[:8]})",
        "before": current, "after": role, "revision": len(history), "grant_expires_at": expiry,
        "before_actions": sorted(ROLES[current]), "after_actions": sorted(ROLES[role]),
        "snapshot": digest("role-target-v1", scope.org_id, scope.edition_id, member, list(row), list(event),
                           [list(g) for g in grants], [list(h) for h in history], role),
    }
