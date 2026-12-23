"""Direct owning narrow existing staff role audit, no HTTP/production authority."""
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate), TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore, StoreConfig, DataError
        from lfc_foundation.identity import TrustPolicy, SyntheticAuthority
        from lfc_foundation.values import new_id, decode_canonical
        from staff_system.domain import EventScope, StaffRepository, migrate, verify_schema, DomainError
        from staff_system.identity import StaffAuthority, Invitations, seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations.roles import RoleChanges
        from staff_system.operations.shifts import Shifts
        from staff_system.operations.departments import DepartmentAffiliations
        from staff_system.console.session import session_context

        now = [1800000000]
        clock = lambda: now[0]
        trust = TrustPolicy("https://staff.synthetic.invalid", "lfc-staff-api", "staff",
                            staff_acr="urn:lfc:test:mfa", max_access_seconds=1800)
        issuer = SyntheticAuthority(Config(profile="test"), trust, clock=clock)
        cfg = StoreConfig(Path(temp) / "staff", "LFC-Staff-System", "test")
        with LocalStore(cfg) as store:
            migrate(store)
            assert verify_schema(store)
            repo = StaffRepository(store)
            org, con, venue, event, foreign, dept, shift = (new_id() for _ in range(7))
            scope, other = EventScope(org, event), EventScope(org, foreign)
            repo.create_organization(org, "Synthetic")
            repo.create_convention(org, con, "Synthetic")
            repo.create_venue(org, venue, "Synthetic")
            for s in (scope, other):
                repo.create_edition(s, con, venue, "Synthetic event", "2027-01-01T00:00:00.000Z", "2027-01-02T00:00:00.000Z")
            repo.create_department(scope, dept, "Synthetic department")
            reviewers = [(new_id(), new_id()) for _ in range(3)]
            manager_members = [seed_test_operator(store, trust, scope, s, a, now[0]+90000) for s, a in reviewers]
            a, b, c = [issuer.issue(s, " ".join(ADMIN_ACTIONS)).access for s, _ in reviewers]
            auth = StaffAuthority(store, trust, issuer, clock=clock)
            invitations = Invitations(auth)
            hr = RoleChanges(auth)
            def invite(role):
                subject = new_id()
                request = invitations.request(a, scope, subject, role, now[0]+900, display_name="Synthetic named")
                assert invitations.approve(b, scope, request) == "approved"
                gift = invitations.issue(a, scope, request)
                token = issuer.issue(subject, "staff.shift.read reg.attendee.lookup reg.badge.checkin reg.badge.reprint").access
                assert invitations.accept(gift.secret, token) == "accepted"
                return subject, request, token
            subject, member, token = invite("volunteer")
            _, custom, _ = invite("registration-desk")
            _, privileged, _ = invite("department-lead")
            _, explicitly_denied, _ = invite("volunteer")
            with store.transaction() as db:
                db.execute("INSERT INTO staff_grants VALUES(?,?,?, ?,0)", (custom, "staff.shift.read", "allow", now[0]+400))
                db.execute("INSERT INTO staff_grants VALUES(?,?,?, ?,0)", (explicitly_denied, "staff.shift.read", "deny", now[0]+400))
                # Pre-existing membership of the same identity in a second event.
                actor = db.execute("SELECT actor_id FROM staff_memberships WHERE id=?", (member,)).fetchone()[0]
                other_member = new_id()
                db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)", (other_member,actor,org,foreign,"volunteer","active"))
                db.execute("INSERT INTO staff_grants VALUES(?,?,?,?,0)", (other_member,"staff.shift.read","allow",now[0]+1800))
            def denied(f):
                try:
                    f()
                except (DomainError, DataError):
                    return
                raise AssertionError("Expected authorization denial")
            def plan(role, target=member):
                return hr.preview(a, scope, target, role)
            def request(role, target=member):
                item = plan(role, target)
                assert type(item) is dict, item
                row = hr.request(a, scope, target, role, item["review"])
                assert type(row) is dict, row
                return row["request_id"]
            def approve(req):
                item = hr.review(b, scope, req)
                assert type(item) is dict, item
                assert hr.approve(b, scope, req, item["review"]) == "approved"
                return hr.review(a, scope, req)
            def commit(req, item):
                return hr.commit(a, scope, req, item["review"])
            assert hr.roster(a, scope)["personnel"][0]["membership_id"] == member
            assert plan("fixture-admin") == "denied"
            assert plan("department-lead") == "denied"
            assert plan("volunteer") == "denied"
            assert plan("volunteer", custom) == "denied"
            assert plan("volunteer", privileged) == "denied"
            assert plan("registration-desk", explicitly_denied) == "denied"
            assert plan("volunteer", manager_members[0]) == "denied"
            denied(lambda: hr.preview(token, scope, member, "registration-desk"))
            denied(lambda: hr.preview(a, other, member, "registration-desk"))
            assert session_context(auth, token, scope)["scope_hints"] == ["staff.shift.read"]
            # Shift and operational primary department must never change.
            assert auth.publish_edition(a, scope, 0) == "published"
            shifts = Shifts(auth)
            assert shifts.create(a, scope, shift, dept, "Synthetic shift", "2027-01-01T01:00:00.000Z", "2027-01-01T02:00:00.000Z", 3) == "created"
            assert shifts.assign(a, scope, shift, member) == "assigned"
            department = DepartmentAffiliations(auth)
            affiliation = department.preview(a, scope, member, dept)
            assert department.confirm(a, scope, member, dept, affiliation["review"]) == "updated"
            preserve = {name: store.connection.execute("SELECT * FROM "+name).fetchall()
                        for name in ("staff_shift_assignments", "staff_department_affiliations")}
            original_expiry = store.connection.execute("SELECT expires_at FROM staff_grants WHERE membership_id=?", (member,)).fetchone()[0]
            p = plan("registration-desk")
            assert hr.request(b, scope, member, "registration-desk", p["review"]) == "conflict"
            req = request("registration-desk")
            assert hr.request(a, scope, member, "registration-desk", p["review"]) == "conflict"
            assert hr.review(a, scope, req) == "denied"
            assert [x["request_id"] for x in hr.roster(b, scope)["pending"]] == [req]
            assert hr.roster(a, scope)["pending"] == []
            r = hr.review(b, scope, req)
            assert hr.approve(c, scope, req, r["review"]) == "conflict"
            assert hr.approve(a, scope, req, r["review"]) == "conflict"
            review = approve(req)
            assert hr.commit(b, scope, req, review["review"]) == "conflict"
            # Exact member label change invalidates both approvals.
            with store.transaction() as db:
                db.execute("UPDATE staff_personnel_labels SET display_name='Synthetic renamed',revision=revision+1 WHERE membership_id=?", (member,))
            assert commit(req, review) == "conflict"
            now[0] += 121
            assert hr.review(a, scope, req) == "denied"
            req = request("registration-desk")
            review = approve(req)
            old_audit = store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
            before_grants = store.connection.execute("SELECT * FROM staff_grants WHERE membership_id=?", (member,)).fetchall()
            with patch.object(auth, "audit", side_effect=DomainError("Injected audit failure")):
                denied(lambda: commit(req, review))
            assert store.connection.execute("SELECT * FROM staff_grants WHERE membership_id=?", (member,)).fetchall() == before_grants
            assert store.connection.execute("SELECT state FROM staff_role_change_requests WHERE id=?", (req,)).fetchone()[0] == "approved"
            assert store.connection.execute("SELECT count(*) FROM staff_role_change_events").fetchone()[0] == 0
            barrier = Barrier(2)
            def concurrent_commit():
                with LocalStore(cfg) as worker:
                    operation = RoleChanges(StaffAuthority(worker,trust,issuer,clock=clock))
                    barrier.wait(timeout=3)
                    return operation.commit(a,scope,req,review["review"])
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(concurrent_commit) for _ in range(2)]
                assert sorted(f.result(timeout=8) for f in futures) == ["conflict","updated"]
            assert commit(req, review) == "conflict"
            assert store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0] == old_audit+1
            evidence = decode_canonical(store.connection.execute("SELECT payload FROM lfc_audit_v1 ORDER BY rowid DESC LIMIT 1").fetchone()[0])
            assert evidence["resource_id"] == member and evidence["action"] == "staff.membership.grant" and evidence["approval_id"]
            assert store.connection.execute("SELECT role FROM staff_memberships WHERE id=?", (member,)).fetchone()[0] == "registration-desk"
            grants = store.connection.execute("SELECT action,effect,expires_at,revoked FROM staff_grants WHERE membership_id=? ORDER BY action", (member,)).fetchall()
            assert grants == [("reg.attendee.lookup","allow",original_expiry,0),("reg.badge.checkin","allow",original_expiry,0),("staff.shift.read","allow",original_expiry,1)]
            denied(lambda: session_context(auth, token, scope))
            assert session_context(auth, token, other)["scope_hints"] == ["staff.shift.read"]
            same_second = issuer.issue(subject, "staff.shift.read reg.attendee.lookup reg.badge.checkin").access
            denied(lambda: session_context(auth, same_second, scope))
            now[0] += 1
            fresh = issuer.issue(subject, "staff.shift.read reg.attendee.lookup reg.badge.checkin").access
            assert session_context(auth, fresh, scope)["scope_hints"] == ["reg.attendee.lookup","reg.badge.checkin"]
            assert not auth.authorize(fresh, scope, "staff.shift.read", shift, "shift")
            # Repeated role change restores only a proven role-managed revoked row.
            req2 = request("volunteer")
            assert commit(req2, approve(req2)) == "updated"
            now[0] += 1
            returned = issuer.issue(subject, "staff.shift.read reg.attendee.lookup reg.badge.checkin").access
            assert session_context(auth, returned, scope)["scope_hints"] == ["staff.shift.read"]
            assert store.connection.execute("SELECT revision,from_role,to_role,grant_expires_at FROM staff_role_change_events ORDER BY revision").fetchall() == [
                (1,"volunteer","registration-desk",original_expiry),(2,"registration-desk","volunteer",original_expiry)]
            for name, rows in preserve.items():
                assert store.connection.execute("SELECT * FROM "+name).fetchall() == rows
            # A revoked reviewer grant makes an already approved request stale.
            req3 = request("badge-operator")
            review = approve(req3)
            with store.transaction() as db:
                db.execute("UPDATE staff_grants SET revoked=1 WHERE membership_id=? AND action='staff.membership.grant'", (manager_members[1],))
            assert commit(req3, review) == "conflict"
            assert store.connection.execute("SELECT count(*) FROM staff_role_change_events").fetchone()[0] == 2
            now[0] = original_expiry
            a = issuer.issue(reviewers[0][0], " ".join(ADMIN_ACTIONS)).access
            assert plan("registration-desk") == "denied"
            assert verify_schema(store)
    print("Direct narrow role changes, fresh dual review, exact grant provenance/expiry, stale/replay denial and scoped proof revalidation passed.")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
