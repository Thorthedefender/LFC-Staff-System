"""Dashboard work queue ordering on the actual disposable Staff schema.

The authorization interface is a fixture boundary; these checks do not
validate identity, login, or grant enforcement.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.values import new_id
from staff_system.domain import EventScope, StaffRepository, migrate
from staff_system.logistics.dashboard import Dashboard


class WorkboardPriority(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = LocalStore(StoreConfig(Path(tmp.name)/"staff", "LFC-Staff-System", "test"))
        self.addCleanup(self.store.close)
        migrate(self.store)
        repo = StaffRepository(self.store)
        org, con, venue = (new_id() for _ in range(3))
        self.scope, self.other = EventScope(org, new_id()), EventScope(org, new_id())
        repo.create_organization(org, "Fixture org")
        repo.create_convention(org, con, "Fixture convention")
        repo.create_venue(org, venue, "Fixture venue")
        self.depts = {}
        for scope in (self.scope, self.other):
            repo.create_edition(scope, con, venue, "Fixture edition",
                                "2027-01-01T00:00:00.000Z", "2027-01-02T00:00:00.000Z")
            self.depts[scope.edition_id] = new_id()
            repo.create_department(scope, self.depts[scope.edition_id], "Fixture department")
        self.actor, self.other_actor = new_id(), new_id()
        self.members = {}
        with self.store.transaction() as db:
            for actor in (self.actor, self.other_actor):
                db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",
                           (actor, "fixture", actor))
                for scope in (self.scope, self.other):
                    mid = new_id()
                    self.members[actor, scope.edition_id] = mid
                    db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,?)",
                               (mid, actor, scope.org_id, scope.edition_id, "volunteer", "active"))
        self.manager = False
        self.dashboard = Dashboard(SimpleNamespace(
            store=self.store,
            authenticate=lambda _: SimpleNamespace(actor_id=self.actor),
            require=lambda *args: None,
            decision=lambda p, scope, action, *args: SimpleNamespace(
                allowed=self.manager and action == "staff.shift.manage")))

    def task(self, number, state, *, actor=None, scope=None):
        scope = scope or self.scope
        actor = actor or self.actor
        task = f"00000000-0000-4000-8000-{number:012x}"
        with self.store.transaction() as db:
            db.execute("INSERT INTO logistics_tasks VALUES(?,?,?,?,?,?,?,0)",
                       (task, scope.org_id, scope.edition_id, self.depts[scope.edition_id],
                        self.members[actor, scope.edition_id], f"Fixture task {number}", state))
        return task

    def view(self):
        return self.dashboard.view("fixture", self.scope)

    def test_in_progress_then_assigned_then_history(self):
        old = self.task(1, "completed")
        cancelled = self.task(2, "cancelled")
        assigned = self.task(3, "assigned")
        running = self.task(4, "in-progress")
        self.assertEqual([x["id"] for x in self.view()["tasks"]],
                         [running, assigned, old, cancelled])

    def test_history_cannot_crowd_out_active_tasks(self):
        for n in range(1, 102):
            self.task(n, "completed")
        assigned = self.task(200, "assigned")
        running = self.task(201, "in-progress")
        result = self.view()
        self.assertEqual([x["id"] for x in result["tasks"][:2]], [running, assigned])
        self.assertEqual(len(result["tasks"]), 100)
        self.assertTrue(result["truncated"])

    def test_exact_capacity_does_not_mark_truncated(self):
        for n in range(1, 101):
            self.task(n, "assigned")
        self.assertEqual(len(self.view()["tasks"]), 100)
        self.assertFalse(self.view()["truncated"])

    def test_active_overflow_keeps_deterministic_order(self):
        for n in range(1, 102):
            self.task(n, "assigned")
        running = self.task(200, "in-progress")
        result = self.view()
        self.assertEqual(result["tasks"][0]["id"], running)
        self.assertEqual([x["id"] for x in result["tasks"][1:]],
                         [f"00000000-0000-4000-8000-{n:012x}" for n in range(1, 100)])
        self.assertTrue(result["truncated"])

    def test_manager_view_prioritizes_all_visible_active_work(self):
        old = self.task(1, "completed")
        running = self.task(2, "in-progress", actor=self.other_actor)
        self.task(3, "in-progress", scope=self.other)
        self.manager = True
        self.assertEqual([x["id"] for x in self.view()["tasks"]], [running, old])

    def test_ordinary_projection_unchanged(self):
        own = self.task(1, "assigned")
        self.task(2, "in-progress", actor=self.other_actor)
        self.task(3, "in-progress", scope=self.other)
        result = self.view()
        self.assertEqual(result["tasks"], [{"id": own, "title": "Fixture task 1",
                                          "state": "assigned", "revision": 0}])
        self.assertEqual(set(result), {"event_id", "tasks", "announcements", "inventory", "truncated"})
        self.assertFalse(result["truncated"])


if __name__ == "__main__":
    unittest.main()
