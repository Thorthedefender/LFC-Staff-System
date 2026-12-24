"""Staff owning domain/migration tests using verified upstream package."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from staff_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.data import LocalStore, StoreConfig, DataError, MigrationRunner
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope, StaffRepository, DomainError, migrate, verify_schema
        from staff_system.domain.migrations import MIGRATIONS
        start, end = "2027-01-01T12:00:00.000Z", "2027-01-02T12:00:00.000Z"

        class DomainTests(unittest.TestCase):
            def setUp(self):
                self.temp = tempfile.TemporaryDirectory()
                self.addCleanup(self.temp.cleanup)
                self.store = LocalStore(StoreConfig(Path(self.temp.name), "LFC-Staff-System", "test"))
                self.addCleanup(self.store.close)
                self.assertEqual(migrate(self.store)["applied"], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19])
                self.repo = StaffRepository(self.store)
                self.org, self.other, self.con, self.venue = (new_id() for _ in range(4))
                self.scope = EventScope(self.org, new_id())
                self.repo.create_organization(self.org, "Synthetic Org")
                self.repo.create_organization(self.other, "Synthetic Other")
                self.repo.create_convention(self.org, self.con, "Synthetic convention")
                self.repo.create_venue(self.org, self.venue, "Synthetic venue")
                self.repo.create_edition(self.scope, self.con, self.venue, "Synthetic edition", start, end)

            def test_lifecycle_revision_and_public_allowlist(self):
                self.assertIsNone(self.repo.public_projection(self.scope.edition_id))
                self.assertEqual(self.repo.transition(self.scope, 0, "published"), "updated")
                self.assertEqual(self.repo.transition(self.scope, 0, "closed"), "revision-conflict")
                pub = self.repo.public_projection(self.scope.edition_id)
                self.assertEqual(set(pub), {"id", "name", "starts_at", "ends_at"})
                self.assertEqual(self.repo.transition(self.scope, 1, "closed"), "updated")
                self.assertEqual(self.repo.transition(self.scope, 2, "published"), "transition-denied")
                self.assertIsNone(self.repo.public_projection(self.scope.edition_id))

            def test_cross_org_and_event_isolation(self):
                wrong = EventScope(self.other, self.scope.edition_id)
                self.assertIsNone(self.repo.edition(wrong))
                self.assertEqual(self.repo.transition(wrong, 0, "published"), "not-found")
                self.assertEqual(self.repo.create_department(wrong, new_id(), "No access"), "not-found")
                self.assertEqual(self.repo.create_department(self.scope, new_id(), "Ops"), "created")
                self.assertEqual(self.repo.departments(wrong), [])
                another = EventScope(self.org, new_id())
                self.repo.create_edition(another, self.con, self.venue, "Other edition", start, end)
                self.assertEqual(self.repo.departments(another), [])
                with self.assertRaises(DataError):
                    self.repo.create_edition(EventScope(self.other, new_id()), self.con, self.venue, "Invalid", start, end)
                self.assertEqual(self.repo.edition(self.scope)["state"], "draft")

            def test_constraints_and_terminal_department(self):
                with self.assertRaises(DomainError):
                    self.repo.create_edition(EventScope(self.org,new_id()), self.con, self.venue, "Invalid", end, start)
                self.assertEqual(self.repo.transition(self.scope, 0, "cancelled"), "updated")
                self.assertEqual(self.repo.create_department(self.scope, new_id(), "Ops"), "edition-closed")
                self.assertEqual(self.repo.departments(self.scope), [])

            def test_migration_repeated_and_checksum_drift(self):
                self.assertEqual(migrate(self.store)["applied"], [])
                self.assertTrue(verify_schema(self.store))
                with self.store.transaction() as db:
                    db.execute("UPDATE lfc_schema_migrations SET checksum='synthetic-invalid' WHERE number=2")
                self.assertFalse(verify_schema(self.store))
                with self.assertRaises(DataError):
                    migrate(self.store)

            def test_actual_schema_drift_denied(self):
                with self.store.transaction() as db:
                    db.execute("CREATE TABLE unexpected(id TEXT)")
                self.assertFalse(verify_schema(self.store))
                with self.assertRaises(DomainError):
                    StaffRepository(self.store)

            def test_upgrade_preserves_prior_rows(self):
                other_root = Path(self.temp.name) / "upgrade"
                with LocalStore(StoreConfig(other_root, "LFC-Staff-System", "test")) as store:
                    MigrationRunner(store).apply((MIGRATIONS[0],))
                    with store.transaction() as db:
                        db.execute("INSERT INTO organizations VALUES(?,?)", (self.org, "Synthetic prior"))
                    self.assertEqual(migrate(store)["applied"], [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19])
                    self.assertEqual(store.connection.execute("SELECT id FROM organizations").fetchall(), [(self.org,)])
                    self.assertTrue(verify_schema(store))

            def test_schema16_to19_only_adds_private_credentials_and_audit(self):
                root=Path(self.temp.name)/"old-schema16"
                with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
                    MigrationRunner(store).apply(MIGRATIONS[:16])
                    from lfc_foundation.diagnostic import SqliteAudit
                    SqliteAudit(store.connection,"LFC-Staff-System").create_schema()
                    with store.transaction() as db:
                        db.execute("INSERT INTO organizations VALUES(?,?)",(self.org,"Prior organization"))
                    db=store.connection
                    names=[x[0] for x in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'lfc_schema_migrations'")]
                    old={n:db.execute(f"SELECT * FROM {n}").fetchall() for n in names}
                    history=db.execute("SELECT * FROM lfc_schema_migrations ORDER BY number").fetchall()
                    self.assertFalse(verify_schema(store))
                    self.assertEqual(migrate(store)["applied"],[17,18,19])
                    self.assertTrue(verify_schema(store))
                    self.assertEqual(old,{n:db.execute(f"SELECT * FROM {n}").fetchall() for n in names})
                    self.assertEqual(history,db.execute("SELECT * FROM lfc_schema_migrations WHERE number<=16 ORDER BY number").fetchall())

            def test_schema17_to19_preserves_prior_credential_rows(self):
                root=Path(self.temp.name)/"old-schema17"
                with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
                    MigrationRunner(store).apply(MIGRATIONS[:17])
                    from lfc_foundation.diagnostic import SqliteAudit
                    SqliteAudit(store.connection,"LFC-Staff-System").create_schema()
                    org,con,venue,event,actor,reviewer,invite,subject=(new_id() for _ in range(8))
                    issuer="https://staff-local-account.synthetic.invalid"
                    with store.transaction() as db:
                        db.execute("INSERT INTO organizations VALUES(?,?)",(org,"Synthetic"))
                        db.execute("INSERT INTO conventions VALUES(?,?,?)",(con,org,"Synthetic"))
                        db.execute("INSERT INTO venues VALUES(?,?,?)",(venue,org,"Synthetic"))
                        db.execute("INSERT INTO editions VALUES(?,?,?,?,?,?,?,'draft',0)",(event,org,con,venue,"Synthetic",start,end))
                        db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(reviewer,issuer,new_id()))
                        db.execute("INSERT INTO staff_identities VALUES(?,?,?,1)",(actor,issuer,subject))
                        db.execute("INSERT INTO staff_invites(id,org_id,edition_id,requester_id,subject,actor_id,role,expires_at,state) VALUES(?,?,?,?,?,?,?,?,'accepted')",(invite,org,event,reviewer,subject,actor,"volunteer",1000))
                        db.execute("INSERT INTO staff_memberships VALUES(?,?,?,?,?,'active')",(invite,actor,org,event,"volunteer"))
                        db.execute("INSERT INTO staff_local_credentials VALUES(?,?,?,?,?,?,?,0,0,1,30)",(actor,invite,"test-existing","argon2id-v1",b"S"*16,b"V"*32,b"C"*60))
                        db.execute("INSERT INTO staff_local_access VALUES(?,?,?,?,?,?,0)",("a"*64,actor,"windows-staff",30,1630,"staff.shift.read"))
                    db=store.connection
                    tables=[x[0] for x in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'lfc_schema_migrations'")]
                    before={n:db.execute(f"SELECT * FROM {n}").fetchall() for n in tables}
                    history=db.execute("SELECT * FROM lfc_schema_migrations ORDER BY number").fetchall()
                    self.assertFalse(verify_schema(store))
                    self.assertEqual(migrate(store)["applied"],[18,19])
                    self.assertTrue(verify_schema(store))
                    self.assertEqual(before,{n:db.execute(f"SELECT * FROM {n}").fetchall() for n in tables})
                    self.assertEqual(history,db.execute("SELECT * FROM lfc_schema_migrations WHERE number<=17 ORDER BY number").fetchall())
                    self.assertEqual(db.execute("SELECT count(*) FROM staff_local_password_events").fetchone(),(0,))

        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DomainTests))
        if not result.wasSuccessful():
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run(Path(sys.argv[1]).absolute()))
