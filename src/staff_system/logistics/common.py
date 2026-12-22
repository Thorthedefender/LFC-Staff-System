"""Scoped owning transaction helpers."""
from ..domain import DomainError
from lfc_foundation.values import parse_id


def active_edition(db, scope):
    return db.execute("SELECT 1 FROM editions WHERE org_id=? AND id=? AND state IN ('draft','published')",
                      (scope.org_id,scope.edition_id)).fetchone() is not None


def member(db, scope, membership):
    parse_id(membership)
    return db.execute("SELECT m.actor_id FROM staff_memberships m JOIN staff_identities i ON i.actor_id=m.actor_id "
                      "WHERE m.id=? AND m.org_id=? AND m.edition_id=? AND m.state='active' AND i.active=1",
                      (membership,scope.org_id,scope.edition_id)).fetchone()


def department(db, scope, department_id):
    parse_id(department_id)
    return db.execute("SELECT 1 FROM departments WHERE id=? AND org_id=? AND edition_id=?",
                      (department_id,scope.org_id,scope.edition_id)).fetchone() is not None


def quantity(value):
    if type(value) is not int or not 1<=value<=10000:
        raise DomainError("INVALID_QUANTITY")
    return value


def revision(value):
    if type(value) is not int or value<0:
        raise DomainError("INVALID_REVISION")
    return value
