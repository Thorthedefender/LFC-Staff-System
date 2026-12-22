"""Owning Staff event data model; mutations remain internal test-only until auth."""
from .model import EventScope, DomainError
from .repository import StaffRepository
from .migrations import migrate, verify_schema
__all__ = ["EventScope", "DomainError", "StaffRepository", "migrate", "verify_schema"]
