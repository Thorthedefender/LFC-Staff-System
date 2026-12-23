"""Exact command field registry; owning services retain policy checks."""
from ..operations.directory import Directory
from ..operations.shifts import Shifts
from ..operations.hr import Personnel
from ..operations.hr_identity import IdentityRoster
from ..operations.attendance import Attendance
from ..operations.departments import DepartmentAffiliations
from ..operations.roles import RoleChanges
from ..program import Programs
from ..vendors import Vendors
from ..identity import Invitations

# Fields ordered to match provider-side service signature.
ROLE_COMMANDS={
    "hr-role-roster":(RoleChanges,"roster",()),
    "hr-role-preview":(RoleChanges,"preview",('membership_id', 'role')),
    "hr-role-request":(RoleChanges,"request",('membership_id', 'role', 'review')),
    "hr-role-review":(RoleChanges,"review",('request_id',)),
    "hr-role-approve":(RoleChanges,"approve",('request_id', 'review')),
    "hr-role-commit":(RoleChanges,"commit",('request_id', 'review')),
}


LOCAL={
    **ROLE_COMMANDS,
    "hr-department-roster":(DepartmentAffiliations,"roster",()),
    "hr-department-preview":(DepartmentAffiliations,"preview",("membership_id","department_id")),
    "hr-department-confirm":(DepartmentAffiliations,"confirm",("membership_id","department_id","review")),
    "hr-attendance-roster":(Attendance,"roster",("shift_id",)),
    "hr-attendance-transition":(Attendance,"transition",("shift_id","membership_id","review","target")),
    "hr-identity-roster":(IdentityRoster,"roster",()),
    "hr-invite-request":(IdentityRoster,"request",("subject","display_name","role","expires")),
    "hr-invite-approve":(IdentityRoster,"approve",("request_id","review")),
    "hr-invite-issue":(IdentityRoster,"issue",("request_id","review")),
    "hr-offboard":(IdentityRoster,"offboard",("membership_id","review")),
    "hr-roster":(Personnel,"roster",()),
    "hr-personnel-label":(Personnel,"set_label",("membership_id","revision","display_name")),
    "hr-shift-review":(Personnel,"review",("request_id","review","approve")),
    "directory":(Directory,"list_members",()),
    "shifts":(Shifts,"list_shifts",()),
    "shift-create":(Shifts,"create",("shift_id","department","name","starts","ends","capacity")),
    "shift-assign":(Shifts,"assign",("shift","member")),
    "shift-apply":(Shifts,"apply",("shift",)),
    "shift-review":(Shifts,"review",("request_id","approve")),
    "room-create":(Programs,"room",("room_id","name","capacity")),
    "panel-apply":(Programs,"apply",("application","title","description","minutes")),
    "panel-review":(Programs,"review",("application","approve")),
    "panel-schedule":(Programs,"schedule",("item_id","application","room","starts","ends")),
    "panel-publish":(Programs,"publish",("item_id","revision")),
    "panel-cancel":(Programs,"cancel",("item_id","revision")),
    "vendor-pool":(Vendors,"pool",("pool","name","capacity","fee")),
    "vendor-apply":(Vendors,"apply",("application","pool","name","kind","booths")),
    "vendor-review":(Vendors,"review",("application","approve")),
    "vendor-publish":(Vendors,"publish",("application",)),
    "vendor-cancel":(Vendors,"cancel",("application",)),
    "invite-request":(Invitations,"request",("subject","role","expires")),
    "invite-approve":(Invitations,"approve",("request_id",)),
    "invite-issue":(Invitations,"issue",("request_id",)),
}
OTHER={
    "session-info":(),
    "event-publish":("revision",),"offboard":("membership_id",),
    "program-admin":(),"vendor-admin":(),
    "incident-report":("incident","severity","summary","detail"),
    "incident-read":("incident",),"incident-queue":("limit",),"incident-transition":("incident","revision","target"),
    "desk":("action","resource","body","operation_id"),"finance":(),"vendor-verify":("application",),
}
FIELDS={**{key:spec[2] for key,spec in LOCAL.items()},**OTHER}

# Explicit native surface: additive read-only program and vendor projections.
ANDROID_ONLY_FIELDS={"operations-dashboard":(),"task-advance":("task","expected","target")}
ANDROID_COMMANDS=frozenset(("session-info","shifts","shift-apply","desk","program-admin","vendor-admin",*ANDROID_ONLY_FIELDS))
