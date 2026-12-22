"""Service-realm event reference from Staff authority, no consumer database access."""
from dataclasses import dataclass
from importlib.resources import files
import json
from pathlib import Path
from time import time
from lfc_foundation.contracts import compile_contract, validate_payload
from lfc_foundation.data import LocalStore, StoreConfig
from lfc_foundation.identity import IdentityValidator, TrustPolicy, SubjectBinding, IdentityError
from lfc_foundation.permissions import ProviderPolicy, RequestScope, Resource, Grant
from lfc_foundation.values import parse_id
from ..domain import verify_schema, DomainError

ACTION = "staff.event.reference"


@dataclass(frozen=True)
class ServiceDirectory:
    issuer: str
    subject: str
    actor: str
    active: bool = True

    def __post_init__(self):
        parse_id(self.subject)
        parse_id(self.actor)

    def resolve(self, issuer, subject):
        if (issuer, subject) == (self.issuer, self.subject):
            return SubjectBinding(self.actor, "service", self.active)
        return None


class EventReferenceProvider:
    def __init__(self, root: Path, trust: TrustPolicy, introspector, directory: ServiceDirectory,
                 grants: tuple[Grant, ...], *, profile: str, clock=time):
        if (profile != "test" or trust.realm != "service" or type(directory) is not ServiceDirectory or
                not isinstance(root, Path) or not root.is_absolute() or type(grants) is not tuple or
                any(type(g) is not Grant or g.realm != "service" or g.action != ACTION for g in grants)):
            raise DomainError("REFERENCE_TEST_PROFILE_REQUIRED")
        self.root, self.clock, self.grants = root, clock, grants
        self.validator = IdentityValidator(trust, introspector, directory, clock=clock)
        self.policy = ProviderPolicy("LFC-Staff-System", trust.audience, {"service": trust.issuer})
        self.contract = compile_contract(json.loads(files("staff_system.integration").joinpath("event-reference-v1.json").read_text()))

    def reference(self, token: str, org_id: str, event_id: str):
        parse_id(org_id); parse_id(event_id)
        try:
            principal = self.validator.authenticate(token)
        except IdentityError:
            return 403, {"code": "DENIED"}
        resource = Resource("LFC-Staff-System", "event", org_id, event_id, event_id)
        if not self.policy.evaluate(ACTION, RequestScope(org_id,event_id), resource, principal,
                                    self.grants, now=int(self.clock())).allowed:
            return 403, {"code": "DENIED"}
        if not (self.root / "staff.sqlite3").is_file():
            return 503, {"code": "UNAVAILABLE"}
        with LocalStore(StoreConfig(self.root, "LFC-Staff-System", "test")) as store:
            if not verify_schema(store):
                return 503, {"code": "UNAVAILABLE"}
            row=store.connection.execute("SELECT org_id,id,name,starts_at,ends_at,state,revision FROM editions WHERE org_id=? AND id=? AND (state='published' OR (state IN ('closed','cancelled') AND revision>=2))", (org_id,event_id)).fetchone()
            if row is None:
                return 404, {"code":"NOT_FOUND"}
            result=dict(zip(("org_id","event_id","label","starts_at","ends_at","state","revision"),row,strict=True))
            validate_payload(self.contract.operation("getEventReference").responses["200"],result)
            return 200,result
