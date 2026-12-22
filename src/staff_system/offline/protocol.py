"""Validate signed Reg wire lease/dataset without importing Reg domain code."""
import re
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from lfc_foundation.values import decode_canonical,parse_id
from lfc_foundation.offline import DeviceScope,OfflineLease
from ..domain import DomainError

DOMAIN=b"LFC-Reg/offline-admission-lease/test/v1\0"
CHUNK_BYTES=4000
MAX_BUNDLE=100000


def parse_lease(value):
    if type(value) is not dict or set(value)!={"id","scope","issued_at","expires_at","actions"} or type(value["scope"]) is not dict or set(value["scope"])!={"device_id","actor_id","organization_id","event_id"} or type(value["actions"]) is not list:
        raise DomainError("OFFLINE_WIRE_INVALID")
    return OfflineLease(value["id"],DeviceScope(**value["scope"]),value["issued_at"],value["expires_at"],tuple(value["actions"]))


def verify_bundle(wire,key):
    if type(wire) is not dict or set(wire)!={"raw_chunks","signature"} or type(key) is not bytes or len(key)!=32:
        raise DomainError("OFFLINE_WIRE_INVALID")
    chunks=wire["raw_chunks"];sig=wire["signature"]
    if type(chunks) is not list or not 1<=len(chunks)<=MAX_BUNDLE//CHUNK_BYTES or type(sig) is not str or not re.fullmatch(r"[a-f0-9]{128}",sig):
        raise DomainError("OFFLINE_WIRE_INVALID")
    if any(type(c) is not str or not 2<=len(c)<=CHUNK_BYTES*2 or len(c)%2 or not re.fullmatch(r"[a-f0-9]+",c) for c in chunks):
        raise DomainError("OFFLINE_WIRE_INVALID")
    if any(len(c)!=CHUNK_BYTES*2 for c in chunks[:-1]):raise DomainError("OFFLINE_WIRE_INVALID")
    raw=b"".join(bytes.fromhex(c) for c in chunks)
    try:Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(sig),DOMAIN+raw)
    except (InvalidSignature,ValueError) as exc:raise DomainError("OFFLINE_SIGNATURE_DENIED") from exc
    data=decode_canonical(raw)
    if type(data) is not dict or set(data)!={"schema_version","profile","lease","badges"} or type(data["schema_version"]) is not int or data["schema_version"]!=1 or data["profile"]!="test":
        raise DomainError("OFFLINE_WIRE_INVALID")
    lease=parse_lease(data["lease"]);badges=data["badges"]
    if type(badges) is not list or len(badges)>256:raise DomainError("OFFLINE_DATASET_LIMIT")
    seen=set()
    for row in badges:
        if type(row) is not dict or set(row)!={"badge_id","revision","token_sha256"}:raise DomainError("OFFLINE_WIRE_INVALID")
        parse_id(row["badge_id"])
        if row["badge_id"] in seen or type(row["revision"]) is not int or not 2<=row["revision"]<=20000 or row["revision"]%2 or type(row["token_sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",row["token_sha256"]):
            raise DomainError("OFFLINE_WIRE_INVALID")
        seen.add(row["badge_id"])
    return lease,badges
