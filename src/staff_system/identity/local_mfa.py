"""Synthetic TOTP verifier and authenticated wrapping of the exact account seed."""
from hashlib import sha1
from hmac import compare_digest,digest
from secrets import token_bytes
import re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from lfc_foundation.security import SecretValue
from ..domain import DomainError

PERIOD=30

def _bytes(value,length):
    if type(value) is not SecretValue or len(value.reveal_bytes())!=length:
        raise DomainError("LOCAL_CREDENTIAL_DENIED")
    return value.reveal_bytes()

def otp(seed,step):
    if type(step) is not int or not 0<=step<2**63:raise DomainError("LOCAL_CREDENTIAL_DENIED")
    mac=digest(seed,step.to_bytes(8,"big"),sha1)
    offset=mac[-1]&15
    return f"{(int.from_bytes(mac[offset:offset+4],'big')&0x7fffffff)%1000000:06d}"

def check(seed,code,now,last):
    if type(code) is not SecretValue:return None
    value=code.reveal_bytes()
    if not re.fullmatch(rb"[0-9]{6}",value):return None
    step=now//PERIOD
    # Exact current period only, with a durable monotonic per-account replay gate.
    if step<=last:return None
    return step if compare_digest(otp(seed,step).encode("ascii"),value) else None

def _aad(actor,invite):
    return ("LFC-STAFF-LOCAL-TEST-MFA-V1\n"+actor+"\n"+invite).encode("ascii")

class SeedVault:
    def __init__(self,key):
        self._cipher=AESGCM(_bytes(key,32))
    def seal(self,seed,actor,invite):
        raw=_bytes(seed,32)
        nonce=token_bytes(12)
        return nonce+self._cipher.encrypt(nonce,raw,_aad(actor,invite))
    def open(self,cipher,actor,invite):
        if type(cipher) is not bytes or len(cipher)!=60:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE")
        try:return self._cipher.decrypt(cipher[:12],cipher[12:],_aad(actor,invite))
        except InvalidTag:raise DomainError("LOCAL_CREDENTIAL_UNAVAILABLE") from None
