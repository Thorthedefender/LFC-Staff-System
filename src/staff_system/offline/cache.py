"""Test-profile device-local encrypted cache and pending-only scans."""
import os,stat
from pathlib import Path
from hashlib import sha256
from lfc_foundation.config import Config
from lfc_foundation.offline import EncryptedQueueStore,OfflineQueue,EnvelopeCipher
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical,decode_canonical
from .protocol import verify_bundle
from ..domain import DomainError


class VenueQueue:
    def __init__(self,root:Path,lease,public_key,cache_key,queue_key,*,bundle=None,profile):
        if (profile!="test" or not root.is_absolute() or os.name!="posix" or type(cache_key) is not SecretValue or type(queue_key) is not SecretValue
            or cache_key.reveal_bytes()==queue_key.reveal_bytes()):
            raise DomainError("OFFLINE_TEST_DEVICE_REQUIRED")
        root.mkdir(mode=0o700,exist_ok=True)
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.geteuid():
            raise DomainError("OFFLINE_CACHE_UNSAFE")
        self.lease=lease
        cipher=EnvelopeCipher(cache_key);aad=b"LFC-Staff/offline-cache/v1:"+encode_canonical(lease.wire())
        path=root/"reg-dataset.lfc"
        if bundle is not None:
            decoded,_=verify_bundle(bundle,public_key)
            if decoded!=lease:raise DomainError("OFFLINE_SCOPE_MISMATCH")
            payload=cipher.encrypt(encode_canonical(bundle),aad)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as stream:stream.write(payload);stream.flush();os.fsync(stream.fileno())
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.geteuid() or info.st_size>300000:
                raise DomainError("OFFLINE_CACHE_UNSAFE")
            with os.fdopen(fd,"rb",closefd=False) as stream:payload=stream.read(300001)
        finally:os.close(fd)
        stored=decode_canonical(cipher.decrypt(payload,aad));decoded,rows=verify_bundle(stored,public_key)
        if decoded!=lease:raise DomainError("OFFLINE_SCOPE_MISMATCH")
        self.index={row["token_sha256"]:row for row in rows}
        self.queue=OfflineQueue(EncryptedQueueStore(Config(profile="test"),root,lease,EnvelopeCipher(queue_key)))

    def scan(self,credential,*,now):
        if type(credential) is not str or len(credential)>2048 or not self.lease.active(now):return None
        row=self.index.get(sha256(credential.encode()).hexdigest())
        if row is None:return None
        for operation in self.queue.snapshot():
            if operation.resource_id==row["badge_id"]:return operation
        return self.queue.enqueue("reg.badge.checkin",row["badge_id"],row["revision"],now=now)
