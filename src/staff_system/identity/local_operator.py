"""Explicit local TEST credential listener provisioning, not account enrollment."""
import json
from pathlib import Path
import signal
from lfc_foundation.security import FileSecrets,SecretRef,TlsServerPolicy
from .local_server import LocalCredentialProvider,LocalCredentialServer

def serve(config,root,cert,tls_key,wrap_key,port,*,browser=False):
    if type(browser) is not bool:raise ValueError("Explicit native or browser TEST lane required")
    if config.profile!="test" or any(p is None for p in (root,cert,tls_key,wrap_key)):
        raise ValueError("Explicit private TEST listener configuration required")
    cert,tls_key,wrap_key=(Path(p).absolute() for p in (cert,tls_key,wrap_key))
    if wrap_key.resolve(strict=True)!=wrap_key or wrap_key in (cert,tls_key):
        raise ValueError("Independent protected TEST wrapping key required")
    key=FileSecrets(wrap_key.parent,{wrap_key.name}).resolve(SecretRef("file",wrap_key.name))
    provider_type,server_type=LocalCredentialProvider,LocalCredentialServer
    if browser:
        from .browser_local_server import BrowserCredentialProvider,BrowserCredentialServer
        provider_type,server_type=BrowserCredentialProvider,BrowserCredentialServer
    provider=provider_type(root,key,profile=config.profile)
    with server_type(provider,TlsServerPolicy(cert,tls_key),profile=config.profile,port=port) as server:
        print(json.dumps({"service":"LFC-Staff-System","profile":"test","host":"127.0.0.1",
                          "port":server.server_port,"mode":"invited-browser-login" if browser else "invited-local-login","production_authorized":False}),flush=True)
        def stop(_signum,_frame):raise KeyboardInterrupt
        signal.signal(signal.SIGTERM,stop)
        try:server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:pass
    return 0
