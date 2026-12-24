"""Independent local Staff-System entry point; no production listener."""
import argparse
import json
from pathlib import Path
import signal
import sys
from .bootstrap import verified_foundation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--foundation-candidate", required=True, type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--store-root", type=Path)
    parser.add_argument("--local-login-cert",type=Path)
    parser.add_argument("--local-login-tls-key",type=Path)
    parser.add_argument("--local-login-wrap-key",type=Path)
    parser.add_argument("--confirm-private-test-login",action="store_true")
    parser.add_argument("command", choices=("doctor", "serve", "migrate","local-login-serve","local-browser-login-serve"))
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port outside local range.")
    login_args=(args.local_login_cert,args.local_login_tls_key,args.local_login_wrap_key)
    if args.command in ("local-login-serve","local-browser-login-serve"):
        if not args.confirm_private_test_login or any(p is None for p in login_args):
            parser.error("Explicit private TEST login configuration and confirmation required.")
    elif args.confirm_private_test_login or any(p is not None for p in login_args):
        parser.error("Private login configuration is valid only for an explicit local login listener.")
    try:
        with verified_foundation(args.foundation_candidate):
            from lfc_foundation.config import load_config
            from .runtime import StaffRuntime
            from .http_server import LocalServer
            config = load_config(args.config)
            store_root = args.store_root.absolute() if args.store_root is not None else None
            if args.command in ("local-login-serve","local-browser-login-serve"):
                from .identity.local_operator import serve
                return serve(config,store_root,*login_args,args.port,browser=args.command=="local-browser-login-serve")
            if args.command == "migrate":
                if config.profile != "test" or store_root is None:
                    raise ValueError("Explicit test store required.")
                from lfc_foundation.data import LocalStore, StoreConfig
                from .domain import migrate
                with LocalStore(StoreConfig(store_root, "LFC-Staff-System", "test")) as store:
                    report = migrate(store)
                    print(json.dumps(report, sort_keys=True))
                return 0
            runtime = StaffRuntime(config, store_root)
            try:
                if not runtime.start()["ready"]:
                    raise ValueError("Staff runtime not ready.")
                if args.command == "doctor":
                    print(json.dumps(runtime.report()[1], sort_keys=True))
                    return 0
                with LocalServer(args.port, runtime) as server:
                    print(json.dumps({"service": "LFC-Staff-System", "host": "127.0.0.1",
                                      "port": server.server_port, "profile": runtime.profile}), flush=True)
                    # SIGTERM/KeyboardInterrupt terminate the local fixture without modifying external services.
                    def stop(_signum, _frame):
                        raise KeyboardInterrupt
                    signal.signal(signal.SIGTERM, stop)
                    try:
                        server.serve_forever(poll_interval=0.1)
                    except KeyboardInterrupt:
                        pass
                return 0
            finally:
                runtime.stop()
    except (OSError, ValueError, RuntimeError):
        print('{"code":"STAFF_START_FAILED"}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
