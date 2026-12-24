"""pkictl -- operator command line for the Dhrubotara lab PKI.

Run ``python pkictl.py -h`` for the command list, or see docs/RUNBOOK.md
(the 2 a.m. procedures for the IT officers).
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from cryptography import x509  # noqa: E402

from pki import ca, expiry, keystore, logutil, operator_auth, policy, ra, settings, store, translog  # noqa: E402


def _print(obj):
    print(json.dumps(obj, indent=2, default=str))


def _actor(required_roles: tuple[str, ...]) -> str:
    name = input("Operator ID: ").strip()
    password = getpass.getpass("Password: ")
    code = getpass.getpass("Authenticator code: ").strip()
    try:
        identity = operator_auth.authenticate(name, password, code)
    except operator_auth.AuthenticationError as e:
        raise SystemExit(str(e)) from e
    if not any(role in identity.roles for role in required_roles):
        raise SystemExit(f"Authenticated operator lacks a required role: {', '.join(required_roles)}")
    return identity.name


def cmd_operator_enroll(a):
    password = getpass.getpass(f"New password for {a.name}: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords did not match.")
    try:
        uri, secret = operator_auth.enroll_operator(a.name, password, reset=a.reset)
    except ValueError as e:
        raise SystemExit(str(e)) from e
    action = "reset" if a.reset else "enrolled"
    print(f"Account {action}. Add this account to an authenticator app now; the seed is shown only once.")
    print(f"TOTP seed: {secret}")
    print(f"Provisioning URI: {uri}")


def cmd_bootstrap(a):
    from pki import bootstrap

    _print(bootstrap.bootstrap(force=a.force))
    print("Lab built. Next: python run_lab.py")


def cmd_keygen(a):
    p = keystore.new_key_and_csr(Path(a.host_dir), a.basename, a.type, a.cn, san_type=a.san_type, org_unit=a.ou)
    print(f"key written (encrypted) next to CSR: {p}")


def cmd_request(a):
    requester = _actor(("ra", "requester"))
    rid = ra.submit_issue(requester, a.profile, Path(a.csr).read_bytes(), channel=a.channel, urgent=a.urgent,
                          reason=a.reason or "")
    print(f"request #{rid} submitted; needs {policy.PROFILES[a.profile].approvals_required} independent approval(s)")


def cmd_revoke_request(a):
    requester = _actor(("ra", "requester"))
    rid = ra.submit_revoke(requester, a.serial, a.reason, channel=a.channel, urgent=a.urgent)
    print(f"revocation request #{rid} submitted")


def cmd_key_release(a):
    requester = _actor(("ra", "requester"))
    ra.submit_key_release(requester, a.what, channel=a.channel, urgent=True)


def cmd_approve(a):
    approver = _actor(("approver", "ca-operator"))
    ra.approve(a.id, approver, a.oob)
    print(f"request #{a.id} approved by {approver}")


def cmd_execute(a):
    operator = _actor(("ca-operator",))
    cert = ra.execute(a.id, operator)
    if cert is not None:
        out = Path(a.out) if a.out else None
        if out:
            keystore.save_cert(cert, out, chain=[ca.issuing_cert()])
            print(f"certificate written to {out}")
        print(f"issued serial {format(cert.serial_number, 'x')}")
    else:
        print("revocation executed; CRL re-published")


def cmd_renew(a):
    """Renew a deployed certificate: new key + CSR on the host, same name and profile."""
    requester = _actor(("ra", "requester"))
    host_dir = Path(a.host_dir)
    old = keystore.load_cert(host_dir / f"{a.basename}.cert.pem")
    prof = policy.profile_of(old)
    cn = old.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    if prof == "doc-signing":
        cn = old.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.RFC822Name)[0]
    kind = policy.key_type(old.public_key())
    staged = host_dir / "renewal"
    csr = keystore.new_key_and_csr(staged, a.basename, kind, cn,
                                   san_type=policy.PROFILES[prof].san_type)
    rid = ra.submit_issue(requester, prof, csr.read_bytes(), channel="ticket",
                          reason=f"renewal of {format(old.serial_number, 'x')}")
    print(f"renewal request #{rid} for {cn} ({prof}); new key staged in {staged}")
    print(f"next: pkictl approve --id {rid} ...; pkictl execute --id {rid}; "
          f"pkictl install --host-dir {host_dir} --basename {a.basename} --id {rid}")


def cmd_install(a):
    """Install a staged renewal: move key + new cert into place (keeps .old backups)."""
    _actor(("ca-operator",))
    host_dir = Path(a.host_dir)
    staged = host_dir / "renewal"
    row = store.request_row(a.id)
    certrow = None
    with store.connect() as con:
        certrow = con.execute("SELECT * FROM certificates WHERE request_id=?", (a.id,)).fetchone()
    if certrow is None:
        sys.exit("request has not been executed yet")
    for ext in ("key.pem", "cert.pem"):
        cur = host_dir / f"{a.basename}.{ext}"
        if cur.exists():
            cur.replace(host_dir / f"{a.basename}.{ext}.old")
    (staged / f"{a.basename}.key.pem").replace(host_dir / f"{a.basename}.key.pem")
    cert = x509.load_pem_x509_certificate(certrow["pem"].encode())
    keystore.save_cert(cert, host_dir / f"{a.basename}.cert.pem", chain=[ca.issuing_cert()])
    print(f"installed serial {certrow['serial']} for request #{row['id']}; restart the service to load it")


def cmd_list(a):
    _actor(("ca-operator",))
    rows = store.all_certs()
    for r in rows:
        print(f"{r['serial'][:16]:16}  {r['profile']:15} {r['status']:8} {r['not_after'][:10]}  {r['name']}"
              f"{'  [BREAK-GLASS]' if r['break_glass'] else ''}")


def cmd_requests(a):
    _actor(("ca-operator",))
    with store.connect() as con:
        for r in con.execute("SELECT * FROM requests ORDER BY id"):
            print(f"#{r['id']:<3} {r['kind']:11} {r['status']:8} by {r['requester']:16} via {r['channel']:8} "
                  f"{'URGENT ' if r['urgent'] else ''}{r['profile'] or r['target_serial'] or ''} {r['name'] or ''}"
                  f" approvals={len(store.approvals_of(r))} {r['note'] or ''}")


def cmd_crl(a):
    _actor(("ca-operator",))
    crl = ca.generate_crl()
    print(f"CRL published, {len(list(crl))} revoked, nextUpdate {crl.next_update_utc}")


def cmd_root_crl(a):
    _actor(("ca-operator",))
    ca.sign_root_crl()
    print("root CRL signed (root key used -- recorded in root_usage.log)")


def cmd_monitor(a):
    _actor(("ca-operator",))
    res = translog.monitor()
    _print(res)
    sys.exit(1 if any(f["severity"] in ("HIGH", "CRITICAL") for f in res["findings"]) else 0)


def cmd_expiry(a):
    _actor(("ca-operator",))
    items = expiry.scan(raise_alerts=not a.quiet)
    for it in sorted(items, key=lambda i: i["days_left"]):
        print(f"{it['severity']:8} {it['days_left']:>8} d  {it['source']:8} {it['name']:40} {it.get('file', '')}")


def cmd_break_glass(a):
    operator = _actor(("ca-operator",))
    csr = x509.load_pem_x509_csr(Path(a.csr).read_bytes())
    cert = ca.sign(csr, a.profile, requester=operator, break_glass=True,
                   validity_days=a.days, approvals=[{"by": operator, "oob_ref": a.why}])
    if a.out:
        keystore.save_cert(cert, Path(a.out), chain=[ca.issuing_cert()])
    print(f"BREAK-GLASS issued serial {format(cert.serial_number, 'x')} -- the transparency monitor will flag it")


def cmd_ack(a):
    actor = _actor(("ca-operator",))
    translog.acknowledge(a.serial, a.why, actor)
    print("acknowledged")


def cmd_alerts(a):
    _actor(("ca-operator",))
    for r in logutil.read("alerts")[-a.n:]:
        print(f"{r['ts']}  {r['severity']:8} {r['source']:22} {r['message']}")


def cmd_show(a):
    _actor(("ca-operator",))
    r = store.cert_row(a.serial)
    if r is None:
        sys.exit("unknown serial")
    c = x509.load_pem_x509_certificate(r["pem"].encode())
    eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    _print({"serial": r["serial"], "subject": r["subject"], "issuer": c.issuer.rfc4514_string(),
            "profile": r["profile"], "not_before": r["not_before"], "not_after": r["not_after"],
            "status": r["status"], "revoked_at": r["revoked_at"], "reason": r["revocation_reason"],
            "eku": [e._name for e in eku], "sha256_fingerprint": r["fingerprint"], "request_id": r["request_id"]})


def main(argv=None):
    p = argparse.ArgumentParser(prog="pkictl", description="Dhrubotara lab PKI operator tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("bootstrap", help="build the whole lab PKI from scratch")
    s.add_argument("--force", action="store_true", help="wipe an existing lab first")
    s.set_defaults(f=cmd_bootstrap)

    s = sub.add_parser("operator-enroll", help="enroll a registered operator (trusted local setup)")
    s.add_argument("--name", required=True)
    s.add_argument("--reset", action="store_true", help="replace lost credentials from the trusted lab computer")
    s.set_defaults(f=cmd_operator_enroll)

    s = sub.add_parser("keygen", help="generate key + CSR on a host")
    s.add_argument("--host-dir", required=True)
    s.add_argument("--basename", required=True)
    s.add_argument("--type", default="ec-p256", choices=["ec-p256", "ec-p384", "rsa-3072", "rsa-4096"])
    s.add_argument("--cn", required=True)
    s.add_argument("--san-type", default="dns", choices=["dns", "email", "none"])
    s.add_argument("--ou")
    s.set_defaults(f=cmd_keygen)

    s = sub.add_parser("request", help="submit an issuance request (RA)")
    s.add_argument("--profile", required=True, choices=[k for k, v in policy.PROFILES.items() if v.requestable])
    s.add_argument("--csr", required=True)
    s.add_argument("--channel", default="ticket")
    s.add_argument("--urgent", action="store_true")
    s.add_argument("--reason")
    s.set_defaults(f=cmd_request)

    s = sub.add_parser("revoke-request", help="submit a revocation request")
    s.add_argument("--serial", required=True)
    s.add_argument("--reason", default="unspecified", choices=sorted(ca.REASONS))
    s.add_argument("--channel", default="ticket")
    s.add_argument("--urgent", action="store_true")
    s.set_defaults(f=cmd_revoke_request)

    s = sub.add_parser("key-release-request", help="(always refused) request a private key")
    s.add_argument("--what", required=True)
    s.add_argument("--channel", default="phone")
    s.set_defaults(f=cmd_key_release)

    s = sub.add_parser("approve", help="approve a request after out-of-band verification")
    s.add_argument("--id", type=int, required=True)
    s.add_argument("--oob", required=True, help="call-back reference to the PRE-REGISTERED contact")
    s.set_defaults(f=cmd_approve)

    s = sub.add_parser("execute", help="CA operator executes an approved request")
    s.add_argument("--id", type=int, required=True)
    s.add_argument("--out", help="write issued certificate (+chain) here")
    s.set_defaults(f=cmd_execute)

    s = sub.add_parser("renew", help="stage a renewal (new key) for a deployed certificate")
    s.add_argument("--host-dir", required=True)
    s.add_argument("--basename", required=True)
    s.set_defaults(f=cmd_renew)

    s = sub.add_parser("install", help="install an executed renewal on its host")
    s.add_argument("--host-dir", required=True)
    s.add_argument("--basename", required=True)
    s.add_argument("--id", type=int, required=True)
    s.set_defaults(f=cmd_install)

    sub.add_parser("list", help="list certificates").set_defaults(f=cmd_list)
    sub.add_parser("requests", help="list RA requests").set_defaults(f=cmd_requests)
    s = sub.add_parser("show", help="certificate details (no private data)")
    s.add_argument("serial")
    s.set_defaults(f=cmd_show)
    sub.add_parser("crl", help="re-publish the issuing-CA CRL").set_defaults(f=cmd_crl)
    sub.add_parser("root-crl", help="sign the root CRL (root key!)").set_defaults(f=cmd_root_crl)
    sub.add_parser("monitor", help="EX4: verify transparency log + policy").set_defaults(f=cmd_monitor)
    s = sub.add_parser("expiry", help="expiry scan with alerts")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(f=cmd_expiry)
    s = sub.add_parser("alerts", help="show recent alerts")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(f=cmd_alerts)

    s = sub.add_parser("break-glass-issue", help="DANGEROUS: issue bypassing RA (always alerted)")
    s.add_argument("--csr", required=True)
    s.add_argument("--profile", required=True, choices=list(policy.PROFILES))
    s.add_argument("--why", required=True)
    s.add_argument("--days", type=int)
    s.add_argument("--out")
    s.set_defaults(f=cmd_break_glass)

    s = sub.add_parser("ack", help="acknowledge a reviewed monitor finding")
    s.add_argument("--serial", required=True)
    s.add_argument("--why", required=True)
    s.set_defaults(f=cmd_ack)

    a = p.parse_args(argv)
    try:
        a.f(a)
    except (ra.RAError, policy.PolicyError) as e:
        sys.exit(f"REFUSED: {e}")


if __name__ == "__main__":
    main()
