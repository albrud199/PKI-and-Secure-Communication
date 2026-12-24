"""Local operator authentication for the educational lab.

The lab stores encrypted TOTP seeds and password hashes in the issuing-CA
database. Production deployments should use an external identity provider.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hmac
from dataclasses import dataclass
from typing import NoReturn

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from werkzeug.security import check_password_hash, generate_password_hash

from . import logutil, ra, settings, store

UTC = dt.timezone.utc
MAX_FAILURES = 5
LOCK_SECONDS = 300


class AuthenticationError(Exception):
    """Raised when an operator cannot be authenticated."""


@dataclass(frozen=True)
class Identity:
    name: str
    roles: frozenset[str]


def _fernet() -> Fernet:
    return Fernet(settings.secret("OPERATOR_VAULT"))


def enroll_operator(name: str, password: str, *, totp_secret: str | None = None,
                    reset: bool = False) -> tuple[str, str]:
    """Enroll or locally reset a registered operator; returns a provisioning URI once."""
    if name not in ra.operators():
        raise ValueError(f"{name!r} is not a registered lab operator")
    if len(password) < 12:
        raise ValueError("operator passwords must be at least 12 characters")
    if totp_secret is None:
        totp_secret = pyotp.random_base32()
    try:
        base64.b32decode(totp_secret + "=" * (-len(totp_secret) % 8), casefold=True)
    except (ValueError, binascii.Error) as e:
        raise ValueError("invalid TOTP secret") from e
    now = dt.datetime.now(UTC).isoformat()
    encrypted_secret = _fernet().encrypt(totp_secret.encode("ascii"))
    with store.connect(immediate=True) as con:
        existing = con.execute("SELECT 1 FROM operator_credentials WHERE operator=?", (name,)).fetchone()
        if existing and not reset:
            raise ValueError(f"{name!r} is already enrolled")
        if existing:
            con.execute(
                "UPDATE operator_credentials SET password_hash=?,totp_secret=?,enabled=1,failed_attempts=0,"
                "locked_until=NULL,last_totp_counter=-1,updated_at=? WHERE operator=?",
                (generate_password_hash(password, method="scrypt"), encrypted_secret, now, name),
            )
        else:
            con.execute(
                "INSERT INTO operator_credentials(operator,password_hash,totp_secret,created_at,updated_at) "
                "VALUES(?,?,?,?,?)",
                (name, generate_password_hash(password, method="scrypt"), encrypted_secret, now, now),
            )
    logutil.log("operator_auth", "operator-reset" if existing else "operator-enrolled", operator=name)
    uri = pyotp.TOTP(totp_secret).provisioning_uri(name=name, issuer_name="Dhrubotara PKI Lab")
    return uri, totp_secret


def _record_failure(name: str) -> None:
    now = dt.datetime.now(UTC)
    with store.connect(immediate=True) as con:
        row = con.execute(
            "SELECT failed_attempts,locked_until FROM operator_credentials WHERE operator=?", (name,)
        ).fetchone()
        if row is None:
            return
        locked_until = dt.datetime.fromisoformat(row["locked_until"]) if row["locked_until"] else None
        failures = row["failed_attempts"] if not locked_until or locked_until > now else 0
        failures += 1
        lock_value = (now + dt.timedelta(seconds=LOCK_SECONDS)).isoformat() if failures >= MAX_FAILURES else None
        con.execute(
            "UPDATE operator_credentials SET failed_attempts=?,locked_until=?,updated_at=? WHERE operator=?",
            (failures, lock_value, now.isoformat(), name),
        )


def _fail(name: str, *, increment: bool = True) -> NoReturn:
    if increment:
        _record_failure(name)
    logutil.log("operator_auth", "operator-login-failed", operator=name)
    raise AuthenticationError("Invalid operator credentials or authentication code.")


def authenticate(name: str, password: str, code: str) -> Identity:
    """Validate password and a fresh TOTP code; reject reused codes and lockouts."""
    now = dt.datetime.now(UTC)
    with store.connect() as con:
        row = con.execute("SELECT * FROM operator_credentials WHERE operator=?", (name,)).fetchone()
    if row is None or not row["enabled"]:
        _fail(name)
    if row["locked_until"]:
        locked_until = dt.datetime.fromisoformat(row["locked_until"])
        if locked_until > now:
            _fail(name, increment=False)
    if not check_password_hash(row["password_hash"], password):
        _fail(name)
    if len(code) != 6 or not code.isdigit():
        _fail(name)
    try:
        secret = _fernet().decrypt(row["totp_secret"]).decode("ascii")
    except InvalidToken as e:
        logutil.alert("operator-authentication", "CRITICAL",
                      "stored operator MFA secret could not be decrypted", operator=name)
        raise AuthenticationError("Operator MFA secret cannot be decrypted; contact the lab administrator.") from e
    totp = pyotp.TOTP(secret)
    base_counter = int(now.timestamp()) // totp.interval
    matched_counter = next(
        (counter for counter in range(base_counter - 1, base_counter + 2)
         if hmac.compare_digest(totp.at(counter * totp.interval), code)),
        None,
    )
    if matched_counter is None or matched_counter <= row["last_totp_counter"]:
        _fail(name)
    with store.connect(immediate=True) as con:
        current = con.execute(
            "SELECT last_totp_counter,locked_until,enabled FROM operator_credentials WHERE operator=?", (name,)
        ).fetchone()
        locked_until = dt.datetime.fromisoformat(current["locked_until"]) if current["locked_until"] else None
        if (not current["enabled"] or (locked_until and locked_until > now)
                or matched_counter <= current["last_totp_counter"]):
            replayed = True
        else:
            replayed = False
            con.execute(
                "UPDATE operator_credentials SET failed_attempts=0,locked_until=NULL,last_totp_counter=?,updated_at=? "
                "WHERE operator=?",
                (matched_counter, now.isoformat(), name),
            )
    if replayed:
        _fail(name, increment=False)
    roles = frozenset(ra.operators()[name]["roles"])
    logutil.log("operator_auth", "operator-login", operator=name)
    return Identity(name, roles)


def identity_for(name: str) -> Identity | None:
    with store.connect() as con:
        row = con.execute("SELECT enabled FROM operator_credentials WHERE operator=?", (name,)).fetchone()
    registered = ra.operators()
    if row is None or not row["enabled"] or name not in registered:
        return None
    return Identity(name, frozenset(registered[name]["roles"]))
