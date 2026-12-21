"""Provision one already authorized, disposable J1 test identity. Source only.

Never installs software, starts a browser/gateway, joins a network, or touches
the host trust store. The caller has reserved the exact private job generation
and owns startup and quiescence. Configuration contains a native password hash,
not its random password; the latter is consumed once in this process only.
"""
from base64 import b64encode
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from re import fullmatch
import os
import shutil
import stat
import subprocess
import sys
import time
from secrets import token_bytes, token_urlsafe
from threading import RLock

from j1_recipe_common import canonical, canonical_dir, digest, openssl_owner, read_file, write_once
from recipe_runner import ACK_SCENARIO, Job, Plan, Refused, _hex

_CERTUTIL = Path("/usr/bin/certutil")
_FORBIDDEN = "J1_TEST_IDENTITY_NOT_ADMITTED"


def _need(condition):
    if not condition:
        raise Refused(_FORBIDDEN)


def _path_identity(path, *, folder=False):
    st = path.lstat()
    _need(path.resolve(strict=True) == path and st.st_uid == os.geteuid())
    if folder:
        _need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700)
    else:
        _need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1)
    return st.st_dev, st.st_ino


def _system_certutil(expected):
    _need(_hex(expected))
    st = _CERTUTIL.lstat()
    _need(_CERTUTIL.resolve(strict=True) == _CERTUTIL and stat.S_ISREG(st.st_mode)
          and st.st_uid == 0 and not st.st_mode & 0o022 and st.st_mode & 0o111
          and digest(read_file(_CERTUTIL, 4_000_000, private=False)) == expected)


def _open_identity_paths(job_root, job):
    root = canonical_dir(job_root,own=True)
    _need(root.name == job.id)
    profile = canonical_dir(root/"profile",own=True)
    uds = canonical_dir(root/"uds",own=True)
    oshome = canonical_dir(root/"oshome",own=True)
    # Document inputs use an independent preparation step. Leave durable
    # untouched, but require that the real job owner reserved that exact root.
    canonical_dir(root/"durable",own=True)
    firefox = root/"firefox-profile"
    _need(not any(profile.iterdir()) and not any(uds.iterdir())
          and not any(oshome.iterdir()) and not os.path.lexists(firefox))
    return root, profile, uds, oshome, firefox


def _mint_recipe_tls(dns, job_id, *, now_utc, not_after_utc):
    """Existing cryptography library; ephemeral CA private key never serialized."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    before = datetime.fromtimestamp(now_utc - 10,timezone.utc)
    after = datetime.fromtimestamp(not_after_utc,timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"JARVIS J1 recipe "+job_id)])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,dns)])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(before).not_valid_after(after)
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,
                 key_encipherment=False,data_encipherment=False,key_agreement=False,
                 key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
          .sign(ca_key,hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(before).not_valid_after(after)
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]),critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                  key_encipherment=False,data_encipherment=False,key_agreement=False,
                  key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
            .sign(ca_key,hashes.SHA256()))
    del ca_key
    leaf.verify_directly_issued_by(ca)
    return (ca.public_bytes(serialization.Encoding.PEM), leaf.public_bytes(serialization.Encoding.PEM),
            leaf_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()),
            ca.fingerprint(hashes.SHA256()).hex(),leaf.fingerprint(hashes.SHA256()).hex())


def _private_nss_import(firefox, home, ca_file, ca_pin, *, nickname, certutil_pin, current):
    """Open and trust only the new recipe CA in the exact in-place Firefox profile."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    _need(_path_identity(firefox,folder=True) and not any(firefox.iterdir()))
    db = "sql:"+str(firefox)

    def invoke(args, *, read=False):
        _need(current())
        _system_certutil(certutil_pin)
        # No inherited NSS/HOME/config env, no stdout/stderr with sensitive
        # fields, no path selected by a chat or browser.
        p = subprocess.run([str(_CERTUTIL), *args],cwd=firefox,
              env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(home)},
              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE if read else subprocess.DEVNULL,
              stderr=subprocess.DEVNULL,timeout=6,check=False,umask=0o077,close_fds=True)
        _need(p.returncode == 0)
        if read:
            _need(type(p.stdout) is bytes and 0 < len(p.stdout) <= 16_384)
        return p.stdout

    invoke(["-N","-d",db,"--empty-password"])
    invoke(["-A","-d",db,"-n",nickname,"-t","C,,","-i",str(ca_file)])
    listing = invoke(["-L","-d",db],read=True).decode("ascii")
    entries=[]
    for line in listing.splitlines():
        row=fullmatch(r"\s*(\S.*?)\s+([A-Za-z]*,[A-Za-z]*,[A-Za-z]*)\s*",line)
        if row is not None:
            entries.append(row.groups())
    _need(entries == [(nickname,"C,,")] and (firefox/"cert9.db").is_file())
    exact = x509.load_pem_x509_certificate(invoke(["-L","-d",db,"-n",nickname,"-a"],read=True))
    _need(exact.fingerprint(hashes.SHA256()).hex() == ca_pin)


@dataclass(frozen=True)
class J1PreparedIdentity:
    firefox_profile: Path
    tls_leaf_sha256: str
    tls_ca_sha256: str
    test_basic_subject: str
    python_executable_sha256: str
    documentary_public_pins: tuple[tuple[str,str], ...]
    not_after_utc: int
    test_login: object = field(repr=False)
    retire_login: object = field(repr=False)
    close: object = field(repr=False)

    def launch_kwargs(self):
        return dict(test_basic_subject=self.test_basic_subject,
                    python_executable_sha256=self.python_executable_sha256,
                    tls_leaf_sha256=self.tls_leaf_sha256,
                    documentary_public_sha256=dict(self.documentary_public_pins),
                    not_after_utc=self.not_after_utc)


def prepare_private_j1_identity(plan,job,job_root,*,still_authorized,not_after_utc,
                                expected_python_sha256,expected_certutil_sha256):
    """The owner calls before start, after the exact J1 job is independently authorized.

    still_authorized(plan, job, canonical_job_root) must check the *same* private
    job's current authorization and confined operator. At login it must include
    the existing transport/WebDriver scope and private command logging disabled.
    Never pass a browser-derived parameter as this port. Unknown or partial
    preparations must not be used, overwritten or restarted in place.
    """
    now = int(time.time())
    _need(type(plan) is Plan and type(job) is Job and job.scenario == ACK_SCENARIO
          and ACK_SCENARIO in plan.cases and job.scope_pin == plan.sha256
          and job.actor in plan.actors and _hex(job.id,32)
          and fullmatch(r"recette-[a-z0-9-]{3,48}",plan.namespace)
          and not plan.namespace.startswith("recette-c1-")
          and fullmatch(r"https://j1-[a-f0-9]{12}\.offline\.ts\.net",plan.origin)
          and type(not_after_utc) is int and now + 15 <= not_after_utc <= min(
              job.expires_utc,now + plan.run_timeout_s,now + 240)
          and _hex(expected_python_sha256) and _hex(expected_certutil_sha256)
          and callable(still_authorized) and isinstance(job_root,Path))
    root, profile, uds, home, firefox = _open_identity_paths(job_root,job)
    root_id, profile_id, uds_id, home_id = tuple(
        _path_identity(p,folder=True) for p in (root,profile,uds,home))
    deadline = time.monotonic() + (not_after_utc - time.time())
    hard_deadline = not_after_utc

    def roots_current():
        return (root_id,profile_id,uds_id,home_id) == tuple(
            _path_identity(p,folder=True) for p in (root,profile,uds,home))

    def current():
        try:
            return (roots_current() and time.monotonic() < deadline and time.time() < hard_deadline
                    and still_authorized(plan,job,root) is True)
        except (OSError,ValueError,TypeError,RuntimeError,Refused):
            return False

    _need(current())
    python = Path(sys.executable).resolve(strict=True)
    _need(digest(read_file(python,150_000_000,private=False)) == expected_python_sha256)
    openssl_owner()             # same trusted tool gate as the native launcher
    _system_certutil(expected_certutil_sha256)

    from plugins.dashboard_auth.basic import hash_password
    from gateway.webapp_listener import TOKEN_PATH
    from jarvis.factual_local_authority import prepare_keys_only
    from recipe_browser import TestLogin

    _need(TOKEN_PATH == Path("webapp")/"session-token")
    subject = "recette-" + job.id
    password = bytearray(token_urlsafe(32),"ascii")
    lock=RLock()
    spent=False
    def erase_password():
        password[:] = b"\x00"*len(password)
        password.clear()

    try:
        # CA private key remains in RAM inside _mint_recipe_tls. The only TLS
        # key persisted is the leaf the exact native UDS needs.
        ca, leaf, tls_key, ca_pin, leaf_pin = _mint_recipe_tls(
            plan.origin[8:],job.id,now_utc=now,not_after_utc=not_after_utc)
        _need(current())
        certfile, keyfile, cafile = uds/"tls-cert.pem", uds/"tls-key.pem", uds/"recipe-ca.pem"
        write_once(certfile,leaf)
        write_once(keyfile,tls_key)
        del tls_key
        write_once(cafile,ca)
        firefox.mkdir(mode=0o700,exist_ok=False)
        firefox_id = _path_identity(firefox,folder=True)
        _private_nss_import(firefox,home,cafile,ca_pin,nickname="jarvis-j1-ca-"+job.id[:12],
                           certutil_pin=expected_certutil_sha256,current=current)
        _need(current())
        webapp = profile/TOKEN_PATH.parent
        webapp.mkdir(mode=0o700,exist_ok=False)
        _path_identity(webapp,folder=True)
        tokenfile = profile/TOKEN_PATH
        write_once(tokenfile,(token_urlsafe(32)+"\n").encode("ascii"))
        configfile = profile/"config.yaml"
        config = {"dashboard":{"basic_auth":{
            "username":subject,"password_hash":hash_password(password.decode("ascii")),
            "secret":b64encode(token_bytes(32)).decode("ascii"),
            "session_ttl_seconds":min(240,not_after_utc-now),
        }}}
        # Canonical JSON, accepted by native YAML loader and launcher. No
        # dotenv, env override, plaintext password, shell expansion or log.
        write_once(configfile,canonical(config)+b"\n")
        del config
        _need(current())
        keys = prepare_keys_only(profile)
        _need(type(keys) is dict and keys.get("state") == "PREPARED_DISABLED"
              and type(keys.get("public_sha256")) is dict
              and set(keys["public_sha256"]) == {"owner","recipient"}
              and all(_hex(v) for v in keys["public_sha256"].values())
              and keys["public_sha256"]["owner"] != keys["public_sha256"]["recipient"])
        authority_dir = profile/"jarvis-document-authority"
        key_dir_id = _path_identity(authority_dir,folder=True)
        secret_paths = (tokenfile,configfile,keyfile,authority_dir/"owner.pem",authority_dir/"recipient.pem")
        originals = {p:_path_identity(p) for p in secret_paths}
        token_dir_id = _path_identity(webapp,folder=True)
        _need(current())
    except Exception:
        erase_password()
        # The broker owns disposal of a failed, partial disabled generation.
        # An absent return value is not a prepared identity or a retry signal.
        raise Refused(_FORBIDDEN) from None

    def test_login(asked_plan,asked_job):
        nonlocal spent
        with lock:
            if (spent or asked_plan is not plan or asked_job is not job or not current()
                    or _path_identity(firefox,folder=True) != firefox_id
                    or _path_identity(configfile) != originals[configfile]):
                raise Refused(_FORBIDDEN)
            spent=True
            try:
                return TestLogin(plan.namespace,subject,password.decode("ascii"))
            finally:
                erase_password()

    def retire_login():
        nonlocal spent
        with lock:
            spent=True
            erase_password()  # best effort local buffer; not a Python/driver RAM wipe

    def close(*, independently_quiesced):
        """Remove only test secrets after both real processes and generation are retired.

        independently_quiesced(plan,job,root) is the existing supervisor's
        independent proof, not a browser return, expired time or signal alone.
        The real stores, archives, receipts and documentary public pins stay.
        A lost or ambiguous witness only retires the in-memory password.
        """
        retire_login()
        try:
            if (not callable(independently_quiesced) or independently_quiesced(plan,job,root) is not True
                    or not roots_current() or _path_identity(firefox,folder=True) != firefox_id
                    or _path_identity(webapp,folder=True) != token_dir_id
                    or _path_identity(authority_dir,folder=True) != key_dir_id
                    or not shutil.rmtree.avoids_symlink_attacks
                    or any(_path_identity(p) != old for p,old in originals.items())):
                return False
            for path in secret_paths:
                path.unlink()
            shutil.rmtree(firefox)  # only this originally owned disposable root
            return True
        except (OSError,ValueError,TypeError,RuntimeError,Refused):
            return False

    return J1PreparedIdentity(firefox,leaf_pin,ca_pin,subject,expected_python_sha256,
                             tuple(sorted(keys["public_sha256"].items())),not_after_utc,
                             test_login,retire_login,close)
