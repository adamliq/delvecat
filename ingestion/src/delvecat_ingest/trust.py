"""Which certificate authorities a connection to another stack trusts: the same for the
connection test and for imports, so the two never disagree.

Three stores, in this order: the public CAs shipped with certifi, the operating system's
own (where a company adds its internal CA), and the CA file this Splunk's server.conf
names in ``[sslConfig] sslRootCAPath`` (read, never changed), which stacks signed by the
same internal or Splunk-issued CA share. Splunk's default CA (SplunkCommonCA, shipped with
every Splunk and so with its key) is never trusted: anyone could sign a certificate it
accepts.
"""

from __future__ import annotations

import os
import re
import ssl
from typing import Any

STORES = ("public", "system", "stack")
STORE_LABELS = {
    "public": "the public certificate authorities (certifi)",
    "system": "this server's operating system certificate store",
    "stack": "this Splunk's sslRootCAPath (server.conf)",
}
# The CA every Splunk ships with: its key is in every installation.
_DEFAULT_SPLUNK_CA = "SplunkCommonCA"
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
MAX_CA_FILE = 5_000_000


def splunk_root_ca(local: Any) -> str | None:
    """The CA file this Splunk's server.conf names (``[sslConfig] sslRootCAPath``, with
    $SPLUNK_HOME filled in), when it exists; None otherwise, or when the caller may not
    read server.conf. ``local`` is a read-only transport to this splunkd."""
    try:
        data = local.get("/services/configs/conf-server/sslConfig")
        content = ((data or {}).get("entry") or [{}])[0].get("content") or {}
    except Exception:  # noqa: BLE001 - not readable by this person: no stack CA
        return None
    path = str(content.get("sslRootCAPath") or "").strip()
    if not path:
        return None
    home = os.environ.get("SPLUNK_HOME", "")
    path = path.replace("$SPLUNK_HOME", home).replace("${SPLUNK_HOME}", home)
    return path if os.path.isfile(path) else None


def _subject_cn(cadata: str) -> str:
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.load_verify_locations(cadata=cadata)
    for cert in probe.get_ca_certs():
        for rdn in cert.get("subject", ()):
            # Each part is a (name, value) pair; typeshed types it loosely, so it is checked.
            for pair in rdn:
                if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == "commonName":
                    return str(pair[1])
    return ""


def _stack_cas(ca_file: str | None) -> list[str]:
    """The certificates of ``ca_file`` (PEM) other than Splunk's default CA."""
    if not ca_file:
        return []
    try:
        with open(ca_file, encoding="ascii", errors="replace") as f:
            text = f.read(MAX_CA_FILE)
    except OSError:
        return []
    kept = []
    for block in _PEM.findall(text):
        try:
            if _subject_cn(block) != _DEFAULT_SPLUNK_CA:
                kept.append(block)
        except (ssl.SSLError, ValueError):
            continue  # not a certificate this Python can read: left out
    return kept


def _load(ctx: ssl.SSLContext, store: str, ca_file: str | None) -> bool:
    """Add one store's CAs to ``ctx``; whether it had any."""
    if store == "public":
        try:
            import certifi
        except ImportError:
            return False
        ctx.load_verify_locations(cafile=certifi.where())
        return True
    if store == "system":
        # Splunk's own Python names a CA file it does not ship (SSL_CERT_FILE): one named
        # there is used only when it exists (as transport.tls_verify does).
        cafile = os.environ.get("SSL_CERT_FILE")
        if cafile and os.path.isfile(cafile):
            ctx.load_verify_locations(cafile=cafile)
        capath = os.environ.get("SSL_CERT_DIR")
        if capath and os.path.isdir(capath):
            ctx.load_verify_locations(capath=capath)
        ctx.set_default_verify_paths()
        return True
    blocks = _stack_cas(ca_file)
    for block in blocks:
        ctx.load_verify_locations(cadata=block)
    return bool(blocks)


def context(
    verify: bool = True, ca_file: str | None = None, stores: tuple[str, ...] = STORES
) -> ssl.SSLContext:
    """A client TLS context that trusts ``stores`` (all three by default), or, with
    ``verify`` off, checks nothing (for a test only)."""
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    # Not create_default_context, which loads the system's CAs whatever is asked: each
    # store is added on its own, so a connection can be tried with one store at a time.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    for store in stores:
        try:
            _load(ctx, store, ca_file)
        except (ssl.SSLError, OSError):
            continue  # a store that cannot be read trusts nothing
    return ctx


def has_store(store: str, ca_file: str | None) -> bool:
    """Whether ``store`` has any CA to trust (the stack store only with a CA file)."""
    return store != "stack" or bool(_stack_cas(ca_file))
