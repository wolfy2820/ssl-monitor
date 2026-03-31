"""Core SSL certificate analysis engine.

Performs deep inspection of SSL/TLS certificates including chain validation,
protocol enumeration, cipher grading, vulnerability detection, and HSTS analysis.
"""

from __future__ import annotations

import hashlib
import logging
import re
import socket
import ssl
import struct
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, dsa
from cryptography.x509.oid import NameOID, ExtensionOID
from OpenSSL import SSL, crypto

from models import (
    AlertLevel,
    CertificateChainLink,
    CertificateIssuer,
    CertificateSubject,
    CipherInfo,
    Grade,
    HSTSInfo,
    KeyInfo,
    KeyType,
    OCSPInfo,
    ProtocolSupport,
    SSLCheckResult,
    TLSVersion,
    TransparencyInfo,
    VulnerabilityInfo,
)

logger = logging.getLogger("ssl-monitor.checker")

# ── Known CA Mappings ────────────────────────────────────────────────────────

KNOWN_CAS: dict[str, str] = {
    "let's encrypt": "Let's Encrypt",
    "letsencrypt": "Let's Encrypt",
    "isrg": "Let's Encrypt (ISRG)",
    "digicert": "DigiCert",
    "comodo": "Comodo / Sectigo",
    "sectigo": "Comodo / Sectigo",
    "godaddy": "GoDaddy",
    "go daddy": "GoDaddy",
    "starfield": "GoDaddy (Starfield)",
    "globalsign": "GlobalSign",
    "entrust": "Entrust",
    "geotrust": "GeoTrust",
    "thawte": "Thawte",
    "rapidssl": "RapidSSL",
    "symantec": "Symantec",
    "verisign": "VeriSign",
    "amazon": "Amazon Trust Services",
    "google trust": "Google Trust Services",
    "cloudflare": "Cloudflare",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "baltimore": "Baltimore CyberTrust",
    "buypass": "Buypass",
    "certum": "Certum",
    "trustwave": "Trustwave",
    "ssl.com": "SSL.com",
    "zerossl": "ZeroSSL",
}

# ── Weak Cipher Patterns ────────────────────────────────────────────────────

WEAK_CIPHER_PATTERNS: list[tuple[str, str]] = [
    ("RC4", "RC4 is broken — known plaintext recovery attacks"),
    ("DES-CBC3", "3DES is deprecated — vulnerable to Sweet32"),
    ("DES-CBC", "DES is obsolete — 56-bit key trivially brutable"),
    ("NULL", "NULL cipher provides zero encryption"),
    ("EXPORT", "EXPORT ciphers use intentionally weakened keys"),
    ("anon", "Anonymous cipher — no authentication"),
    ("ADH", "Anonymous Diffie-Hellman — no server authentication"),
    ("AECDH", "Anonymous ECDH — no server authentication"),
    ("MD5", "MD5 is broken for cryptographic use"),
    ("SEED", "SEED cipher is non-standard and rarely audited"),
    ("IDEA", "IDEA is deprecated"),
    ("CAMELLIA", "CAMELLIA — non-preferred cipher"),
]

# ── Deprecated Protocol Versions ─────────────────────────────────────────────

DEPRECATED_PROTOCOLS: set[str] = {"SSLv3", "TLSv1.0", "TLSv1.1"}

# ── Default Timeout ──────────────────────────────────────────────────────────

DEFAULT_TIMEOUT: int = 10


# ── Helper Functions ─────────────────────────────────────────────────────────

def _oid_value(name_attrs: x509.Name, oid: x509.ObjectIdentifier) -> Optional[str]:
    """Extract a single attribute value from an x509 Name by OID."""
    attrs = name_attrs.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else None


def _identify_ca(org: Optional[str], cn: Optional[str]) -> Optional[str]:
    """Match issuer organization/CN against known CA database."""
    for field in (org, cn):
        if not field:
            continue
        lower = field.lower()
        for pattern, ca_name in KNOWN_CAS.items():
            if pattern in lower:
                return ca_name
    return None


def _format_dt(dt: Optional[datetime]) -> Optional[str]:
    """ISO-format a datetime, returning None if input is None."""
    if dt is None:
        return None
    return dt.isoformat()


def _grade_cipher(name: str) -> tuple[bool, Optional[str]]:
    """Check a cipher name against weak patterns; return (is_weak, reason)."""
    upper = name.upper()
    for pattern, reason in WEAK_CIPHER_PATTERNS:
        if pattern.upper() in upper:
            return True, reason
    return False, None


def _days_until(expiry: datetime) -> int:
    """Calculate days from now until expiry datetime."""
    now = datetime.now(timezone.utc)
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    delta = expiry - now
    return delta.days


def _resolve_ip(hostname: str) -> Optional[str]:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


# ── Certificate Chain Retrieval ──────────────────────────────────────────────

def _fetch_certificate_chain(
    hostname: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT
) -> tuple[Optional[list[crypto.X509]], Optional[str]]:
    """
    Connect via pyOpenSSL to retrieve the full certificate chain.
    Returns (chain_list, negotiated_cipher_name) or raises on failure.
    """
    chain: Optional[list[crypto.X509]] = None
    cipher_name: Optional[str] = None

    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_options(
        SSL.OP_NO_SSLv2 | SSL.OP_NO_SSLv3
    )
    ctx.set_default_verify_paths()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    conn = SSL.Connection(ctx, sock)
    conn.set_tlsext_host_name(hostname.encode())
    conn.set_connect_state()

    try:
        conn.connect((hostname, port))
        conn.do_handshake()
        chain = conn.get_peer_cert_chain()
        cipher_name = conn.get_cipher_name()
    finally:
        try:
            conn.shutdown()
        except Exception:
            pass
        conn.close()
        sock.close()

    return chain, cipher_name


def _fetch_leaf_stdlib(
    hostname: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT
) -> tuple[ssl.SSLSocket, dict[str, Any]]:
    """
    Connect via stdlib ssl to get the leaf cert dict and the SSLSocket
    for protocol/cipher introspection.
    """
    context = ssl.create_default_context()
    conn = context.wrap_socket(
        socket.create_connection((hostname, port), timeout=timeout),
        server_hostname=hostname,
    )
    cert_dict = conn.getpeercert()
    return conn, cert_dict


# ── Protocol Probing ─────────────────────────────────────────────────────────

_PROTOCOL_MAP: dict[str, int] = {}

# Build protocol map from available ssl attributes
for _attr, _label in [
    ("PROTOCOL_TLS", "TLSv1.2"),  # fallback; real version checked via conn
]:
    if hasattr(ssl, _attr):
        _PROTOCOL_MAP[_label] = getattr(ssl, _attr)


def _probe_protocol(
    hostname: str, port: int, protocol_const: int, timeout: int = DEFAULT_TIMEOUT
) -> bool:
    """Attempt a connection using a specific protocol version."""
    try:
        ctx = ssl.SSLContext(protocol_const)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname):
                return True
    except Exception:
        return False


def _detect_protocols(
    hostname: str, port: int, timeout: int = DEFAULT_TIMEOUT
) -> list[ProtocolSupport]:
    """
    Detect which TLS protocol versions are supported by the server.
    Uses pyOpenSSL context flags for controlled version testing.
    """
    results: list[ProtocolSupport] = []
    protocol_tests = [
        (TLSVersion.TLS_1_0, SSL.TLSv1_METHOD if hasattr(SSL, "TLSv1_METHOD") else None),
        (TLSVersion.TLS_1_1, SSL.TLSv1_1_METHOD if hasattr(SSL, "TLSv1_1_METHOD") else None),
        (TLSVersion.TLS_1_2, SSL.TLSv1_2_METHOD if hasattr(SSL, "TLSv1_2_METHOD") else None),
        (TLSVersion.TLS_1_3, None),  # Tested via stdlib
    ]

    for version, method in protocol_tests:
        supported = False
        if version == TLSVersion.TLS_1_3:
            # Test TLS 1.3 via stdlib
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((hostname, port), timeout=timeout) as raw:
                    with ctx.wrap_socket(raw, server_hostname=hostname) as wrapped:
                        supported = True
            except Exception:
                supported = False
        elif method is not None:
            try:
                ctx = SSL.Context(method)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                conn = SSL.Connection(ctx, sock)
                conn.set_tlsext_host_name(hostname.encode())
                conn.set_connect_state()
                conn.connect((hostname, port))
                conn.do_handshake()
                supported = True
                try:
                    conn.shutdown()
                except Exception:
                    pass
                conn.close()
                sock.close()
            except Exception:
                supported = False

        is_deprecated = version.value in DEPRECATED_PROTOCOLS
        results.append(
            ProtocolSupport(
                version=version,
                supported=supported,
                is_deprecated=is_deprecated,
            )
        )

    return results


# ── Cipher Enumeration ───────────────────────────────────────────────────────

def _enumerate_ciphers(
    hostname: str, port: int, timeout: int = DEFAULT_TIMEOUT
) -> list[CipherInfo]:
    """
    Enumerate available cipher suites by connecting and inspecting
    the shared ciphers list.
    """
    ciphers: list[CipherInfo] = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as conn:
                shared = conn.shared_ciphers()
                if shared:
                    for name, proto, bits in shared:
                        is_weak, reason = _grade_cipher(name)
                        ciphers.append(
                            CipherInfo(
                                name=name,
                                bits=bits,
                                protocol=proto,
                                is_weak=is_weak,
                                weakness_reason=reason,
                            )
                        )
                # Also capture the negotiated cipher
                negotiated = conn.cipher()
                if negotiated and not any(c.name == negotiated[0] for c in ciphers):
                    is_weak, reason = _grade_cipher(negotiated[0])
                    ciphers.append(
                        CipherInfo(
                            name=negotiated[0],
                            bits=negotiated[2],
                            protocol=negotiated[1],
                            is_weak=is_weak,
                            weakness_reason=reason,
                        )
                    )
    except Exception as exc:
        logger.debug("Cipher enumeration failed for %s: %s", hostname, exc)

    return ciphers


# ── OCSP Stapling Check ─────────────────────────────────────────────────────

def _check_ocsp(cert: x509.Certificate) -> OCSPInfo:
    """Extract OCSP responder URL from certificate AIA extension."""
    info = OCSPInfo()
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        for desc in aia.value:
            if desc.access_method == x509.oid.AuthorityInformationAccessOID.OCSP:
                info.responder_url = desc.access_location.value
                break
    except x509.ExtensionNotFound:
        pass
    return info


def _check_ocsp_stapling(
    hostname: str, port: int, timeout: int = DEFAULT_TIMEOUT
) -> bool:
    """
    Attempt to detect OCSP stapling support by requesting status
    during the TLS handshake via pyOpenSSL.
    """
    try:
        ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
        ctx.set_default_verify_paths()

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        conn = SSL.Connection(ctx, sock)
        conn.set_tlsext_host_name(hostname.encode())
        conn.request_ocsp()
        conn.set_connect_state()
        conn.connect((hostname, port))
        conn.do_handshake()

        ocsp_resp = conn.get_tlsext_status_ocsp_resp()
        try:
            conn.shutdown()
        except Exception:
            pass
        conn.close()
        sock.close()

        return ocsp_resp is not None
    except Exception:
        return False


# ── HSTS Detection ───────────────────────────────────────────────────────────

def _check_hsts(hostname: str, timeout: int = DEFAULT_TIMEOUT) -> HSTSInfo:
    """
    Fetch headers over HTTPS and parse Strict-Transport-Security.
    """
    info = HSTSInfo()
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://{hostname}/", headers={"User-Agent": "ssl-monitor/1.0"})
            hsts_header = resp.headers.get("strict-transport-security", "")
            if hsts_header:
                info.enabled = True
                # Parse max-age
                match = re.search(r"max-age=(\d+)", hsts_header, re.IGNORECASE)
                if match:
                    info.max_age = int(match.group(1))
                info.include_subdomains = "includesubdomains" in hsts_header.lower()
                info.preload = "preload" in hsts_header.lower()
    except Exception as exc:
        logger.debug("HSTS check failed for %s: %s", hostname, exc)
    return info


def _check_hsts_preload(hostname: str, timeout: int = DEFAULT_TIMEOUT) -> Optional[bool]:
    """
    Query the HSTS preload list API (hstspreload.org) to check
    whether the domain is on the Chromium preload list.
    """
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(
                f"https://hstspreload.org/api/v2/status?domain={hostname}"
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("status") == "preloaded"
    except Exception as exc:
        logger.debug("HSTS preload check failed for %s: %s", hostname, exc)
    return None


# ── Certificate Transparency ─────────────────────────────────────────────────

def _check_ct(cert: x509.Certificate) -> TransparencyInfo:
    """
    Check for embedded Signed Certificate Timestamps (SCTs)
    in the certificate's SCT list extension.
    """
    info = TransparencyInfo()
    try:
        sct_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS
        )
        scts = sct_ext.value
        if scts:
            info.has_embedded_scts = True
            info.sct_count = len(scts)
            for sct in scts:
                log_id = hashlib.sha256(sct.log_id).hexdigest()[:16]
                info.log_ids.append(log_id)
    except (x509.ExtensionNotFound, Exception):
        pass
    return info


# ── Certificate Pinning Detection ────────────────────────────────────────────

def _check_pinning(hostname: str, timeout: int = DEFAULT_TIMEOUT) -> bool:
    """
    Check for Public-Key-Pins or Public-Key-Pins-Report-Only headers.
    (Deprecated but still seen in the wild.)
    """
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://{hostname}/", headers={"User-Agent": "ssl-monitor/1.0"})
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            return (
                "public-key-pins" in headers_lower
                or "public-key-pins-report-only" in headers_lower
            )
    except Exception:
        return False


# ── Heartbleed Indicator ─────────────────────────────────────────────────────

def _check_heartbleed_indicator(
    hostname: str, timeout: int = DEFAULT_TIMEOUT
) -> tuple[bool, Optional[str]]:
    """
    Check server headers for OpenSSL version strings that may indicate
    Heartbleed vulnerability (OpenSSL 1.0.1 through 1.0.1f).
    Returns (possibly_vulnerable, openssl_version).
    """
    openssl_version: Optional[str] = None
    possibly_vulnerable = False
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=False) as client:
            resp = client.get(f"https://{hostname}/", headers={"User-Agent": "ssl-monitor/1.0"})
            server_header = resp.headers.get("server", "")
            match = re.search(r"OpenSSL[/ ](\d+\.\d+\.\d+\w*)", server_header, re.IGNORECASE)
            if match:
                openssl_version = match.group(1)
                # Heartbleed affects 1.0.1 through 1.0.1f
                hb_match = re.match(r"1\.0\.1([a-f]?)$", openssl_version)
                if hb_match:
                    possibly_vulnerable = True
    except Exception:
        pass
    return possibly_vulnerable, openssl_version


# ── Key Analysis ─────────────────────────────────────────────────────────────

def _analyze_key(cert: x509.Certificate) -> KeyInfo:
    """Analyze the certificate's public key for type, size, and weakness."""
    pub = cert.public_key()
    info = KeyInfo()

    if isinstance(pub, rsa.RSAPublicKey):
        info.type = KeyType.RSA
        info.size = pub.key_size
        if info.size < 2048:
            info.is_weak = True
            info.weakness_reason = f"RSA key size {info.size} bits is below 2048-bit minimum"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        info.type = KeyType.EC
        info.size = pub.key_size
        info.curve = pub.curve.name
        if info.size < 256:
            info.is_weak = True
            info.weakness_reason = f"EC key size {info.size} bits is below 256-bit minimum"
    elif isinstance(pub, dsa.DSAPublicKey):
        info.type = KeyType.DSA
        info.size = pub.key_size
        info.is_weak = True
        info.weakness_reason = "DSA keys are deprecated for TLS certificates"
    else:
        info.type = KeyType.UNKNOWN
        info.is_weak = True
        info.weakness_reason = "Unknown key type"

    return info


# ── Self-Signed Detection ───────────────────────────────────────────────────

def _is_self_signed(cert: x509.Certificate) -> bool:
    """Check if a certificate is self-signed (issuer == subject)."""
    return cert.issuer == cert.subject


# ── Wildcard Detection ───────────────────────────────────────────────────────

def _is_wildcard(san_list: list[str], cn: Optional[str]) -> bool:
    """Check if any SAN or the CN is a wildcard."""
    targets = san_list + ([cn] if cn else [])
    return any(name.startswith("*.") for name in targets)


# ── Chain Parsing ────────────────────────────────────────────────────────────

def _parse_chain(chain: list[crypto.X509]) -> list[CertificateChainLink]:
    """Convert pyOpenSSL chain to our chain model."""
    links: list[CertificateChainLink] = []
    for cert in chain:
        subj = cert.get_subject()
        iss = cert.get_issuer()
        not_before = cert.get_notBefore()
        not_after = cert.get_notAfter()
        serial = cert.get_serial_number()

        subj_str = "/".join(
            f"{name.decode()}={value.decode()}"
            for name, value in subj.get_components()
        )
        iss_str = "/".join(
            f"{name.decode()}={value.decode()}"
            for name, value in iss.get_components()
        )

        links.append(
            CertificateChainLink(
                subject=subj_str,
                issuer=iss_str,
                serial_number=format(serial, "x"),
                not_before=not_before.decode() if not_before else "",
                not_after=not_after.decode() if not_after else "",
                is_self_signed=(subj_str == iss_str),
            )
        )
    return links


# ── Grading Engine ───────────────────────────────────────────────────────────

def _compute_grade(result: SSLCheckResult) -> tuple[Grade, list[str]]:
    """
    Compute an overall grade from A+ to F based on the analysis results.

    Scoring:
        Start at 100, deduct for issues.
        A+ : 100       (perfect: valid, TLS 1.3, HSTS preload, strong key, no issues)
        A  : 90-99
        B  : 80-89
        C  : 65-79
        D  : 50-64
        F  : < 50  or  any critical failure (expired, self-signed, invalid)
    """
    score = 100
    reasons: list[str] = []

    # Critical failures → instant F
    if result.expired:
        return Grade.F, ["Certificate is expired"]
    if result.error and not result.valid:
        return Grade.F, [f"Connection/validation error: {result.error}"]
    if result.is_self_signed:
        score -= 60
        reasons.append("Self-signed certificate (-60)")
    if not result.hostname_match:
        score -= 50
        reasons.append("Hostname mismatch (-50)")
    if not result.chain_valid:
        score -= 30
        reasons.append("Certificate chain incomplete or invalid (-30)")

    # Key strength
    if result.key_info and result.key_info.is_weak:
        score -= 30
        reasons.append(f"Weak key: {result.key_info.weakness_reason} (-30)")

    # Protocol penalties
    if result.protocols:
        for proto in result.protocols:
            if proto.supported and proto.is_deprecated:
                score -= 15
                reasons.append(f"Deprecated protocol {proto.version.value} supported (-15)")

        tls13_supported = any(
            p.supported and p.version == TLSVersion.TLS_1_3 for p in result.protocols
        )
        if not tls13_supported:
            score -= 5
            reasons.append("TLS 1.3 not supported (-5)")

    # Cipher penalties
    weak_cipher_count = sum(1 for c in result.available_ciphers if c.is_weak)
    if weak_cipher_count > 0:
        penalty = min(weak_cipher_count * 5, 25)
        score -= penalty
        reasons.append(f"{weak_cipher_count} weak cipher(s) available (-{penalty})")

    # HSTS bonus / penalty
    if result.hsts:
        if not result.hsts.enabled:
            score -= 5
            reasons.append("HSTS not enabled (-5)")
        elif result.hsts.preload_listed:
            score += 2  # small bonus, capped at A+
            reasons.append("HSTS preload listed (+2)")
    else:
        score -= 5
        reasons.append("HSTS not detected (-5)")

    # Certificate transparency
    if result.certificate_transparency and not result.certificate_transparency.has_embedded_scts:
        score -= 3
        reasons.append("No embedded SCTs found (-3)")

    # Expiry proximity
    if result.days_until_expiry is not None:
        if result.days_until_expiry < 7:
            score -= 20
            reasons.append(f"Certificate expires in {result.days_until_expiry} days (-20)")
        elif result.days_until_expiry < 14:
            score -= 10
            reasons.append(f"Certificate expires in {result.days_until_expiry} days (-10)")
        elif result.days_until_expiry < 30:
            score -= 5
            reasons.append(f"Certificate expires in {result.days_until_expiry} days (-5)")

    # Heartbleed indicator
    if result.vulnerabilities and result.vulnerabilities.heartbleed_possible:
        score -= 30
        reasons.append("Server may be running Heartbleed-vulnerable OpenSSL (-30)")

    # Clamp
    score = max(0, min(100, score))

    if score >= 100:
        grade = Grade.A_PLUS
    elif score >= 90:
        grade = Grade.A
    elif score >= 80:
        grade = Grade.B
    elif score >= 65:
        grade = Grade.C
    elif score >= 50:
        grade = Grade.D
    else:
        grade = Grade.F

    if not reasons:
        reasons.append("No issues detected")

    return grade, reasons


# ── Alert Level Calculation ──────────────────────────────────────────────────

def calculate_alert_level(days_until_expiry: Optional[int]) -> AlertLevel:
    """Determine the alert severity based on days until certificate expiry."""
    if days_until_expiry is None:
        return AlertLevel.WARNING
    if days_until_expiry <= 0:
        return AlertLevel.EXPIRED
    if days_until_expiry <= 3:
        return AlertLevel.CRITICAL
    if days_until_expiry <= 14:
        return AlertLevel.WARNING
    return AlertLevel.INFO


# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════════

async def check_ssl(
    domain: str,
    port: int = 443,
    timeout: int = DEFAULT_TIMEOUT,
) -> SSLCheckResult:
    """
    Perform a comprehensive SSL/TLS analysis on the given domain.

    This is the main entry point for the checker engine. It:
        1. Resolves the domain IP
        2. Connects and retrieves the certificate chain
        3. Parses the leaf certificate for subject, issuer, SANs, key info
        4. Validates the chain
        5. Probes supported protocol versions
        6. Enumerates and grades cipher suites
        7. Checks OCSP, HSTS, CT, pinning, Heartbleed indicators
        8. Computes an overall grade A+ through F

    Returns an SSLCheckResult with all findings.
    """
    result = SSLCheckResult(
        domain=domain,
        port=port,
        checked_at=datetime.now(timezone.utc).isoformat(),
    )

    # ── Step 1: Resolve IP ───────────────────────────────────────────────
    result.ip_address = _resolve_ip(domain)
    if result.ip_address is None:
        result.error = f"DNS resolution failed for {domain}"
        result.grade, result.grade_reasons = _compute_grade(result)
        return result

    # ── Step 2: Fetch certificate chain via pyOpenSSL ────────────────────
    chain: Optional[list[crypto.X509]] = None
    negotiated_cipher: Optional[str] = None
    try:
        chain, negotiated_cipher = _fetch_certificate_chain(domain, port, timeout)
    except Exception as exc:
        result.error = f"TLS connection failed: {exc}"
        result.grade, result.grade_reasons = _compute_grade(result)
        return result

    if not chain or len(chain) == 0:
        result.error = "No certificate chain received from server"
        result.grade, result.grade_reasons = _compute_grade(result)
        return result

    # ── Step 3: Parse chain ──────────────────────────────────────────────
    result.chain = _parse_chain(chain)
    result.chain_length = len(result.chain)
    result.chain_valid = result.chain_length >= 2  # leaf + at least 1 intermediate

    # ── Step 4: Convert leaf to cryptography cert for deep inspection ────
    leaf_pyo = chain[0]
    leaf_der = crypto.dump_certificate(crypto.FILETYPE_ASN1, leaf_pyo)
    leaf = x509.load_der_x509_certificate(leaf_der)

    # ── Step 5: Subject ──────────────────────────────────────────────────
    result.subject = CertificateSubject(
        common_name=_oid_value(leaf.subject, NameOID.COMMON_NAME),
        organization=_oid_value(leaf.subject, NameOID.ORGANIZATION_NAME),
        organizational_unit=_oid_value(leaf.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
        country=_oid_value(leaf.subject, NameOID.COUNTRY_NAME),
        state=_oid_value(leaf.subject, NameOID.STATE_OR_PROVINCE_NAME),
        locality=_oid_value(leaf.subject, NameOID.LOCALITY_NAME),
    )

    # ── Step 6: Issuer ───────────────────────────────────────────────────
    issuer_org = _oid_value(leaf.issuer, NameOID.ORGANIZATION_NAME)
    issuer_cn = _oid_value(leaf.issuer, NameOID.COMMON_NAME)
    result.issuer = CertificateIssuer(
        common_name=issuer_cn,
        organization=issuer_org,
        country=_oid_value(leaf.issuer, NameOID.COUNTRY_NAME),
        known_ca=_identify_ca(issuer_org, issuer_cn),
    )

    # ── Step 7: Serial & Signature ───────────────────────────────────────
    result.serial_number = format(leaf.serial_number, "x")
    result.signature_algorithm = leaf.signature_algorithm_oid._name

    # ── Step 8: Validity dates ───────────────────────────────────────────
    result.not_before = _format_dt(leaf.not_valid_before_utc)
    result.not_after = _format_dt(leaf.not_valid_after_utc)
    result.days_until_expiry = _days_until(leaf.not_valid_after_utc)
    result.expired = result.days_until_expiry <= 0

    # ── Step 9: SANs ─────────────────────────────────────────────────────
    try:
        san_ext = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        result.san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        if result.subject and result.subject.common_name:
            result.san_list = [result.subject.common_name]

    result.is_wildcard = _is_wildcard(result.san_list, result.subject.common_name if result.subject else None)

    # ── Step 10: Hostname validation ─────────────────────────────────────
    try:
        conn_stdlib, _ = _fetch_leaf_stdlib(domain, port, timeout)
        conn_stdlib.close()
        result.hostname_match = True
        result.valid = True
    except ssl.SSLCertVerificationError:
        result.hostname_match = False
        result.valid = False
    except Exception:
        # Connection succeeded earlier via pyOpenSSL; assume hostname OK if SAN matches
        result.hostname_match = domain in result.san_list or any(
            san.startswith("*.") and domain.endswith(san[1:]) for san in result.san_list
        )
        result.valid = result.hostname_match

    # ── Step 11: Key analysis ────────────────────────────────────────────
    result.key_info = _analyze_key(leaf)

    # ── Step 12: Self-signed ─────────────────────────────────────────────
    result.is_self_signed = _is_self_signed(leaf)

    # ── Step 13: Protocol detection ──────────────────────────────────────
    result.protocols = _detect_protocols(domain, port, timeout)

    # ── Step 14: Cipher enumeration ──────────────────────────────────────
    result.available_ciphers = _enumerate_ciphers(domain, port, timeout)
    if negotiated_cipher:
        is_weak, reason = _grade_cipher(negotiated_cipher)
        # Find bits from available list or default to 0
        bits = 0
        for c in result.available_ciphers:
            if c.name == negotiated_cipher:
                bits = c.bits
                break
        result.negotiated_cipher = CipherInfo(
            name=negotiated_cipher,
            bits=bits,
            protocol="TLS",
            is_weak=is_weak,
            weakness_reason=reason,
        )

    # ── Step 15: OCSP ────────────────────────────────────────────────────
    ocsp_info = _check_ocsp(leaf)
    stapling = _check_ocsp_stapling(domain, port, timeout)
    ocsp_info.stapling_supported = stapling
    result.ocsp = ocsp_info

    # ── Step 16: HSTS ────────────────────────────────────────────────────
    hsts_info = _check_hsts(domain, timeout)
    hsts_info.preload_listed = _check_hsts_preload(domain, timeout)
    result.hsts = hsts_info

    # ── Step 17: Certificate Transparency ────────────────────────────────
    result.certificate_transparency = _check_ct(leaf)

    # ── Step 18: Pinning ─────────────────────────────────────────────────
    result.pinning_detected = _check_pinning(domain, timeout)

    # ── Step 19: Heartbleed indicator ────────────────────────────────────
    hb_vulnerable, openssl_ver = _check_heartbleed_indicator(domain, timeout)

    # ── Step 20: Build vulnerability summary ─────────────────────────────
    result.vulnerabilities = VulnerabilityInfo(
        heartbleed_possible=hb_vulnerable,
        openssl_version=openssl_ver,
        weak_ciphers=[c.name for c in result.available_ciphers if c.is_weak],
        deprecated_protocols=[
            p.version.value for p in result.protocols if p.supported and p.is_deprecated
        ],
        weak_key=result.key_info.is_weak if result.key_info else False,
        self_signed=result.is_self_signed,
    )

    # ── Step 21: Compute grade ───────────────────────────────────────────
    result.grade, result.grade_reasons = _compute_grade(result)

    return result
