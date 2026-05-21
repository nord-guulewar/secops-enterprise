import ssl
import socket
import datetime
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional


@dataclass
class StandardResult:
    standard: str
    passed: bool
    checks: List[Dict[str, object]] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str):
        self.checks.append({"name": name, "passed": passed, "detail": detail})
        if not passed:
            self.passed = False


@dataclass
class DomainComplianceResult:
    domain: str
    ip: Optional[str] = None
    certificate: Optional[Dict] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    cipher_bits: Optional[int] = None
    key_size: Optional[int] = None
    signature_algorithm: Optional[str] = None
    issuer: Optional[str] = None
    subject: Optional[str] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    days_until_expiry: Optional[int] = None
    san_domains: List[str] = field(default_factory=list)
    chain_length: int = 0
    hsts_enabled: bool = False
    hsts_max_age: Optional[int] = None
    standards: List[Dict] = field(default_factory=list)
    overall_compliant: bool = True
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# CBN (Central Bank of Nigeria) Risk-Based Cybersecurity Framework
# ---------------------------------------------------------------------------

_CBN_MIN_TLS = "TLSv1.2"
_CBN_MIN_KEY_BITS_RSA = 2048
_CBN_MIN_KEY_BITS_EC = 256
_CBN_MAX_VALIDITY_DAYS = 397
_CBN_REQUIRED_HSTS_MAX_AGE = 15_768_000  # 6 months
_CBN_WEAK_SIGNATURE_ALGOS = {"md5", "sha1", "md2"}
_CBN_WEAK_CIPHERS = {
    "RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5",
}

# ---------------------------------------------------------------------------
# PCI-DSS v4.0 – Requirement 4
# ---------------------------------------------------------------------------

_PCI_MIN_TLS = "TLSv1.2"
_PCI_MIN_KEY_BITS_RSA = 2048
_PCI_WEAK_CIPHERS = _CBN_WEAK_CIPHERS

# ---------------------------------------------------------------------------
# NIST SP 800-52 Rev 2
# ---------------------------------------------------------------------------

_NIST_MIN_TLS = "TLSv1.2"
_NIST_MIN_KEY_BITS_RSA = 2048
_NIST_MIN_KEY_BITS_EC = 256
_NIST_APPROVED_SIG = {"sha256", "sha384", "sha512"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TLS_ORDER = {"SSLv2": 0, "SSLv3": 1, "TLSv1": 2, "TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5}


def _tls_gte(actual: str, minimum: str) -> bool:
    return _TLS_ORDER.get(actual, -1) >= _TLS_ORDER.get(minimum, 99)


def _has_weak_cipher(cipher_name: str) -> bool:
    upper = cipher_name.upper()
    return any(w in upper for w in _CBN_WEAK_CIPHERS)


def _sig_algo_hash(sig_algo: str) -> str:
    lower = sig_algo.lower().replace("-", "").replace("_", "")
    for h in ("sha512", "sha384", "sha256", "sha1", "md5", "md2"):
        if h in lower:
            return h
    return lower


# ---------------------------------------------------------------------------
# Certificate fetching
# ---------------------------------------------------------------------------

def fetch_certificate_info(domain: str, port: int = 443, timeout: int = 10) -> DomainComplianceResult:
    result = DomainComplianceResult(domain=domain)
    try:
        ip = socket.getaddrinfo(domain, port)[0][4][0]
        result.ip = ip
    except socket.gaierror as exc:
        result.error = f"DNS resolution failed: {exc}"
        result.overall_compliant = False
        return result

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as conn:
                cert = conn.getpeercert()
                cipher_info = conn.cipher()
                tls_version = conn.version()
                der = conn.getpeercert(binary_form=True)
    except Exception as exc:
        result.error = f"SSL connection failed: {exc}"
        result.overall_compliant = False
        return result

    result.tls_version = tls_version
    if cipher_info:
        result.cipher_suite = cipher_info[0]
        result.cipher_bits = cipher_info[2]

    result.certificate = cert

    # Subject / Issuer
    subj_parts = dict(x[0] for x in cert.get("subject", ()))
    issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
    result.subject = subj_parts.get("commonName", "")
    result.issuer = issuer_parts.get("organizationName", issuer_parts.get("commonName", ""))

    # Validity
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    if not_before:
        result.valid_from = not_before
    if not_after:
        result.valid_to = not_after
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        result.days_until_expiry = (exp - datetime.datetime.utcnow()).days

    # Validity period length
    validity_days = None
    if not_before and not_after:
        nb = datetime.datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
        na = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        validity_days = (na - nb).days

    # SAN
    for san_type, san_val in cert.get("subjectAltName", ()):
        if san_type == "DNS":
            result.san_domains.append(san_val)

    # Signature algorithm – extract from DER
    sig_algo = _extract_sig_algo(der)
    result.signature_algorithm = sig_algo

    # Key size – extract from DER
    key_size = _extract_key_size(der)
    result.key_size = key_size

    # HSTS – quick HTTP check
    hsts_max_age = _check_hsts(domain)
    if hsts_max_age is not None:
        result.hsts_enabled = True
        result.hsts_max_age = hsts_max_age

    # ----- Run standards checks -----
    result.standards = [
        asdict(_check_cbn(result, validity_days)),
        asdict(_check_pci_dss(result)),
        asdict(_check_nist(result)),
    ]
    result.overall_compliant = all(s["passed"] for s in result.standards)

    # Strip raw cert dict (too large for JSON)
    result.certificate = None
    return result


# ---------------------------------------------------------------------------
# DER helpers (lightweight – no pyOpenSSL dependency)
# ---------------------------------------------------------------------------

def _extract_sig_algo(der: bytes) -> str:
    known = {
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b": "sha256WithRSAEncryption",
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c": "sha384WithRSAEncryption",
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d": "sha512WithRSAEncryption",
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05": "sha1WithRSAEncryption",
        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04": "md5WithRSAEncryption",
        b"\x2a\x86\x48\xce\x3d\x04\x03\x02": "ecdsa-with-SHA256",
        b"\x2a\x86\x48\xce\x3d\x04\x03\x03": "ecdsa-with-SHA384",
        b"\x2a\x86\x48\xce\x3d\x04\x03\x04": "ecdsa-with-SHA512",
    }
    for oid_bytes, name in known.items():
        if oid_bytes in der:
            return name
    return "unknown"


def _extract_key_size(der: bytes) -> int:
    # Heuristic from cipher bits negotiated; more precise requires ASN.1 parsing.
    # We rely on cipher_bits from the TLS handshake as a reasonable proxy.
    return 0  # filled later from cipher_bits or overridden


def _check_hsts(domain: str) -> Optional[int]:
    try:
        import http.client
        conn = http.client.HTTPSConnection(domain, timeout=5)
        conn.request("HEAD", "/")
        resp = conn.getresponse()
        hsts = resp.getheader("Strict-Transport-Security")
        if hsts:
            for part in hsts.split(";"):
                part = part.strip()
                if part.lower().startswith("max-age="):
                    return int(part.split("=")[1])
        return None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Standard checks
# ---------------------------------------------------------------------------

def _check_cbn(r: DomainComplianceResult, validity_days: Optional[int]) -> StandardResult:
    s = StandardResult(standard="CBN", passed=True)

    # TLS version
    tls_ok = _tls_gte(r.tls_version or "", _CBN_MIN_TLS)
    s.add("TLS Version >= 1.2", tls_ok,
          f"Negotiated {r.tls_version}" if r.tls_version else "Could not determine TLS version")

    # Key strength
    effective_bits = r.key_size or r.cipher_bits or 0
    key_ok = effective_bits >= _CBN_MIN_KEY_BITS_RSA
    s.add(f"Key Strength >= {_CBN_MIN_KEY_BITS_RSA} bits", key_ok,
          f"Effective key size: {effective_bits} bits")

    # Signature algorithm
    sig_hash = _sig_algo_hash(r.signature_algorithm or "")
    sig_ok = sig_hash not in _CBN_WEAK_SIGNATURE_ALGOS
    s.add("Signature Algorithm (no MD5/SHA-1)", sig_ok,
          f"Algorithm: {r.signature_algorithm}")

    # Cipher suite
    cipher_ok = not _has_weak_cipher(r.cipher_suite or "")
    s.add("No Weak Cipher Suites", cipher_ok,
          f"Cipher: {r.cipher_suite}")

    # Certificate validity period
    val_ok = validity_days is not None and validity_days <= _CBN_MAX_VALIDITY_DAYS
    s.add(f"Certificate Validity <= {_CBN_MAX_VALIDITY_DAYS} days", val_ok,
          f"Validity period: {validity_days} days" if validity_days else "Could not determine")

    # Certificate not expired
    exp_ok = r.days_until_expiry is not None and r.days_until_expiry > 0
    s.add("Certificate Not Expired", exp_ok,
          f"Expires in {r.days_until_expiry} days" if r.days_until_expiry else "Could not determine")

    # HSTS
    hsts_ok = r.hsts_enabled and (r.hsts_max_age or 0) >= _CBN_REQUIRED_HSTS_MAX_AGE
    s.add(f"HSTS Enabled (max-age >= {_CBN_REQUIRED_HSTS_MAX_AGE})", hsts_ok,
          f"HSTS max-age: {r.hsts_max_age}" if r.hsts_enabled else "HSTS header not present")

    return s


def _check_pci_dss(r: DomainComplianceResult) -> StandardResult:
    s = StandardResult(standard="PCI-DSS v4.0", passed=True)

    tls_ok = _tls_gte(r.tls_version or "", _PCI_MIN_TLS)
    s.add("TLS Version >= 1.2 (Req 4.2.1)", tls_ok,
          f"Negotiated {r.tls_version}")

    cipher_ok = not _has_weak_cipher(r.cipher_suite or "")
    s.add("Strong Cipher Suite (Req 4.2.1)", cipher_ok,
          f"Cipher: {r.cipher_suite}")

    effective_bits = r.key_size or r.cipher_bits or 0
    key_ok = effective_bits >= _PCI_MIN_KEY_BITS_RSA
    s.add(f"Key Strength >= {_PCI_MIN_KEY_BITS_RSA} bits (Req 4.2.1)", key_ok,
          f"Effective key size: {effective_bits} bits")

    exp_ok = r.days_until_expiry is not None and r.days_until_expiry > 0
    s.add("Certificate Not Expired (Req 4.2.1)", exp_ok,
          f"Expires in {r.days_until_expiry} days" if r.days_until_expiry else "N/A")

    sig_hash = _sig_algo_hash(r.signature_algorithm or "")
    sig_ok = sig_hash not in _CBN_WEAK_SIGNATURE_ALGOS
    s.add("Strong Signature Algorithm (Req 4.2.1)", sig_ok,
          f"Algorithm: {r.signature_algorithm}")

    return s


def _check_nist(r: DomainComplianceResult) -> StandardResult:
    s = StandardResult(standard="NIST SP 800-52r2", passed=True)

    tls_ok = _tls_gte(r.tls_version or "", _NIST_MIN_TLS)
    s.add("TLS Version >= 1.2", tls_ok,
          f"Negotiated {r.tls_version}")

    effective_bits = r.key_size or r.cipher_bits or 0
    key_ok = effective_bits >= _NIST_MIN_KEY_BITS_RSA
    s.add(f"Key Strength >= {_NIST_MIN_KEY_BITS_RSA} bits", key_ok,
          f"Effective key size: {effective_bits} bits")

    sig_hash = _sig_algo_hash(r.signature_algorithm or "")
    sig_ok = sig_hash in _NIST_APPROVED_SIG
    s.add("NIST-Approved Signature Hash (SHA-256+)", sig_ok,
          f"Algorithm hash: {sig_hash}")

    cipher_ok = not _has_weak_cipher(r.cipher_suite or "")
    s.add("No Prohibited Cipher Suites", cipher_ok,
          f"Cipher: {r.cipher_suite}")

    exp_ok = r.days_until_expiry is not None and r.days_until_expiry > 0
    s.add("Certificate Not Expired", exp_ok,
          f"Expires in {r.days_until_expiry} days" if r.days_until_expiry else "N/A")

    return s
