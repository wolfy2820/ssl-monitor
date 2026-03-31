"""Pydantic models for SSL Monitor API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


# ── Enums ────────────────────────────────────────────────────────────────────

class Grade(str, Enum):
    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class TLSVersion(str, Enum):
    TLS_1_0 = "TLSv1.0"
    TLS_1_1 = "TLSv1.1"
    TLS_1_2 = "TLSv1.2"
    TLS_1_3 = "TLSv1.3"
    SSL_3_0 = "SSLv3"
    UNKNOWN = "unknown"


class KeyType(str, Enum):
    RSA = "RSA"
    EC = "EC"
    DSA = "DSA"
    UNKNOWN = "unknown"


class WebhookType(str, Enum):
    SLACK = "slack"
    DISCORD = "discord"
    GENERIC = "generic"
    EMAIL = "email"


class AlertLevel(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    EXPIRED = "expired"


# ── Certificate Models ───────────────────────────────────────────────────────

class CertificateSubject(BaseModel):
    common_name: Optional[str] = None
    organization: Optional[str] = None
    organizational_unit: Optional[str] = None
    country: Optional[str] = None
    state: Optional[str] = None
    locality: Optional[str] = None


class CertificateIssuer(BaseModel):
    common_name: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    known_ca: Optional[str] = None


class CertificateChainLink(BaseModel):
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    is_self_signed: bool = False


class KeyInfo(BaseModel):
    type: KeyType = KeyType.UNKNOWN
    size: int = 0
    curve: Optional[str] = None
    is_weak: bool = False
    weakness_reason: Optional[str] = None


class CipherInfo(BaseModel):
    name: str
    bits: int
    protocol: str
    is_weak: bool = False
    weakness_reason: Optional[str] = None


class ProtocolSupport(BaseModel):
    version: TLSVersion
    supported: bool
    is_deprecated: bool = False


class OCSPInfo(BaseModel):
    stapling_supported: bool = False
    responder_url: Optional[str] = None
    status: Optional[str] = None


class VulnerabilityInfo(BaseModel):
    heartbleed_possible: bool = False
    openssl_version: Optional[str] = None
    weak_ciphers: list[str] = Field(default_factory=list)
    deprecated_protocols: list[str] = Field(default_factory=list)
    weak_key: bool = False
    self_signed: bool = False


class HSTSInfo(BaseModel):
    enabled: bool = False
    max_age: Optional[int] = None
    include_subdomains: bool = False
    preload: bool = False
    preload_listed: Optional[bool] = None


class TransparencyInfo(BaseModel):
    sct_count: int = 0
    has_embedded_scts: bool = False
    log_ids: list[str] = Field(default_factory=list)


# ── Main Check Result ────────────────────────────────────────────────────────

class SSLCheckResult(BaseModel):
    domain: str
    ip_address: Optional[str] = None
    port: int = 443
    checked_at: str
    grade: Grade = Grade.F
    grade_reasons: list[str] = Field(default_factory=list)

    # Certificate basics
    valid: bool = False
    hostname_match: bool = False
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    expired: bool = False

    # Subject and issuer
    subject: Optional[CertificateSubject] = None
    issuer: Optional[CertificateIssuer] = None
    serial_number: Optional[str] = None
    signature_algorithm: Optional[str] = None

    # SANs
    san_list: list[str] = Field(default_factory=list)
    is_wildcard: bool = False

    # Certificate chain
    chain: list[CertificateChainLink] = Field(default_factory=list)
    chain_valid: bool = False
    chain_length: int = 0

    # Key info
    key_info: Optional[KeyInfo] = None

    # Protocol and cipher analysis
    protocols: list[ProtocolSupport] = Field(default_factory=list)
    negotiated_cipher: Optional[CipherInfo] = None
    available_ciphers: list[CipherInfo] = Field(default_factory=list)

    # Security features
    ocsp: Optional[OCSPInfo] = None
    hsts: Optional[HSTSInfo] = None
    certificate_transparency: Optional[TransparencyInfo] = None
    pinning_detected: bool = False

    # Vulnerability summary
    vulnerabilities: Optional[VulnerabilityInfo] = None

    # Self-signed
    is_self_signed: bool = False

    # Errors
    error: Optional[str] = None


# ── API Request / Response Models ────────────────────────────────────────────

class DomainCheckRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253, examples=["example.com"])
    port: int = Field(default=443, ge=1, le=65535)

    @field_validator("domain")
    @classmethod
    def clean_domain(cls, v: str) -> str:
        v = v.strip().lower()
        if v.startswith("https://"):
            v = v[8:]
        if v.startswith("http://"):
            v = v[7:]
        v = v.rstrip("/")
        if "/" in v:
            v = v.split("/")[0]
        return v


class BulkCheckRequest(BaseModel):
    domains: list[DomainCheckRequest] = Field(..., min_length=1, max_length=50)


class BulkCheckResponse(BaseModel):
    total: int
    successful: int
    failed: int
    results: list[SSLCheckResult]


class MonitorAddRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    alert_thresholds: list[int] = Field(default_factory=lambda: [30, 14, 7, 3, 1])
    webhook_url: Optional[str] = None
    webhook_type: WebhookType = WebhookType.GENERIC
    email: Optional[str] = None

    @field_validator("domain")
    @classmethod
    def clean_domain(cls, v: str) -> str:
        v = v.strip().lower()
        if v.startswith("https://"):
            v = v[8:]
        if v.startswith("http://"):
            v = v[7:]
        return v.rstrip("/")


class MonitoredDomain(BaseModel):
    id: int
    domain: str
    port: int
    alert_thresholds: list[int]
    webhook_url: Optional[str] = None
    webhook_type: WebhookType = WebhookType.GENERIC
    email: Optional[str] = None
    last_checked: Optional[str] = None
    last_grade: Optional[str] = None
    days_until_expiry: Optional[int] = None
    created_at: str
    is_active: bool = True


class MonitorListResponse(BaseModel):
    total: int
    domains: list[MonitoredDomain]


class MonitorDeleteResponse(BaseModel):
    success: bool
    domain: str
    message: str


class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "1.0.0"
    uptime_seconds: float
    monitored_domains: int = 0
    last_check_run: Optional[str] = None


class ErrorResponse(BaseModel):
    detail: str
    status_code: int = 400
