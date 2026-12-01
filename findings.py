import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit


def _sanitize_affected_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return url
    parts = urlsplit(url)
    safe_authority = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme, safe_authority, parts.path, "", ""))


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"

    def rank(self) -> int:
        return _SEVERITY_RANKS[self]


_SEVERITY_RANKS: Dict[Severity, int] = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    def rank(self) -> int:
        return _CONFIDENCE_RANKS[self]


_CONFIDENCE_RANKS: Dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}


class FindingCategory(str, Enum):
    CONFIGURATION = "configuration"
    COOKIE = "cookie"
    CORS = "cors"
    DISCOVERY = "discovery"
    DIRECTORY = "directory"
    INFORMATION_DISCLOSURE = "information_disclosure"
    INJECTION = "injection"
    MIXED_CONTENT = "mixed_content"
    NETWORK = "network"
    SECRET = "secret"
    TLS = "tls"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    MFA = "mfa"
    BUSINESS_LOGIC = "business_logic"
    API = "api"
    CLIENT_SIDE = "client_side"
    FORM = "form"
    GRAPHQL = "graphql"
    DNS = "dns"


class ValidationStatus(str, Enum):
    OBSERVED = "observed"
    UNVALIDATED = "unvalidated"
    NEEDS_REVIEW = "needs_review"
    TOOL_REPORTED = "tool_reported"
    CONFIRMED = "confirmed"
    REPRODUCIBLE_WEAKNESS = "reproducible_weakness"
    STRONGLY_SUSPECTED = "strongly_suspected"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"
    REQUIRES_MANUAL_VALIDATION = "requires_manual_validation"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTED = "not_tested"


PROOF_OF_WEAKNESS_LABELS: Dict[str, str] = {
    "confirmed_vulnerability": "Confirmed vulnerability",
    "reproducible_weakness": "Reproducible weakness",
    "potential_vulnerability": "Potential vulnerability",
    "informational_observation": "Informational observation",
    "inconclusive_test": "Inconclusive test",
    "not_tested": "Not tested",
}


def classify_proof_of_weakness(finding: "Finding") -> str:
    """
    Map a finding to one of the six Section 6 proof-of-weakness classifications:
    - 'Confirmed vulnerability'
    - 'Reproducible weakness'
    - 'Potential vulnerability'
    - 'Informational observation'
    - 'Inconclusive test'
    - 'Not tested'
    Never labels a vulnerability as confirmed without concrete, high-confidence evidence.
    """
    if finding.validation_status == ValidationStatus.NOT_TESTED:
        return "Not tested"
    if finding.validation_status == ValidationStatus.INCONCLUSIVE:
        return "Inconclusive test"
    if finding.severity == Severity.INFORMATIONAL or finding.validation_status == ValidationStatus.INFORMATIONAL:
        return "Informational observation"
    if finding.validation_status == ValidationStatus.CONFIRMED:
        if finding.confidence == Confidence.HIGH and bool(finding.evidence):
            return "Confirmed vulnerability"
        return "Reproducible weakness"
    if finding.validation_status in (
        ValidationStatus.REPRODUCIBLE_WEAKNESS,
        ValidationStatus.STRONGLY_SUSPECTED,
    ):
        return "Reproducible weakness"
    if finding.validation_status == ValidationStatus.OBSERVED:
        if finding.confidence == Confidence.HIGH and bool(finding.evidence):
            return "Confirmed vulnerability"
        return "Reproducible weakness"
    if finding.validation_status == ValidationStatus.TOOL_REPORTED:
        return "Reproducible weakness" if finding.confidence == Confidence.HIGH else "Potential vulnerability"
    if finding.validation_status in (
        ValidationStatus.POTENTIAL,
        ValidationStatus.UNVALIDATED,
        ValidationStatus.NEEDS_REVIEW,
        ValidationStatus.REQUIRES_MANUAL_VALIDATION,
    ):
        if finding.confidence == Confidence.LOW and finding.validation_status == ValidationStatus.REQUIRES_MANUAL_VALIDATION:
            return "Inconclusive test"
        return "Potential vulnerability"
    return "Potential vulnerability"


def classify_verification_tier(finding: "Finding") -> str:
    """
    Map a finding to one of the Prompt 2 accuracy & evidence tiers (#110):
    - 'confirmed'
    - 'strongly_suspected'
    - 'potential'
    - 'informational'
    - 'requires_manual_validation'
    """
    if finding.severity == Severity.INFORMATIONAL or finding.validation_status == ValidationStatus.INFORMATIONAL:
        return "informational"
    if finding.validation_status == ValidationStatus.CONFIRMED:
        return "confirmed"
    if finding.validation_status in (
        ValidationStatus.STRONGLY_SUSPECTED,
        ValidationStatus.REPRODUCIBLE_WEAKNESS,
    ):
        return "strongly_suspected"
    if finding.validation_status == ValidationStatus.POTENTIAL:
        return "potential"
    if finding.validation_status in (
        ValidationStatus.REQUIRES_MANUAL_VALIDATION,
        ValidationStatus.INCONCLUSIVE,
        ValidationStatus.NOT_TESTED,
    ):
        return "requires_manual_validation"
    if finding.validation_status == ValidationStatus.OBSERVED:
        if finding.confidence == Confidence.HIGH:
            return "confirmed"
        return "strongly_suspected"
    if finding.validation_status == ValidationStatus.TOOL_REPORTED:
        return "strongly_suspected" if finding.confidence == Confidence.HIGH else "requires_manual_validation"
    if finding.validation_status == ValidationStatus.NEEDS_REVIEW:
        return "requires_manual_validation"
    return "potential"



@dataclass(frozen=True)
class Finding:
    finding_id: str
    title: str
    description: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    cwe: Optional[str]
    affected_url: Optional[str]
    http_method: Optional[str]
    evidence: Mapping[str, str]
    expected_behavior: str
    observed_behavior: str
    potential_impact: str
    remediation: str
    references: Tuple[str, ...]
    validation_status: ValidationStatus
    timestamp: datetime

    def __post_init__(self) -> None:
        required_text = (
            ("finding_id", self.finding_id),
            ("title", self.title),
            ("description", self.description),
            ("expected_behavior", self.expected_behavior),
            ("observed_behavior", self.observed_behavior),
            ("potential_impact", self.potential_impact),
            ("remediation", self.remediation),
        )
        for field_name, value in required_text:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string.")

        if not isinstance(self.category, FindingCategory):
            raise ValueError("category must be a FindingCategory.")
        if not isinstance(self.severity, Severity):
            raise ValueError("severity must be a Severity.")
        if not isinstance(self.confidence, Confidence):
            raise ValueError("confidence must be a Confidence.")
        if not isinstance(self.validation_status, ValidationStatus):
            raise ValueError("validation_status must be a ValidationStatus.")
        if self.affected_url is not None and not isinstance(self.affected_url, str):
            raise ValueError("affected_url must be a string or None.")
        if self.http_method is not None and not isinstance(self.http_method, str):
            raise ValueError("http_method must be a string or None.")
        if self.http_method is not None and not self.affected_url:
            raise ValueError("http_method requires an affected_url.")
        if self.cwe is not None and (
            not isinstance(self.cwe, str)
            or not re.fullmatch(r"CWE-\d{1,5}", self.cwe)
        ):
            raise ValueError("cwe must use the form CWE-nnnn.")
        if not isinstance(self.evidence, Mapping) or not self.evidence:
            raise ValueError("evidence must be a non-empty mapping.")
        for key, value in self.evidence.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("evidence keys must be non-empty strings.")
            if not isinstance(value, str) or not value.strip():
                raise ValueError("evidence values must be non-empty strings.")
        if not isinstance(self.references, (tuple, list)) or any(
            not isinstance(reference, str) or not reference.strip()
            for reference in self.references
        ):
            raise ValueError("references must contain non-empty strings.")
        if (
            not isinstance(self.timestamp, datetime)
            or self.timestamp.tzinfo is None
            or self.timestamp.utcoffset() is None
        ):
            raise ValueError("timestamp must be a timezone-aware datetime.")

        object.__setattr__(
            self,
            "affected_url",
            _sanitize_affected_url(self.affected_url),
        )
        object.__setattr__(self, "evidence", MappingProxyType(dict(self.evidence)))
        object.__setattr__(self, "references", tuple(self.references))
        if self.http_method is not None:
            object.__setattr__(self, "http_method", self.http_method.upper())

    def severity_rank(self) -> int:
        return self.severity.rank()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "cwe": self.cwe,
            "affected_url": self.affected_url,
            "http_method": self.http_method,
            "evidence": dict(self.evidence),
            "expected_behavior": self.expected_behavior,
            "observed_behavior": self.observed_behavior,
            "potential_impact": self.potential_impact,
            "remediation": self.remediation,
            "references": list(self.references),
            "validation_status": self.validation_status.value,
            "timestamp": self.timestamp.isoformat(),
        }


def create_finding(
    *,
    title: str,
    description: str,
    category: FindingCategory,
    severity: Severity,
    confidence: Confidence,
    cwe: Optional[str],
    affected_url: Optional[str],
    http_method: Optional[str],
    evidence: Mapping[str, str],
    expected_behavior: str,
    observed_behavior: str,
    potential_impact: str,
    remediation: str,
    references: Tuple[str, ...] = (),
    validation_status: ValidationStatus = ValidationStatus.OBSERVED,
    deduplication_key: str = "",
    timestamp: Optional[datetime] = None,
) -> Finding:
    if not isinstance(category, FindingCategory):
        raise ValueError("category must be a FindingCategory.")
    if affected_url is not None and not isinstance(affected_url, str):
        raise ValueError("affected_url must be a string or None.")
    if http_method is not None and not isinstance(http_method, str):
        raise ValueError("http_method must be a string or None.")
    safe_url = _sanitize_affected_url(affected_url)

    identity = "\0".join(
        (
            category.value,
            title.strip(),
            safe_url or "",
            (http_method or "").upper(),
            deduplication_key,
        )
    )
    finding_id = "FND-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
    return Finding(
        finding_id=finding_id,
        title=title,
        description=description,
        category=category,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        affected_url=safe_url,
        http_method=http_method,
        evidence=evidence,
        expected_behavior=expected_behavior,
        observed_behavior=observed_behavior,
        potential_impact=potential_impact,
        remediation=remediation,
        references=references,
        validation_status=validation_status,
        timestamp=timestamp or datetime.now(timezone.utc),
    )
