"""Registry of all checks the scanner runs."""
from __future__ import annotations

from .active.command_injection import CommandInjectionCheck
from .active.crlf import CRLFCheck
from .active.csrf_forms import CSRFFormCheck
from .active.outdated_js import OutdatedJSCheck
from .active.path_traversal import PathTraversalCheck
from .active.sqli import SQLInjectionCheck
from .active.ssti import SSTICheck
from .active.xss_active import XSSDeepCheck
from .base import Check
from .cookies import CookieSecurityCheck
from .cors import CORSCheck
from .directory_listing import DirectoryListingCheck
from .dns_email import DnsEmailCheck
from .exposed_files import ExposedFilesCheck
from .https_redirect import HTTPSRedirectCheck
from .info_disclosure import InfoDisclosureCheck
from .malware import MalwareHeuristicCheck
from .mixed_content import MixedContentCheck
from .open_redirect import OpenRedirectCheck
from .security_headers import SecurityHeadersCheck
from .subdomains import SubdomainDiscoveryCheck
from .tls import TLSCheck
from .xss_reflection import XSSReflectionCheck

# Fast, safe, low-noise checks — always run.
STANDARD_CHECKS: list[Check] = [
    HTTPSRedirectCheck(),
    TLSCheck(),
    SecurityHeadersCheck(),
    CookieSecurityCheck(),
    ExposedFilesCheck(),
    DirectoryListingCheck(),
    InfoDisclosureCheck(),
    MixedContentCheck(),
    CORSCheck(),
    OpenRedirectCheck(),
    XSSReflectionCheck(),
    MalwareHeuristicCheck(),
    DnsEmailCheck(),
    SubdomainDiscoveryCheck(),
]

# Deep, active checks — only run in "deep" profile (after crawling), and only
# against authorized targets. These send non-destructive attack payloads.
DEEP_CHECKS: list[Check] = [
    SQLInjectionCheck(),
    XSSDeepCheck(),
    CommandInjectionCheck(),
    PathTraversalCheck(),
    SSTICheck(),
    CRLFCheck(),
    CSRFFormCheck(),
    OutdatedJSCheck(),
]

# Back-compat alias (the standard suite).
ALL_CHECKS = STANDARD_CHECKS

__all__ = ["STANDARD_CHECKS", "DEEP_CHECKS", "ALL_CHECKS", "Check"]
