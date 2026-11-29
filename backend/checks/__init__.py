"""
WebShield — Check Registry
Exports AVAILABLE_CHECKS for CLI, FastAPI & Engine.
"""
from backend.checks.headers_check import HeadersCheck
from backend.checks.cookies_check import CookiesCheck
from backend.checks.xss_check import XSSCheck
from backend.checks.sqli_check import SQLiCheck
from backend.checks.info_disclosure import InfoDisclosureCheck
from backend.checks.csrf_check import CSRFCheck
from backend.checks.open_redirect_check import OpenRedirectCheck
from backend.checks.cors_check import CORSCheck
from backend.checks.idor_check import IDORCheck
from backend.checks.api_fuzz_check import APIFuzzCheck
from backend.checks.yaml_rules_check import YamlRuleCheck
from backend.checks.ssl_tls_check import SSLTLSCheck
from backend.checks.lfi_check import LFICheck
from backend.checks.ssrf_check import SSRFCheck
from backend.checks.dns_recon_check import DNSReconCheck

AVAILABLE_CHECKS = {
    "Headers": HeadersCheck,
    "Cookies": CookiesCheck,
    "XSS": XSSCheck,
    "SQLi": SQLiCheck,
    "InfoDisclosure": InfoDisclosureCheck,
    "CSRF": CSRFCheck,
    "OpenRedirect": OpenRedirectCheck,
    "CORS": CORSCheck,
    "SSL_TLS": SSLTLSCheck,
    "LFI": LFICheck,
    "SSRF": SSRFCheck,
    "DNSRecon": DNSReconCheck,
    "IDOR": IDORCheck,
    "APIFuzz": APIFuzzCheck,
    "CustomRules": YamlRuleCheck,
}
