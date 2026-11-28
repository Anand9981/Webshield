"""
WebShield — Authentication Engine & IDOR Differential Profiling
Handles automated session acquisition, credential dispatch, and multi-user roles.
"""
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Tuple
from bs4 import BeautifulSoup


@dataclass
class AuthProfile:
    """Credentials & configuration for authenticating a scan session."""
    login_url: str
    username_field: str = "username"
    password_field: str = "password"
    username: str = ""
    password: str = ""
    success_indicator: str = ""  # string in body, e.g. "Logged in as" or "token"
    csrf_token_field: Optional[str] = None  # form field name for CSRF token
    method: str = "POST"
    json_body: bool = False
    extra_fields: Dict[str, str] = field(default_factory=dict)


@dataclass
class IDORProfile:
    """Profiles for 2-user differential IDOR vulnerability testing."""
    user_a: AuthProfile
    user_b: AuthProfile
    test_endpoints: List[str] = field(default_factory=list)


def auto_login(profile: AuthProfile, client) -> Tuple[bool, str]:
    """
    Perform automated login using AuthProfile.
    Returns (success: bool, cookie_string: str).
    """
    if not profile or not profile.login_url:
        return False, ""

    csrf_token = None

    # 1. Fetch login page to extract CSRF token if needed
    resp_get = client.get(profile.login_url)
    if resp_get and resp_get.status_code < 400:
        soup = BeautifulSoup(resp_get.text, "html.parser")
        if profile.csrf_token_field:
            csrf_input = soup.find("input", {"name": profile.csrf_token_field})
            if csrf_input and csrf_input.get("value"):
                csrf_token = csrf_input["value"]
        else:
            for name in ["csrf_token", "_token", "authenticity_token", "csrfmiddlewaretoken"]:
                tag = soup.find("input", {"name": name})
                if tag and tag.get("value"):
                    csrf_token = tag["value"]
                    break

    # 2. Build payload
    payload = dict(profile.extra_fields)
    payload[profile.username_field] = profile.username
    payload[profile.password_field] = profile.password
    if csrf_token:
        field_name = profile.csrf_token_field or "csrf_token"
        payload[field_name] = csrf_token

    # 3. Submit credentials
    if profile.json_body:
        resp_post = client.post(profile.login_url, json=payload, allow_redirects=True)
    else:
        resp_post = client.post(profile.login_url, data=payload, allow_redirects=True)

    if not resp_post:
        return False, ""

    # 4. Verify success
    success = False
    if resp_post.status_code in (200, 201, 204, 302, 303):
        if profile.success_indicator:
            success = profile.success_indicator.lower() in resp_post.text.lower()
        else:
            # Heuristic check: 200/302 without error message
            success = "invalid" not in resp_post.text.lower() and "unauthorized" not in resp_post.text.lower()
    elif resp_post.status_code in (400, 401, 403):
        success = False

    # 5. Extract cookies
    cookie_str = ""
    if hasattr(client, "get_cookies"):
        cookie_str = client.get_cookies()

    if not cookie_str and resp_post.cookies:
        cookie_str = "; ".join([f"{k}={v}" for k, v in resp_post.cookies.items()])

    if not cookie_str and "set-cookie" in resp_post.headers:
        cookie_str = resp_post.headers.get("set-cookie", "").split(";")[0]

    return success, cookie_str
