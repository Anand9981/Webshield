"""
WebShield — HTTP Client
Safe requests.Session wrapper with rate limiting & error handling.
"""
import threading
import time
from typing import Optional, Dict
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from requests.exceptions import (
    RequestException, Timeout, TooManyRedirects, SSLError
)
from backend.config.settings import (
    TIMEOUT, DELAY, MAX_REQUESTS, MAX_REDIRECTS, USER_AGENT
)


class HttpClient:
    """Thread-safe HTTP client with connection pooling, retries, rate limiting & error handling."""

    def __init__(self, base_url: str, cookie: Optional[str] = None,
                 delay: float = DELAY, timeout: float = TIMEOUT,
                 insecure: bool = False):
        self.base_url = base_url.rstrip("/")
        self.delay = delay
        self.timeout = timeout
        self.insecure = insecure
        self.request_count = 0
        self._lock = threading.Lock()

        self.session = requests.Session()
        retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[502, 503, 504], raise_on_status=False)
        adapter = HTTPAdapter(pool_connections=20, pool_maxsize=20, max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.max_redirects = MAX_REDIRECTS
        self.session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
            "Accept-Language": "en-US,en;q=0.9",
        })
        if cookie:
            self.session.headers.update({"Cookie": cookie})
        if insecure:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _throttle(self):
        """Enforce inter-request delay."""
        if self.delay > 0:
            time.sleep(self.delay)

    def _check_limit(self):
        """Enforce max request cap."""
        if self.request_count >= MAX_REQUESTS:
            raise RuntimeError(f"Max request limit reached ({MAX_REQUESTS})")

    def _request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Core request with full error handling."""
        self._check_limit()
        self._throttle()

        if not url.startswith(("http://", "https://")):
            url = self.base_url + ("/" if not url.startswith("/") else "") + url

        try:
            allow_redirects = kwargs.pop("allow_redirects", True)
            resp = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=not self.insecure,
                **kwargs
            )
            with self._lock:
                self.request_count += 1
            return resp
        except Timeout:
            print(f"[!] Timeout: {url}")
            return None
        except TooManyRedirects:
            print(f"[!] Too many redirects: {url}")
            return None
        except SSLError:
            print(f"[!] SSL error: {url}")
            return None
        except RequestException as e:
            print(f"[!] Request failed: {url} — {e}")
            return None

    def set_cookie(self, cookie_str: Optional[str]):
        """Swap current session cookie."""
        self.clear_cookie()
        if cookie_str:
            self.session.headers["Cookie"] = cookie_str
            for item in cookie_str.split(";"):
                item = item.strip()
                if "=" in item:
                    k, v = item.split("=", 1)
                    self.session.cookies.set(k.strip(), v.strip())

    def clear_cookie(self):
        """Clear all session cookies and Cookie headers."""
        if "Cookie" in self.session.headers:
            del self.session.headers["Cookie"]
        self.session.cookies.clear()

    def get_cookies(self) -> str:
        """Return serialized cookie string from header or cookie jar."""
        if "Cookie" in self.session.headers:
            return self.session.headers["Cookie"]
        if self.session.cookies:
            return "; ".join([f"{k}={v}" for k, v in self.session.cookies.items()])
        return ""

    def get(self, url: str = "/", params: Optional[Dict] = None,
            headers: Optional[Dict] = None, allow_redirects: bool = True) -> Optional[requests.Response]:
        return self._request("GET", url, params=params, headers=headers, allow_redirects=allow_redirects)

    def post(self, url: str = "/", data: Optional[Dict] = None,
             json: Optional[Dict] = None, headers: Optional[Dict] = None,
             allow_redirects: bool = True) -> Optional[requests.Response]:
        return self._request("POST", url, data=data, json=json, headers=headers, allow_redirects=allow_redirects)

    def options(self, url: str = "/", headers: Optional[Dict] = None) -> Optional[requests.Response]:
        return self._request("OPTIONS", url, headers=headers)

    def head(self, url: str = "/") -> Optional[requests.Response]:
        return self._request("HEAD", url)

    def close(self):
        self.session.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
