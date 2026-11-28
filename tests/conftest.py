"""
WebShield — Pytest Fixtures
Auto-starts vulnerable_test_app in vuln & secure modes.
"""
import sys
import os
import time
import subprocess
import socket

import pytest
import requests

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

VULN_APP = os.path.join(PROJECT_ROOT, "backend", "vulnerable_test_app.py")
BASE_URL = "http://127.0.0.1:5000"


def _port_open(host="127.0.0.1", port=5000, timeout=0.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_server(url, max_wait=10):
    start = time.time()
    while time.time() - start < max_wait:
        try:
            r = requests.get(url, timeout=1)
            if r.status_code < 500:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.2)
    return False


def _start_app(secure=False):
    args = [sys.executable, VULN_APP]
    if secure:
        args.append("--secure")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not _wait_for_server(BASE_URL + "/"):
        proc.terminate()
        raise RuntimeError("vulnerable_test_app did not start")
    return proc


def _stop_app(proc):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture(scope="session")
def _server_process():
    """Ensure a server process is running for the entire test session."""
    proc = None
    if not _port_open():
        proc = _start_app(secure=False)
    yield BASE_URL
    if proc:
        _stop_app(proc)
    elif _port_open():
        try:
            requests.get(BASE_URL + "/__shutdown", timeout=0.2)
        except Exception:
            pass


@pytest.fixture(scope="function")
def vuln_server(_server_process):
    """Ensure server is in vulnerable mode for the test."""
    try:
        requests.get(BASE_URL + "/__set_mode/vuln", timeout=1)
    except Exception:
        pass
    yield BASE_URL


@pytest.fixture(scope="function")
def secure_server(_server_process):
    """Ensure server is in secure mode for the test, then restore vulnerable mode."""
    try:
        requests.get(BASE_URL + "/__set_mode/secure", timeout=1)
    except Exception:
        pass
    yield BASE_URL
    try:
        requests.get(BASE_URL + "/__set_mode/vuln", timeout=1)
    except Exception:
        pass
