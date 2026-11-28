"""
WebShield — Unified Project Launcher (v3.0)
Commands:
  python run.py scan [args...]    # Standalone CLI vulnerability scanner
  python run.py demo [--secure]   # Local educational test application (port 5000)
  python run.py ui                # Dev mode: FastAPI (port 8000) + Vite dev server (port 5173)
  python run.py api               # Backend only: FastAPI Gateway (port 8000)
  python run.py ui-build          # Production mode: Build frontend and serve via FastAPI
  python run.py test [args...]    # Run Pytest automated test suite
"""
import sys
import os
import subprocess
import shutil
import time


def _launch_ui(extra_args):
    """Launch FastAPI backend (port 8000) and frontend_new Vite dev server (port 5173)."""
    api_cmd = [
        sys.executable, "-m", "uvicorn", "backend.api.main:app",
        "--reload", "--host", "127.0.0.1", "--port", "8000",
    ] + extra_args

    npm_bin = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm_bin:
        print("[!] Error: 'npm' was not found in PATH. Please install Node.js.")
        sys.exit(1)

    procs = []
    try:
        print("Starting WebShield Platform...")
        print("  ➜ FastAPI Gateway: http://127.0.0.1:8000")
        print("  ➜ Vite Dev Server: http://127.0.0.1:5173")
        procs.append(subprocess.Popen(api_cmd))
        time.sleep(1)

        procs.append(subprocess.Popen([npm_bin, "run", "dev"], cwd="frontend_new"))

        for p in procs:
            p.wait()
    except KeyboardInterrupt:
        print("\n[!] Shutting down WebShield UI servers...")
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                p.kill()
    return 0


def _launch_api(extra_args):
    """Launch FastAPI gateway only."""
    api_cmd = [
        sys.executable, "-m", "uvicorn", "backend.api.main:app",
        "--reload", "--host", "127.0.0.1", "--port", "8000",
    ] + extra_args
    print("Starting FastAPI Gateway only on http://127.0.0.1:8000 ...")
    return subprocess.call(api_cmd)


def _launch_ui_build(extra_args):
    """Build Vite frontend and serve production build via FastAPI static mount."""
    npm_bin = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm_bin:
        print("[!] Error: 'npm' was not found in PATH.")
        sys.exit(1)

    print("[1/2] Building frontend for production (npm run build)...")
    res = subprocess.call([npm_bin, "run", "build"], cwd="frontend_new")
    if res != 0:
        print("[!] Frontend build failed.")
        return res

    print("[2/2] Serving production bundle via FastAPI at http://127.0.0.1:8000 ...")
    api_cmd = [
        sys.executable, "-m", "uvicorn", "backend.api.main:app",
        "--host", "127.0.0.1", "--port", "8000",
    ] + extra_args
    return subprocess.call(api_cmd)


def main():
    if len(sys.argv) < 2:
        print("=======================================================")
        print("  🛡️  WebShield Security Audit Platform Launcher (v3.0)")
        print("=======================================================")
        print("Commands:")
        print("  python run.py ui               # Launch FastAPI + Vite Dev Server")
        print("  python run.py api              # Launch FastAPI Gateway only")
        print("  python run.py ui-build         # Build frontend & serve production bundle")
        print("  python run.py demo [--secure]  # Run test application target (port 5000)")
        print("  python run.py scan [args...]   # Run standalone CLI scanner")
        print("  python run.py test [args...]   # Run automated Pytest test suite")
        print("=======================================================")
        sys.exit(1)

    cmd = sys.argv[1].lower()
    extra_args = sys.argv[2:]

    if cmd == "ui":
        sys.exit(_launch_ui(extra_args))
    elif cmd == "api":
        sys.exit(_launch_api(extra_args))
    elif cmd in ("ui-build", "uibuild"):
        sys.exit(_launch_ui_build(extra_args))
    elif cmd == "scan":
        target_script = os.path.join("backend", "scanner.py")
        sys.exit(subprocess.call([sys.executable, target_script] + extra_args))
    elif cmd == "demo":
        target_script = os.path.join("backend", "vulnerable_test_app.py")
        sys.exit(subprocess.call([sys.executable, target_script] + extra_args))
    elif cmd == "test":
        sys.exit(subprocess.call([sys.executable, "-m", "pytest", "tests/"] + extra_args))
    else:
        print(f"[!] Unknown command: '{cmd}'")
        print("Available commands: ui, api, ui-build, scan, demo, test")
        sys.exit(1)


if __name__ == "__main__":
    main()
