"""
WebShield Enterprise — SMTP Email Helper (OTP, Login Alert, Welcome Email)
"""
import logging
import os
import smtplib
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from email.utils import make_msgid

logger = logging.getLogger("webshield.mailer")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WELCOME_BANNER_PATH = os.path.join(PROJECT_ROOT, "backend", "assets", "welcome_banner.png")


def _smtp_config():
    host = os.environ.get("SMTP_HOST", "").strip()
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    port = int(os.environ.get("SMTP_PORT", "587"))
    return host, port, user, password


def _send_email(
    to_email: str,
    subject: str,
    plain_text: str,
    html_body: str,
    inline_image_path: str | None = None,
    inline_cid: str | None = None,
) -> bool:
    host, port, user, password = _smtp_config()
    if not host or not user or not password:
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"WebShield Enterprise <{user}>"
    msg["To"] = to_email
    msg.set_content(plain_text)
    msg.add_alternative(html_body, subtype="html")

    if inline_image_path and inline_cid and os.path.isfile(inline_image_path):
        try:
            with open(inline_image_path, "rb") as img_file:
                img_data = img_file.read()
            html_part = msg.get_payload()[1]
            html_part.add_related(
                img_data,
                maintype="image",
                subtype="png",
                cid=f"<{inline_cid}>",
                filename="welcome_banner.png",
            )
        except Exception as exc:
            logger.warning("Failed to attach inline email image: %s", exc)

    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(msg)
        return True
    except Exception as exc:
        logger.warning("SMTP send failed to %s: %s", to_email, exc)
        return False


def _wrap_html(title: str, inner_html: str, footer_extra: str = "") -> str:
    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#F4F7F5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#122C21;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:580px;margin:0 auto;background:#FFFFFF;border-radius:14px;overflow:hidden;border:1px solid #DCE8E0;">
    <tr>
      <td style="background:#122C21;padding:22px 28px;color:#FFFFFF;">
        <div style="font-size:11px;letter-spacing:1.5px;text-transform:uppercase;color:#88D8B0;font-weight:700;">WebShield Enterprise v3.0</div>
        <div style="font-size:20px;font-weight:700;margin-top:4px;">{title}</div>
      </td>
    </tr>
    <tr>
      <td style="padding:26px 28px;font-size:14px;line-height:1.6;color:#1F3A2E;">
        {inner_html}
      </td>
    </tr>
    {footer_extra}
    <tr>
      <td style="padding:16px 28px;background:#F7FAF8;border-top:1px solid #E6EFE9;font-size:12px;color:#5A7367;text-align:center;">
        WebShield Security Audit Platform &bull; Automated Security Notification
      </td>
    </tr>
  </table>
</body>
</html>"""


def send_otp_email(to_email: str, otp_code: str) -> bool:
    """Send 6-digit password reset OTP email."""
    plain = (
        f"Your WebShield Enterprise password reset OTP is: {otp_code}\n"
        f"This code expires in 10 minutes. If you did not request this, ignore this email."
    )
    inner = f"""
      <p style="margin:0 0 14px;">We received a request to reset your WebShield Enterprise password.</p>
      <div style="margin:18px 0;padding:18px;background:#F0F9F4;border:1px dashed #4EA87D;border-radius:10px;text-align:center;">
        <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#2D6A4F;font-weight:700;">Your 6-Digit OTP</div>
        <div style="font-size:32px;font-weight:800;letter-spacing:8px;color:#122C21;margin-top:6px;">{otp_code}</div>
      </div>
      <p style="margin:0;color:#5A7367;font-size:13px;">This code is valid for <strong>10 minutes</strong>. Never share this OTP with anyone.</p>
    """
    return _send_email(
        to_email=to_email,
        subject="WebShield Enterprise — Password Reset OTP",
        plain_text=plain,
        html_body=_wrap_html("Password Reset Verification", inner),
    )


def send_login_alert_email(to_email: str, name: str, ip_address: str | None = None) -> bool:
    """Send immediate login notification with timestamp and IP."""
    ist = timezone(timedelta(hours=5, minutes=30))
    now_ist = datetime.now(ist).strftime("%d %b %Y, %I:%M:%S %p IST")
    ip_label = ip_address or "Unknown IP"
    plain = (
        f"Hi {name},\n\n"
        f"A new sign-in to your WebShield Enterprise account ({to_email}) was detected.\n"
        f"Time: {now_ist}\n"
        f"IP Address: {ip_label}\n\n"
        f"If this wasn't you, reset your password immediately."
    )
    inner = f"""
      <p style="margin:0 0 12px;">Hi <strong>{name}</strong>,</p>
      <p style="margin:0 0 16px;">A new sign-in to your WebShield Enterprise workspace was just detected:</p>
      <table role="presentation" width="100%" cellspacing="0" cellpadding="8" style="background:#F7FAF8;border:1px solid #DCE8E0;border-radius:8px;font-size:13px;">
        <tr><td style="color:#5A7367;width:110px;">Account</td><td style="font-weight:600;">{to_email}</td></tr>
        <tr><td style="color:#5A7367;">Login Time</td><td style="font-weight:600;">{now_ist}</td></tr>
        <tr><td style="color:#5A7367;">IP Address</td><td style="font-weight:600;">{ip_label}</td></tr>
      </table>
      <p style="margin:16px 0 0;color:#5A7367;font-size:13px;">If this was not you, please reset your password immediately from the Sign In screen.</p>
    """
    return _send_email(
        to_email=to_email,
        subject="WebShield Security Alert — New Login Detected",
        plain_text=plain,
        html_body=_wrap_html("New Sign-In Detected", inner),
    )


def send_welcome_email(to_email: str, name: str) -> bool:
    """Send welcome email on account creation with themed banner image at the bottom."""
    cid = make_msgid(domain="webshield.local").strip("<>")
    has_banner = os.path.isfile(WELCOME_BANNER_PATH)
    plain = (
        f"Welcome to WebShield Enterprise, {name}!\n\n"
        f"Your security operator account ({to_email}) has been created.\n"
        f"You can now run security scans, inspect findings, and verify fixes."
    )
    inner = f"""
      <p style="margin:0 0 12px;">Welcome aboard, <strong>{name}</strong>!</p>
      <p style="margin:0 0 14px;">Your <strong>WebShield Enterprise</strong> operator account is now active. You have full access to:</p>
      <ul style="margin:0 0 16px;padding-left:18px;color:#1F3A2E;">
        <li>12+ Automated Security Analyzers (XSS, SQLi, CORS, SSL/TLS, LFI, SSRF)</li>
        <li>Real-Time Threat Monitor &amp; Attack Surface Reconnaissance</li>
        <li>Differential Fix Verification &amp; PDF/HTML Audit Reports</li>
      </ul>
      <p style="margin:0;font-size:13px;color:#5A7367;">Registered Email: <strong>{to_email}</strong></p>
    """
    banner_row = ""
    if has_banner:
        banner_row = f"""
        <tr>
          <td style="padding:0 28px 22px;">
            <img src="cid:{cid}" alt="WebShield Enterprise Security" style="width:100%;height:auto;border-radius:10px;display:block;border:1px solid #DCE8E0;" />
          </td>
        </tr>"""
    return _send_email(
        to_email=to_email,
        subject="Welcome to WebShield Enterprise!",
        plain_text=plain,
        html_body=_wrap_html("Welcome to WebShield Enterprise", inner, footer_extra=banner_row),
        inline_image_path=WELCOME_BANNER_PATH if has_banner else None,
        inline_cid=cid if has_banner else None,
    )
