"""Email OTP authentication router (send and verify 6-digit OTP codes)."""

from __future__ import annotations

import hmac
import os
import secrets
import smtplib
import time
from email.message import EmailMessage

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

_OTP_TTL_SECONDS = 300
_OTP_STORE: dict[str, tuple[str, float]] = {}


class SendOtpRequest(BaseModel):
    email: str


class VerifyOtpRequest(BaseModel):
    email: str
    otp: str


def _send_via_smtp(recipient: str, otp: str) -> bool:
    host = os.getenv("SMTP_HOST", "").strip()
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASS", "").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    if not (host and user and password):
        return False

    msg = EmailMessage()
    msg["Subject"] = "Your LeashGuard Login OTP"
    msg["From"] = os.getenv("SMTP_FROM", user)
    msg["To"] = recipient
    msg.set_content(f"Your LeashGuard verification code is: {otp}\nIt expires in 5 minutes.")

    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)
    return True


@router.post("/send-otp")
def send_otp(payload: SendOtpRequest) -> dict[str, str]:
    """Generate a 6-digit OTP and send it via SMTP (or return dev_otp offline)."""
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Invalid email address")

    otp = f"{secrets.randbelow(1_000_000):06d}"
    _OTP_STORE[email] = (otp, time.time() + _OTP_TTL_SECONDS)

    if _send_via_smtp(email, otp):
        return {"status": "sent", "mode": "smtp", "email": email}
    return {"status": "sent", "mode": "dev", "email": email, "dev_otp": otp}


@router.post("/verify-otp")
def verify_otp(payload: VerifyOtpRequest) -> dict[str, str]:
    """Verify a 6-digit OTP for the given email."""
    email = payload.email.strip().lower()
    entry = _OTP_STORE.get(email)
    if not entry:
        raise HTTPException(status_code=400, detail="No OTP requested for this email")

    expected_otp, expires_at = entry
    if time.time() > expires_at:
        _OTP_STORE.pop(email, None)
        raise HTTPException(status_code=400, detail="OTP expired")

    if not hmac.compare_digest(payload.otp.strip(), expected_otp):
        raise HTTPException(status_code=401, detail="Invalid OTP")

    _OTP_STORE.pop(email, None)
    return {"status": "verified", "email": email}
