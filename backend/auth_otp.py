"""Deprecated legacy OTP router.

This module previously exposed unauthenticated ``/auth/send-otp`` and
``/auth/verify-otp`` routes backed by an in-memory dictionary with no attempt
limits and an unconditional ``dev_otp`` response leak. It is no longer mounted
in ``backend.main``.

Use the database-backed, rate-limited endpoints under ``/api/auth/otp/send``
and ``/api/auth/otp/verify`` implemented via ``backend.auth.AuthService``.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/auth", tags=["auth-deprecated"])


@router.post("/send-otp")
def deprecated_send_otp() -> None:
    raise HTTPException(
        status_code=410,
        detail="This endpoint has been retired. Use POST /api/auth/otp/send.",
    )


@router.post("/verify-otp")
def deprecated_verify_otp() -> None:
    raise HTTPException(
        status_code=410,
        detail="This endpoint has been retired. Use POST /api/auth/otp/verify.",
    )
