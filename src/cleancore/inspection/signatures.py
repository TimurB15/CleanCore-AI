"""Authenticode verification through the Windows trust provider (WinVerifyTrust).

Verification is offline: revocation checks are disabled and URL retrieval is limited to the local
cache, so no network access happens. A missing signature is never proof of malice; it is a weak
indicator only.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from cleancore.core.engine import Engine, ScanContext
from cleancore.core.evidence import FileType
from cleancore.detection.findings import Finding, Severity, ThreatCategory

SignatureStatus = Literal["valid", "invalid", "unsigned", "unavailable"]

TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
TRUST_E_ACTION_UNKNOWN = 0x800B0002
TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
TRUST_E_BAD_DIGEST = 0x80096010
CERT_E_EXPIRED = 0x800B0101
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_CHAINING = 0x800B010A
CERT_E_REVOKED = 0x800B010C
CRYPT_E_SECURITY_SETTINGS = 0x80092026
CRYPT_E_FILE_ERROR = 0x80092003

_UNSIGNED_CODES = {TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN}
_MESSAGES = {
    0: "Authenticode signature is valid and chains to a trusted root.",
    TRUST_E_NOSIGNATURE: "The file carries no Authenticode signature.",
    TRUST_E_SUBJECT_FORM_UNKNOWN: "The file format is not supported by the trust provider (no signature).",
    TRUST_E_PROVIDER_UNKNOWN: "No trust provider is available for this file type.",
    TRUST_E_SUBJECT_NOT_TRUSTED: "The signature is not trusted.",
    TRUST_E_EXPLICIT_DISTRUST: "The signing certificate is explicitly distrusted.",
    TRUST_E_BAD_DIGEST: "The file was modified after signing (digest mismatch).",
    CERT_E_EXPIRED: "The signing certificate is expired.",
    CERT_E_UNTRUSTEDROOT: "The signature chains to an untrusted root certificate.",
    CERT_E_CHAINING: "The certificate chain could not be built.",
    CERT_E_REVOKED: "The signing certificate was revoked.",
    CRYPT_E_SECURITY_SETTINGS: "Local security settings blocked verification.",
    CRYPT_E_FILE_ERROR: "The file could not be read for verification.",
}


class SignatureInfo(BaseModel):
    present: bool
    status: SignatureStatus
    code: int | None = None
    message: str = ""

    @property
    def valid(self) -> bool:
        return self.status == "valid"


def security_directory(header: bytes) -> tuple[int, int] | None:
    """Return (file offset, size) of the PE certificate table from the headers, or None."""
    try:
        if header[:2] != b"MZ" or len(header) < 0x40:
            return None
        e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
        if header[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", header, opt)[0]
        if magic not in (0x10B, 0x20B):
            return None
        dirs = opt + (96 if magic == 0x10B else 112)
        off, size = struct.unpack_from("<II", header, dirs + 4 * 8)
        return (off, size) if off > 0 and size >= 8 else None
    except (struct.error, IndexError):
        return None


def _certificate_table_present(path: Path) -> bool:
    """Check the security directory without loading the whole file."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
            size = fh.seek(0, os.SEEK_END)
    except OSError:
        return False
    sec = security_directory(head)
    return sec is not None and sec[0] + 8 <= size


if sys.platform == "win32":
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    _WINTRUST_ACTION_GENERIC_VERIFY_V2 = _GUID(
        0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
    )
    _WTD_UI_NONE = 2
    _WTD_REVOKE_NONE = 0
    _WTD_CHOICE_FILE = 1
    _WTD_STATEACTION_VERIFY = 1
    _WTD_STATEACTION_CLOSE = 2
    _WTD_REVOCATION_CHECK_NONE = 0x10
    _WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000

    def _win_verify_trust(path: str) -> int:
        wintrust = ctypes.WinDLL("wintrust.dll", use_last_error=True)
        fn = wintrust.WinVerifyTrust
        fn.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
        fn.restype = ctypes.c_long
        file_info = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), path, None, None)
        data = _WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
        data.dwUIChoice = _WTD_UI_NONE
        data.fdwRevocationChecks = _WTD_REVOKE_NONE
        data.dwUnionChoice = _WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(file_info)
        data.dwStateAction = _WTD_STATEACTION_VERIFY
        data.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL | _WTD_REVOCATION_CHECK_NONE
        guid = _WINTRUST_ACTION_GENERIC_VERIFY_V2
        invalid_hwnd = wintypes.HWND(-1)  # INVALID_HANDLE_VALUE: never show UI
        try:
            result = fn(invalid_hwnd, ctypes.byref(guid), ctypes.byref(data))
        finally:
            data.dwStateAction = _WTD_STATEACTION_CLOSE
            fn(invalid_hwnd, ctypes.byref(guid), ctypes.byref(data))
        return result & 0xFFFFFFFF


def verify_file(path: str | Path) -> SignatureInfo:
    """Verify the embedded Authenticode signature of a file on disk (offline)."""
    path = Path(path)
    present = _certificate_table_present(path)
    if sys.platform != "win32":
        return SignatureInfo(present=present, status="unavailable", code=None,
                             message="Authenticode verification requires Windows.")
    if not path.is_file():
        return SignatureInfo(present=False, status="unavailable", code=None, message="File not found.")
    try:
        code = _win_verify_trust(str(path.resolve()))
    except OSError as exc:
        return SignatureInfo(present=present, status="unavailable", code=None,
                             message=f"WinVerifyTrust unavailable: {exc}")
    message = _MESSAGES.get(code, f"Signature verification failed (0x{code:08X}).")
    if code == 0:
        return SignatureInfo(present=True, status="valid", code=0, message=message)
    if not present and code in _UNSIGNED_CODES:
        return SignatureInfo(present=False, status="unsigned", code=code, message=message)
    if present:
        if code in _UNSIGNED_CODES:
            message = "A certificate table is present but contains no verifiable signature."
        return SignatureInfo(present=True, status="invalid", code=code, message=message)
    # no embedded certificate table, but the provider reported some other failure
    return SignatureInfo(present=False, status="unsigned", code=code, message=message)


def verify_bytes(data: bytes, suffix: str = ".exe") -> SignatureInfo:
    """Verify in-memory content by writing it to a private temporary file (removed afterwards)."""
    fd, name = tempfile.mkstemp(prefix="cleancore-sig-", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return verify_file(name)
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass


class SignatureEngine(Engine):
    name = "authenticode"
    optional = False
    content_engine = False

    def available(self) -> tuple[bool, str | None, str | None]:
        if sys.platform != "win32":
            return False, None, "WinVerifyTrust is only available on Windows"
        return True, "WinVerifyTrust", None

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.identity.file_type == FileType.PE

    def run(self, ctx: ScanContext) -> list[Finding]:
        info = verify_file(ctx.path) if ctx.path is not None else verify_bytes(ctx.data, ctx.identity.extension or ".exe")
        ctx.details["signature"] = info.model_dump()
        evidence = {"code": info.code, "status": info.status, "message": info.message}
        common = {"source": self.name, "category": ThreatCategory.SIGNATURE, "evidence": evidence, "location": "file"}
        if info.status == "valid":
            return [ctx.finding(kind="info", severity=Severity.INFO, confidence=1.0,
                                title="Valid Authenticode signature", description=info.message, **common)]
        if info.status == "invalid":
            return [ctx.finding(
                kind="indicator", severity=Severity.MEDIUM, confidence=0.7,
                title="Authenticode signature present but invalid",
                description=info.message + " The file may have been modified after it was signed.",
                recommended_action="Compare with a vendor-original copy before trusting this file.",
                **common)]
        if info.status == "unsigned":
            return [ctx.finding(
                kind="indicator", severity=Severity.LOW, confidence=0.3, title="File is not signed",
                description="No embedded Authenticode signature. Many legitimate programs are unsigned; "
                            "this is not evidence of malware.",
                **common)]
        return [ctx.finding(kind="info", severity=Severity.INFO, confidence=0.5,
                            title="Signature could not be verified", description=info.message, **common)]
