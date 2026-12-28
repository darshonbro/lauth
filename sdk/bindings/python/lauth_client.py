"""Drop-in Python ctypes wrapper for the native lauth.dll SDK (for PyInstaller / Python EXEs)."""

import ctypes
from ctypes import POINTER, Structure, byref, c_char, c_char_p, c_int, c_int64, c_size_t, c_uint32, c_uint8, c_void_p
from pathlib import Path
from typing import Tuple


class LAuthConfig(Structure):
    _fields_ = [
        ("api_base_url", c_char_p),
        ("project_id", c_char_p),
        ("public_key_32", POINTER(c_uint8)),
        ("secondary_public_key_32", POINTER(c_uint8)),
        ("tls_spki_sha256_pin", c_char_p),
        ("client_version", c_char_p),
        ("flags", c_uint32),
    ]


class LAuthSessionInfo(Structure):
    _fields_ = [
        ("verified", c_int),
        ("from_offline_cache", c_int),
        ("should_refresh", c_int),
        ("issued_at", c_int64),
        ("refresh_after", c_int64),
        ("expires_at", c_int64),
        ("machine_id", c_char * 65),
        ("entitlements", c_char * 512),
        ("feature_config", c_char * 4096),
        ("last_error", c_char * 256),
    ]


class LAuthClient:
    def __init__(
        self,
        dll_path: str | Path,
        api_base_url: str,
        project_id: str,
        public_key_32: bytes,
        client_version: str = "1.0.0",
        flags: int = 7,
        secondary_public_key_32: bytes | None = None,
        tls_spki_sha256_pin: str | None = None,
    ) -> None:
        if len(public_key_32) != 32:
            raise ValueError("public_key_32 must be exactly 32 bytes")

        self._dll = ctypes.CDLL(str(dll_path))
        self._dll.lauth_create.argtypes = [POINTER(LAuthConfig)]
        self._dll.lauth_create.restype = c_void_p
        self._dll.lauth_destroy.argtypes = [c_void_p]
        self._dll.lauth_verify.argtypes = [c_void_p, c_char_p, POINTER(LAuthSessionInfo)]
        self._dll.lauth_verify.restype = c_int
        self._dll.lauth_decrypt_asset.argtypes = [
            c_void_p,
            POINTER(c_uint8),
            c_size_t,
            POINTER(POINTER(c_uint8)),
            POINTER(c_size_t),
        ]
        self._dll.lauth_decrypt_asset.restype = c_int
        self._dll.lauth_secure_free.argtypes = [c_void_p, c_size_t]
        self._dll.lauth_status_string.argtypes = [c_int]
        self._dll.lauth_status_string.restype = c_char_p

        key_buf = (c_uint8 * 32)(*public_key_32)
        key2_buf = (c_uint8 * 32)(*secondary_public_key_32) if secondary_public_key_32 else None
        cfg = LAuthConfig(
            api_base_url.encode("utf-8"),
            project_id.encode("utf-8"),
            key_buf,
            key2_buf,
            tls_spki_sha256_pin.encode("utf-8") if tls_spki_sha256_pin else None,
            client_version.encode("utf-8"),
            flags,
        )
        self._handle = self._dll.lauth_create(byref(cfg))
        if not self._handle:
            raise RuntimeError("Failed to create LAuth client handle")

    def verify(self, license_key: str) -> Tuple[int, dict]:
        info = LAuthSessionInfo()
        status = self._dll.lauth_verify(self._handle, license_key.encode("utf-8"), byref(info))
        return status, {
            "status_name": self._dll.lauth_status_string(status).decode("utf-8"),
            "verified": bool(info.verified),
            "from_offline_cache": bool(info.from_offline_cache),
            "should_refresh": bool(info.should_refresh),
            "issued_at": info.issued_at,
            "refresh_after": info.refresh_after,
            "expires_at": info.expires_at,
            "machine_id": info.machine_id.decode("utf-8"),
            "entitlements": info.entitlements.decode("utf-8"),
            "feature_config": info.feature_config.decode("utf-8"),
            "last_error": info.last_error.decode("utf-8"),
        }

    def decrypt_asset(self, encrypted_blob: bytes) -> bytes:
        in_buf = (c_uint8 * len(encrypted_blob)).from_buffer_copy(encrypted_blob)
        out_ptr = POINTER(c_uint8)()
        out_len = c_size_t(0)
        st = self._dll.lauth_decrypt_asset(self._handle, in_buf, len(encrypted_blob), byref(out_ptr), byref(out_len))
        if st != 0:
            name = self._dll.lauth_status_string(st).decode("utf-8")
            raise PermissionError(f"Asset decryption denied: {name}")
        try:
            return bytes(ctypes.string_at(out_ptr, out_len.value))
        finally:
            self._dll.lauth_secure_free(out_ptr, out_len)

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._dll.lauth_destroy(self._handle)
            self._handle = None

    def __enter__(self) -> "LAuthClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()
