"""RFC 9106 Argon2id Password Hashing and ALL-Mode Authentication Gate.

Provides a zero-mandatory-external-dependency, pure-Python + optional C-extension
Argon2id (RFC 9106) password hasher and verifier, along with rate limiting,
temporary lockout, hidden password prompting, and local non-committed secret configuration.

Security Properties:
- Never stores or compares passwords in plaintext.
- Never commits password values or hashes containing recoverable secrets to GitHub.
- Supports standard PHC string format:
    $argon2id$v=19$m=<memory_kib>,t=<time_cost>,p=<parallelism>$<b64_salt>$<b64_tag>
- Uses `argon2-cffi` when installed for C-speed hashing, or falls back to a strict,
  standards-compliant RFC 9106 Argon2id implementation in Python's standard library
  (`hashlib.blake2b` + Argon2id G-compression block function).
- Enforces rate limiting and temporary lockout against repeated password guessing.
"""

from dataclasses import dataclass, field
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
from typing import Any, Callable, Dict, Optional, TextIO, Tuple

# Default local untracked configuration path (must be in .gitignore)
DEFAULT_ALL_MODE_AUTH_FILE = ".scan_crawl_all_auth.json"
ENV_ALL_MODE_PASSWORD_HASH = "SCAN_CRAWL_ALL_PASSWORD_HASH"

# Rate-limiting & lockout policy
DEFAULT_MAX_FAILED_ATTEMPTS = 3
DEFAULT_LOCKOUT_SECONDS = 30.0
DEFAULT_BACKOFF_BASE_SECONDS = 0.25
MIN_PASSWORD_LENGTH = 10


def _b64_encode_nopad(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _b64_decode_nopad(text: str) -> bytes:
    padding = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.b64decode(text + padding)


def _blake2b_long(data: bytes, out_len: int) -> bytes:
    """RFC 9106 Section 3.3 variable-length BLAKE2b hash function H'."""
    if out_len <= 0:
        raise ValueError("out_len must be positive")
    len_bytes = struct.pack("<I", out_len)
    if out_len <= 64:
        return hashlib.blake2b(len_bytes + data, digest_size=out_len).digest()
    r = ((out_len + 31) // 32) - 2
    v = hashlib.blake2b(len_bytes + data, digest_size=64).digest()
    blocks = [v[:32]]
    for _ in range(1, r):
        v = hashlib.blake2b(v, digest_size=64).digest()
        blocks.append(v[:32])
    rem = out_len - 32 * r
    v_last = hashlib.blake2b(v, digest_size=rem).digest()
    blocks.append(v_last)
    return b"".join(blocks)


def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | ((x << (64 - n)) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF


def _f_blamka(x: int, y: int) -> int:
    m = 0xFFFFFFFF
    xy = ((x & m) * (y & m)) << 1
    return (x + y + xy) & 0xFFFFFFFFFFFFFFFF


def _g_round(v: list, a: int, b: int, c: int, d: int) -> None:
    m64 = 0xFFFFFFFFFFFFFFFF
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = (va + vb + (((va & 0xFFFFFFFF) * (vb & 0xFFFFFFFF)) << 1)) & m64
    vd = _rotr64(vd ^ va, 32)
    vc = (vc + vd + (((vc & 0xFFFFFFFF) * (vd & 0xFFFFFFFF)) << 1)) & m64
    vb = _rotr64(vb ^ vc, 24)
    va = (va + vb + (((va & 0xFFFFFFFF) * (vb & 0xFFFFFFFF)) << 1)) & m64
    vd = _rotr64(vd ^ va, 16)
    vc = (vc + vd + (((vc & 0xFFFFFFFF) * (vd & 0xFFFFFFFF)) << 1)) & m64
    vb = _rotr64(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _permute_p(s: list) -> None:
    """Apply BLAKE2b permutation P on 16 64-bit words in-place."""
    _g_round(s, 0, 4, 8, 12)
    _g_round(s, 1, 5, 9, 13)
    _g_round(s, 2, 6, 10, 14)
    _g_round(s, 3, 7, 11, 15)
    _g_round(s, 0, 5, 10, 15)
    _g_round(s, 1, 6, 11, 12)
    _g_round(s, 2, 7, 8, 13)
    _g_round(s, 3, 4, 9, 14)


def _compress_g(block_x: Tuple[int, ...], block_y: Tuple[int, ...]) -> Tuple[int, ...]:
    """RFC 9106 Section 3.5 compression function G(X, Y) on 1024-byte (128x uint64) blocks."""
    r = [x ^ y for x, y in zip(block_x, block_y)]
    q = list(r)
    # Row-wise permutations (8 rows of 16 64-bit words)
    for row in range(8):
        base = row * 16
        sub = q[base : base + 16]
        _permute_p(sub)
        q[base : base + 16] = sub
    # Column-wise permutations (8 columns of 16 64-bit words: pairs of 64-bit words)
    for col in range(8):
        indices = [
            row * 16 + 2 * col + offset
            for row in range(8)
            for offset in (0, 1)
        ]
        sub = [q[idx] for idx in indices]
        _permute_p(sub)
        for idx, val in zip(indices, sub):
            q[idx] = val
    return tuple(q[i] ^ r[i] for i in range(128))


def _bytes_to_block(raw: bytes) -> Tuple[int, ...]:
    return struct.unpack("<128Q", raw)


def _block_to_bytes(block: Tuple[int, ...]) -> bytes:
    return struct.pack("<128Q", *block)


def _xor_blocks(a: Tuple[int, ...], b: Tuple[int, ...]) -> Tuple[int, ...]:
    return tuple(x ^ y for x, y in zip(a, b))


def _argon2id_raw_python(
    password: bytes,
    salt: bytes,
    *,
    time_cost: int = 2,
    memory_kib: int = 256,
    parallelism: int = 1,
    tag_len: int = 32,
) -> bytes:
    """RFC 9106 Argon2id (type=2, version=0x13) pure-Python implementation."""
    if time_cost < 1:
        raise ValueError("time_cost must be >= 1")
    if parallelism < 1:
        raise ValueError("parallelism must be >= 1")
    if len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")

    argon2_type = 2  # Argon2id
    version = 0x13
    # Initial hash H_0 (RFC 9106 Section 3.2)
    h0_input = struct.pack(
        "<IIIIIII",
        parallelism,
        tag_len,
        memory_kib,
        time_cost,
        version,
        argon2_type,
        len(password),
    )
    h0_input += password
    h0_input += struct.pack("<I", len(salt)) + salt
    h0_input += struct.pack("<I", 0)  # secret length = 0
    h0_input += struct.pack("<I", 0)  # associated data length = 0
    h0 = hashlib.blake2b(h0_input, digest_size=64).digest()

    m_prime = 4 * parallelism * max(2, memory_kib // (4 * parallelism))
    q = m_prime // parallelism  # columns per lane
    segment_length = q // 4

    zero_block = (0,) * 128
    memory = [[zero_block for _ in range(q)] for _ in range(parallelism)]

    for lane in range(parallelism):
        b0 = _blake2b_long(h0 + struct.pack("<II", 0, lane), 1024)
        b1 = _blake2b_long(h0 + struct.pack("<II", 1, lane), 1024)
        memory[lane][0] = _bytes_to_block(b0)
        memory[lane][1] = _bytes_to_block(b1)

    for pass_num in range(time_cost):
        for slice_num in range(4):
            for lane in range(parallelism):
                data_independent = (pass_num == 0) and (slice_num < 2)
                addr_block: Tuple[int, ...] = zero_block
                counter = 0
                if data_independent:
                    counter = 1
                    input_block = (
                        pass_num,
                        lane,
                        slice_num,
                        m_prime,
                        time_cost,
                        argon2_type,
                        counter,
                    ) + (0,) * 121
                    addr_block = _compress_g(
                        zero_block,
                        _compress_g(zero_block, input_block),
                    )

                for idx in range(segment_length):
                    if pass_num == 0 and slice_num == 0 and idx < 2:
                        continue

                    curr_col = slice_num * segment_length + idx
                    prev_col = (curr_col - 1) % q

                    if data_independent:
                        if idx > 0 and idx % 128 == 0:
                            counter += 1
                            input_block = (
                                pass_num,
                                lane,
                                slice_num,
                                m_prime,
                                time_cost,
                                argon2_type,
                                counter,
                            ) + (0,) * 121
                            addr_block = _compress_g(
                                zero_block,
                                _compress_g(zero_block, input_block),
                            )
                        pseudo_rand = addr_block[idx % 128]
                    else:
                        pseudo_rand = memory[lane][prev_col][0]

                    j1 = pseudo_rand & 0xFFFFFFFF
                    j2 = (pseudo_rand >> 32) & 0xFFFFFFFF
                    ref_lane = lane if (pass_num == 0 and slice_num == 0) else (j2 % parallelism)

                    if pass_num == 0:
                        if slice_num == 0 or lane == ref_lane:
                            ref_area_size = slice_num * segment_length + idx - 1
                        else:
                            ref_area_size = slice_num * segment_length - (1 if idx == 0 else 0)
                    else:
                        if lane == ref_lane:
                            ref_area_size = q - segment_length + idx - 1
                        else:
                            ref_area_size = q - segment_length - (1 if idx == 0 else 0)

                    ref_area_size = max(1, ref_area_size)
                    rel_pos = (j1 * j1) >> 32
                    rel_pos = ref_area_size - 1 - ((ref_area_size * rel_pos) >> 32)
                    start_pos = (
                        0
                        if (pass_num == 0 or slice_num == 3)
                        else (slice_num + 1) * segment_length
                    )
                    ref_col = (start_pos + rel_pos) % q

                    new_block = _compress_g(memory[lane][prev_col], memory[ref_lane][ref_col])
                    if pass_num == 0:
                        memory[lane][curr_col] = new_block
                    else:
                        memory[lane][curr_col] = _xor_blocks(memory[lane][curr_col], new_block)

    final_block = memory[0][q - 1]
    for lane in range(1, parallelism):
        final_block = _xor_blocks(final_block, memory[lane][q - 1])

    return _blake2b_long(_block_to_bytes(final_block), tag_len)


def get_argon2id_backend() -> str:
    """Return the active Argon2id cryptographic backend ('argon2-cffi' or 'rfc9106-stdlib')."""
    try:
        import argon2.low_level  # type: ignore  # noqa: F401

        return "argon2-cffi"
    except Exception:
        return "rfc9106-stdlib"


def _compute_argon2id_tag(
    password: bytes,
    salt: bytes,
    *,
    time_cost: int,
    memory_kib: int,
    parallelism: int,
    tag_len: int,
    force_pure_python: bool = False,
) -> bytes:
    """Compute an RFC 9106 Argon2id tag using argon2-cffi (libargon2 C reference) when available."""
    if not force_pure_python:
        try:
            from argon2.low_level import Type, hash_secret_raw  # type: ignore

            return bytes(
                hash_secret_raw(
                    secret=password,
                    salt=salt,
                    time_cost=int(time_cost),
                    memory_cost=int(memory_kib),
                    parallelism=int(parallelism),
                    hash_len=int(tag_len),
                    type=Type.ID,
                    version=19,
                )
            )
        except Exception:
            pass
    return _argon2id_raw_python(
        password,
        salt,
        time_cost=time_cost,
        memory_kib=memory_kib,
        parallelism=parallelism,
        tag_len=tag_len,
    )


def hash_all_mode_password(
    password: str,
    *,
    salt: Optional[bytes] = None,
    time_cost: int = 2,
    memory_kib: int = 512,
    parallelism: int = 1,
    tag_len: int = 32,
    force_pure_python: bool = False,
) -> str:
    """Hash a password using Argon2id (preferring argon2-cffi) and return a standard PHC format string."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    raw_salt = salt if salt is not None else secrets.token_bytes(16)
    if len(raw_salt) < 8:
        raise ValueError("Salt must be at least 8 bytes.")

    tag = _compute_argon2id_tag(
        password.encode("utf-8"),
        raw_salt,
        time_cost=time_cost,
        memory_kib=memory_kib,
        parallelism=parallelism,
        tag_len=tag_len,
        force_pure_python=force_pure_python,
    )
    b64_salt = _b64_encode_nopad(raw_salt)
    b64_tag = _b64_encode_nopad(tag)
    return f"$argon2id$v=19$m={memory_kib},t={time_cost},p={parallelism}${b64_salt}${b64_tag}"


def verify_all_mode_password(
    password: str,
    encoded_hash: str,
    *,
    force_pure_python: bool = False,
) -> bool:
    """Constant-time verification of an Argon2id PHC string against a password."""
    if not isinstance(password, str) or not isinstance(encoded_hash, str):
        return False
    parts = encoded_hash.strip().split("$")
    # Expected: ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', '<salt>', '<tag>']
    if len(parts) != 6 or parts[1] != "argon2id" or parts[2] != "v=19":
        return False
    try:
        params: Dict[str, int] = {}
        for kv in parts[3].split(","):
            k, v = kv.split("=", 1)
            params[k.strip()] = int(v.strip())
        memory_kib = params["m"]
        time_cost = params["t"]
        parallelism = params["p"]
        if memory_kib < 8 or memory_kib > 262144 or time_cost < 1 or time_cost > 32 or parallelism < 1 or parallelism > 16:
            return False
        raw_salt = _b64_decode_nopad(parts[4])
        expected_tag = _b64_decode_nopad(parts[5])
        if len(raw_salt) < 8 or len(expected_tag) < 16:
            return False
        computed_tag = _compute_argon2id_tag(
            password.encode("utf-8"),
            raw_salt,
            time_cost=time_cost,
            memory_kib=memory_kib,
            parallelism=parallelism,
            tag_len=len(expected_tag),
            force_pure_python=force_pure_python,
        )
        return hmac.compare_digest(computed_tag, expected_tag)
    except Exception:
        return False


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Validate that a configured ALL-mode password meets enterprise complexity rules."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return (
            False,
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.",
        )
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_upper and has_lower and has_digit):
        return (
            False,
            "Password must include at least one uppercase letter, one lowercase letter, and one digit.",
        )
    return True, "Password meets strength policy."


@dataclass
class AllModePasswordManager:
    """Manages Argon2id ALL-mode password storage, verification, rate limiting, and lockout."""

    auth_file_path: Optional[str] = None
    max_failed_attempts: int = DEFAULT_MAX_FAILED_ATTEMPTS
    lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS
    backoff_base_seconds: float = DEFAULT_BACKOFF_BASE_SECONDS
    clock_fn: Callable[[], float] = time.monotonic
    sleep_fn: Callable[[float], None] = time.sleep
    _failed_attempts: int = field(default=0, init=False)
    _locked_until: float = field(default=0.0, init=False)
    _in_memory_hash: Optional[str] = field(default=None, init=False)

    def _resolved_auth_file(self) -> str:
        if self.auth_file_path:
            return os.path.abspath(self.auth_file_path)
        project_root = os.path.dirname(os.path.abspath(__file__))
        return os.path.abspath(os.path.join(project_root, DEFAULT_ALL_MODE_AUTH_FILE))

    def load_configured_hash(self) -> Optional[str]:
        """Return configured Argon2id hash from in-memory state, env var, or local untracked file."""
        if self._in_memory_hash:
            return self._in_memory_hash

        env_hash = os.environ.get(ENV_ALL_MODE_PASSWORD_HASH, "").strip()
        if env_hash and env_hash.startswith("$argon2id$"):
            return env_hash

        path = self._resolved_auth_file()
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                stored = str(payload.get("argon2id_hash", "")).strip()
                if stored.startswith("$argon2id$"):
                    return stored
            except (OSError, json.JSONDecodeError, ValueError):
                return None
        return None

    def is_configured(self) -> bool:
        return self.load_configured_hash() is not None

    def configure_password(self, new_password: str, *, persist: bool = True) -> str:
        """Validate, hash with Argon2id, and store the ALL-mode password hash (never plaintext)."""
        ok, reason = validate_password_strength(new_password)
        if not ok:
            raise ValueError(reason)

        phc_hash = hash_all_mode_password(new_password)
        self._in_memory_hash = phc_hash

        if persist:
            path = self._resolved_auth_file()
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "algorithm": "argon2id",
                "rfc": "RFC 9106",
                "argon2id_hash": phc_hash,
                "configured_at_epoch": int(time.time()),
            }
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return phc_hash

    def remaining_lockout_seconds(self) -> float:
        now = self.clock_fn()
        if now < self._locked_until:
            return max(0.0, self._locked_until - now)
        return 0.0

    def is_locked_out(self) -> bool:
        return self.remaining_lockout_seconds() > 0.0

    def verify_attempt(self, candidate_password: str) -> Tuple[bool, str]:
        """Verify an ALL-mode password attempt with progressive backoff and temporary lockout."""
        rem = self.remaining_lockout_seconds()
        if rem > 0.0:
            return (
                False,
                f"ALL mode is temporarily locked due to repeated failed attempts. Try again in {int(round(rem))}s.",
            )

        configured_hash = self.load_configured_hash()
        if not configured_hash:
            return (
                False,
                "ALL-mode password is not configured. Configure an Argon2id password first.",
            )

        if verify_all_mode_password(candidate_password or "", configured_hash):
            self._failed_attempts = 0
            self._locked_until = 0.0
            return True, "ALL-mode password verified."

        self._failed_attempts += 1
        if self.backoff_base_seconds > 0:
            delay = self.backoff_base_seconds * (2 ** max(0, self._failed_attempts - 1))
            self.sleep_fn(min(delay, 2.0))

        if self._failed_attempts >= self.max_failed_attempts:
            self._locked_until = self.clock_fn() + self.lockout_seconds
            self._failed_attempts = 0
            return (
                False,
                f"Maximum password attempts exceeded. ALL mode is locked for {int(self.lockout_seconds)} seconds.",
            )

        attempts_left = max(0, self.max_failed_attempts - self._failed_attempts)
        return (
            False,
            f"Invalid ALL-mode password ({attempts_left} attempt{'s' if attempts_left != 1 else ''} remaining before lockout).",
        )


def read_hidden_password(
    prompt: str = "Enter ALL-mode password: ",
    *,
    password_input_fn: Optional[Callable[[str], str]] = None,
    fallback_input_fn: Optional[Callable[[str], str]] = None,
    stream: Optional[TextIO] = None,
) -> str:
    """Read a password without echoing characters to the terminal."""
    if password_input_fn is not None:
        return password_input_fn(prompt)
    try:
        return getpass.getpass(prompt=prompt, stream=stream)
    except (OSError, Exception):
        if fallback_input_fn is not None:
            return fallback_input_fn(prompt)
        return ""
