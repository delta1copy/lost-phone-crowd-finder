#!/usr/bin/env python3
"""Lost Phone Crowd Finder - core logic (Python standard library only).

Privacy design in one paragraph
-------------------------------
A registered phone holds a secret that never leaves the phone. Every
15 minutes it broadcasts a rotating Bluetooth-style ID:
``HMAC-SHA256(secret, "epoch:<n>")`` truncated to 16 bytes. Because the ID
changes every epoch and is a one-way HMAC, a stranger who sees it cannot
link it to the phone, to its owner, or to the ID from the previous epoch.

At registration the phone uploads only *hashes* of its upcoming rotating
IDs (a 24-hour window), so this server never learns the secret and cannot
compute future IDs itself. A helper phone that "hears" a rotating ID
reports it with a coarse location. The server hashes the reported ID,
matches it against the registered hashes, fuzzes the location to a
~111 m grid, stores only a salted hash of the helper's anonymous token
(never the token, never a name/account), and only accepts sightings while
the owner has switched Lost Mode on. Sightings expire automatically.
Only someone presenting the owner key can read a device's timeline.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import threading
import time
from dataclasses import dataclass, field

EPOCH_SECONDS = 15 * 60          # rotating ID lifetime: 15 minutes
WINDOW_EPOCHS = 96               # pre-registered hashes: 96 * 15 min = 24 h
GRID_DEGREES = 0.001             # location fuzz grid (~111 m of latitude)
DEFAULT_TTL_SECONDS = 7 * 24 * 3600
_PBKDF2_ROUNDS = 120_000


class FinderError(Exception):
    """Error with an HTTP-style status code, raised by the core logic."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def epoch_at(timestamp: float) -> int:
    return int(timestamp // EPOCH_SECONDS)


def rotating_id(secret_hex: str, epoch: int) -> str:
    """The Bluetooth-style ID a phone broadcasts during ``epoch``.

    This runs ON THE PHONE in a real deployment. It is in this module so
    the demo simulation and the tests can play the phone's role.
    """
    secret = bytes.fromhex(secret_hex)
    mac = hmac.new(secret, f"epoch:{epoch}".encode(), hashlib.sha256)
    return mac.hexdigest()[:32]  # 16 bytes, like a BLE advertisement payload


def _hash_id(rot_id: str) -> str:
    return hashlib.sha256(rot_id.encode()).hexdigest()


def fuzz_location(lat: float, lon: float) -> tuple[float, float]:
    """Snap a precise point to the centre of a ~111 m grid cell.

    The exact spot a helper stood is never stored; the owner gets an area
    small enough to search, not a person's precise position.
    """
    def snap(value: float) -> float:
        return round(math.floor(value / GRID_DEGREES) * GRID_DEGREES
                     + GRID_DEGREES / 2, 6)
    return snap(lat), snap(lon)


@dataclass
class _Device:
    device_id: str
    name: str
    owner_salt: bytes
    owner_key_hash: bytes
    lost_mode: bool = False
    sightings: list = field(default_factory=list)
    auth_failures: list = field(default_factory=list)  # timestamps


class CrowdFinder:
    """In-memory demo store. A production version would use a database,
    but would keep exactly the same rule: no device secret, no helper
    identity, no precise locations are ever persisted."""

    def __init__(self, now_fn=time.time,
                 ttl_seconds: float = DEFAULT_TTL_SECONDS,
                 max_sightings_per_helper_per_hour: int = 30,
                 dedup_seconds: float = 300,
                 max_auth_failures: int = 5,
                 auth_window_seconds: float = 600):
        self._now = now_fn
        self._ttl = ttl_seconds
        self._helper_limit = max_sightings_per_helper_per_hour
        self._dedup = dedup_seconds
        self._max_auth_failures = max_auth_failures
        self._auth_window = auth_window_seconds
        self._lock = threading.Lock()
        self._devices: dict[str, _Device] = {}
        # sha256(rotating_id) -> (device_id, epoch); hashes only, no secret
        self._id_index: dict[str, tuple[str, int]] = {}
        # helper_hash -> [timestamps], for rate limiting; hashes only
        self._helper_activity: dict[str, list] = {}
        self._server_salt = secrets.token_hex(16)

    # ------------------------------------------------------------------ #
    # Registration
    # ------------------------------------------------------------------ #
    def register_device(self, name: str) -> dict:
        """Register a phone. Returns the owner key and device secret ONCE.

        In a real app the secret is generated on the phone and never sent;
        here the server generates it for the demo and immediately forgets
        it, keeping only hashes of the next 24 h of rotating IDs.
        """
        name = (name or "").strip()
        if not name or len(name) > 60:
            raise FinderError("device name must be 1-60 characters")
        now = self._now()
        device_id = "dev_" + secrets.token_hex(8)
        owner_key = secrets.token_urlsafe(24)
        device_secret = secrets.token_hex(32)
        salt = secrets.token_bytes(16)
        key_hash = hashlib.pbkdf2_hmac(
            "sha256", owner_key.encode(), salt, _PBKDF2_ROUNDS)
        device = _Device(device_id, name, salt, key_hash)
        with self._lock:
            self._devices[device_id] = device
            start = epoch_at(now) - 1  # tolerate a just-expired broadcast
            for epoch in range(start, start + WINDOW_EPOCHS + 1):
                rot = rotating_id(device_secret, epoch)
                self._id_index[_hash_id(rot)] = (device_id, epoch)
        # device_secret is returned to the "phone" and NOT stored here.
        return {"device_id": device_id, "name": name,
                "owner_key": owner_key, "device_secret": device_secret,
                "lost_mode": False}

    # ------------------------------------------------------------------ #
    # Owner authentication
    # ------------------------------------------------------------------ #
    def _device_or_404(self, device_id: str) -> _Device:
        device = self._devices.get(device_id)
        if device is None:
            raise FinderError("unknown device", 404)
        return device

    def _check_owner(self, device: _Device, owner_key: str) -> None:
        now = self._now()
        device.auth_failures = [t for t in device.auth_failures
                                if now - t < self._auth_window]
        if len(device.auth_failures) >= self._max_auth_failures:
            raise FinderError("too many failed attempts, try later", 429)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", (owner_key or "").encode(),
            device.owner_salt, _PBKDF2_ROUNDS)
        if not hmac.compare_digest(candidate, device.owner_key_hash):
            device.auth_failures.append(now)
            raise FinderError("invalid owner key", 403)

    def set_lost_mode(self, device_id: str, owner_key: str,
                      lost: bool) -> dict:
        with self._lock:
            device = self._device_or_404(device_id)
            self._check_owner(device, owner_key)
            device.lost_mode = bool(lost)
            return {"device_id": device_id, "lost_mode": device.lost_mode}

    # ------------------------------------------------------------------ #
    # Helper sightings
    # ------------------------------------------------------------------ #
    def _helper_hash(self, helper_token: str, now: float) -> str:
        # Salt rotates daily so the same helper cannot be correlated
        # across days, even by this server.
        day = int(now // 86400)
        material = f"{self._server_salt}:{day}:{helper_token}"
        return hashlib.sha256(material.encode()).hexdigest()[:16]

    def report_sighting(self, rot_id: str, lat, lon,
                        helper_token: str) -> dict:
        """Accept an anonymous sighting from a helper phone.

        The helper sends: the rotating ID it heard, its (coarse) location,
        and an anonymous per-install token used only for rate limiting.
        We store none of those raw: the ID is matched by hash, the
        location is fuzzed to a grid cell, the token is salted-hashed.
        """
        if not isinstance(rot_id, str) or len(rot_id) != 32:
            raise FinderError("invalid rotating id")
        try:
            lat, lon = float(lat), float(lon)
        except (TypeError, ValueError):
            raise FinderError("lat/lon must be numbers")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise FinderError("lat/lon out of range")
        if not helper_token or not isinstance(helper_token, str):
            raise FinderError("helper_token required")
        now = self._now()
        with self._lock:
            match = self._id_index.get(_hash_id(rot_id))
            if match is None:
                # Same response whether the ID never existed or expired:
                # do not let strangers probe which IDs are registered.
                raise FinderError("unknown rotating id", 404)
            device_id, epoch = match
            if abs(epoch - epoch_at(now)) > 1:
                raise FinderError("unknown rotating id", 404)
            device = self._devices[device_id]
            if not device.lost_mode:
                # Data minimisation / anti-stalking: outside Lost Mode we
                # store nothing at all about where a phone was seen.
                raise FinderError("device is not in lost mode", 409)

            helper_hash = self._helper_hash(helper_token, now)
            recent = [t for t in self._helper_activity.get(helper_hash, [])
                      if now - t < 3600]
            if len(recent) >= self._helper_limit:
                raise FinderError("helper rate limit exceeded", 429)
            for s in device.sightings:
                if (s["helper_hash"] == helper_hash
                        and now - s["seen_at"] < self._dedup):
                    raise FinderError("duplicate sighting suppressed", 409)
            recent.append(now)
            self._helper_activity[helper_hash] = recent

            flat, flon = fuzz_location(lat, lon)
            sighting = {"seen_at": now, "lat": flat, "lon": flon,
                        "helper_hash": helper_hash}
            device.sightings.append(sighting)
            self._purge(device, now)
            return {"accepted": True, "device_id": device_id,
                    "lat": flat, "lon": flon, "seen_at": now}

    # ------------------------------------------------------------------ #
    # Owner timeline
    # ------------------------------------------------------------------ #
    def _purge(self, device: _Device, now: float) -> None:
        device.sightings = [s for s in device.sightings
                            if now - s["seen_at"] < self._ttl]

    def timeline(self, device_id: str, owner_key: str) -> dict:
        with self._lock:
            device = self._device_or_404(device_id)
            self._check_owner(device, owner_key)
            self._purge(device, self._now())
            sightings = sorted(device.sightings,
                               key=lambda s: s["seen_at"], reverse=True)
            return {"device_id": device_id, "name": device.name,
                    "lost_mode": device.lost_mode,
                    "sightings": [dict(s) for s in sightings]}
