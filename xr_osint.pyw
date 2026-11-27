#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import warnings
import re
import csv
import html
import json
import time
import queue
import base64
import shutil
import random
import sqlite3
import hashlib
import datetime
import threading
import subprocess
import webbrowser
import unicodedata
import urllib.parse
import urllib.request
import concurrent.futures
import io
import struct
import zlib
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import tkinter.font as tkfont

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    REQUESTS_SUPPORT = True
except ImportError:
    r_err = tk.Tk()
    r_err.withdraw()
    messagebox.showerror(
        "Missing Dependency",
        "Install required packages via PowerShell:\n\n"
        "python -m pip install --upgrade requests urllib3 Pillow pillow-heif exifread"
    )
    sys.exit(1)

import contextlib
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Tuple

try:
    from PIL import Image, ExifTags, ImageTk, ImageFile, ImageOps, ImageFilter
    # Secure maximum pixel count against decompression bombs (50 Megapixels)
    Image.MAX_IMAGE_PIXELS = 50_000_000
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    PILLOW_SUPPORT = True
except ImportError:
    PILLOW_SUPPORT = False

# ── DPAPI Windows Token Security ─────────────────────────────────────────────
import ctypes
from ctypes import wintypes

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_byte))]

def dpapi_encrypt(plaintext: str) -> str:
    """Windows DPAPI kullanarak hassas verileri (Twitter token vb.) şifreler."""
    if not plaintext:
        return ""
    try:
        data = plaintext.encode("utf-8")
        blob_in = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_byte)))
        blob_out = _DATA_BLOB()
        if ctypes.windll.crypt32.CryptProtectData(ctypes.byref(blob_in), "XR_OSINT_TOKEN", None, None, None, 0, ctypes.byref(blob_out)):
            encrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
            return "DPAPI:" + base64.b64encode(encrypted).decode("ascii")
    except Exception:
        pass
    return plaintext

def dpapi_decrypt(ciphertext: str) -> str:
    """Windows DPAPI ile şifrelenmiş hassas verileri çözer. Hata durumunda boş string döndürür."""
    if not ciphertext or not str(ciphertext).startswith("DPAPI:"):
        return str(ciphertext) if ciphertext else ""
    try:
        raw_b64 = ciphertext[6:]
        data = base64.b64decode(raw_b64)
        blob_in = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_byte)))
        blob_out = _DATA_BLOB()
        if ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
            decrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
            return decrypted.decode("utf-8", errors="ignore")
    except Exception:
        pass
    # Başka makine/kullanıcıdan kopyalanmış veya bozulmuşsa ham şifreli metni sızdırma
    return ""

# ── Structured OSINT Result Model & Status Enum ──────────────────────────────
_CURRENT_UI_LANG = "TR"

class ScanStatus(Enum):
    CONFIRMED = "confirmed"              # ✓ Kesin
    SUSPICIOUS = "suspicious"            # ✓ Orta (Şüpheli)
    UNVERIFIED = "unverified"            # ⚠️ Doğrulanamadı (Belirsiz / Giriş Duvarı)
    NOT_FOUND = "not_found"              # ❌ Bulunamadı
    RATE_LIMITED = "rate_limited"        # ⏳ Rate Limit
    ACCESS_DENIED = "access_denied"      # ⛔ Erişim Engeli
    CONNECTION_ERROR = "conn_error"      # ⚠️ Bağlantı / DNS Engeli
    TIMEOUT = "timeout"                  # ⚠️ Zaman Aşımı
    NETWORK_ERROR = "network_error"      # ⚠️ Ağ Hatası
    INVALID_SYNTAX = "invalid_syntax"    # ❌ Geçersiz Format
    CANCELLED = "cancelled"              # ⏹️ İptal Edildi

STATUS_SCORE_MAP = {
    ScanStatus.CONFIRMED: 3,
    ScanStatus.SUSPICIOUS: 2,
    ScanStatus.UNVERIFIED: -4,           # Ayrık skor: "Bulunamadı" sayılmasını ve gizlenmesini önler
    ScanStatus.NOT_FOUND: 0,
    ScanStatus.RATE_LIMITED: -1,
    ScanStatus.TIMEOUT: -2,
    ScanStatus.CONNECTION_ERROR: -2,
    ScanStatus.NETWORK_ERROR: -2,
    ScanStatus.ACCESS_DENIED: -3,
    ScanStatus.INVALID_SYNTAX: 0,
    ScanStatus.CANCELLED: 0,
}

@dataclass
class ScanResult:
    platform: str
    username: str
    url: str
    status: ScanStatus = ScanStatus.NOT_FOUND
    confidence_score: Optional[int] = None
    display_name: str = ""
    evidence: Any = ""
    http_status: int = 0
    is_pinned: bool = False
    is_correlated: bool = False
    rationale: str = ""
    candidate_reason: str = ""
    _formatted_override: Optional[str] = None

    def __post_init__(self):
        if self.confidence_score is None:
            self.confidence_score = STATUS_SCORE_MAP.get(self.status, 0)

    def get_display_status(self, lang=None) -> str:
        global _CURRENT_UI_LANG
        lang = lang or _CURRENT_UI_LANG or "TR"

        if self._formatted_override:
            res = self._formatted_override
            if self.is_correlated and not res.startswith("🔗"):
                res = "🔗 " + res
            if self.is_pinned and not res.startswith("📌"):
                res = "📌 " + res
            return res

        status_text_map = {
            "TR": {
                ScanStatus.CONFIRMED: "✓ Kesin",
                ScanStatus.SUSPICIOUS: "✓ Orta (Şüpheli)",
                ScanStatus.UNVERIFIED: "⚠️ Doğrulanamadı (Belirsiz)",
                ScanStatus.NOT_FOUND: "❌ Bulunamadı",
                ScanStatus.RATE_LIMITED: "⏳ Rate Limit",
                ScanStatus.ACCESS_DENIED: f"⛔ Erişim Engeli ({self.http_status})" if self.http_status else "⛔ Erişim Engeli",
                ScanStatus.CONNECTION_ERROR: "⚠️ Bağlantı / DNS Engeli",
                ScanStatus.TIMEOUT: "⚠️ Zaman Aşımı",
                ScanStatus.NETWORK_ERROR: "⚠️ Ağ Hatası",
                ScanStatus.INVALID_SYNTAX: "❌ Geçersiz Format",
                ScanStatus.CANCELLED: "⏹️ İptal Edildi",
            },
            "EN": {
                ScanStatus.CONFIRMED: "✓ Confirmed",
                ScanStatus.SUSPICIOUS: "✓ Medium (Suspicious)",
                ScanStatus.UNVERIFIED: "⚠️ Unverified (Indeterminate)",
                ScanStatus.NOT_FOUND: "❌ Not Found",
                ScanStatus.RATE_LIMITED: "⏳ Rate Limit",
                ScanStatus.ACCESS_DENIED: f"⛔ Access Denied ({self.http_status})" if self.http_status else "⛔ Access Denied",
                ScanStatus.CONNECTION_ERROR: "⚠️ Connection / DNS Error",
                ScanStatus.TIMEOUT: "⚠️ Timeout",
                ScanStatus.NETWORK_ERROR: "⚠️ Network Error",
                ScanStatus.INVALID_SYNTAX: "❌ Invalid Format",
                ScanStatus.CANCELLED: "⏹️ Cancelled",
            },
            "RU": {
                ScanStatus.CONFIRMED: "✓ Подтверждено",
                ScanStatus.SUSPICIOUS: "✓ Подозрительно",
                ScanStatus.UNVERIFIED: "⚠️ Не проверено (Неопределенно)",
                ScanStatus.NOT_FOUND: "❌ Не найдено",
                ScanStatus.RATE_LIMITED: "⏳ Ограничение",
                ScanStatus.ACCESS_DENIED: f"⛔ Ограничение доступа ({self.http_status})" if self.http_status else "⛔ Ограничение доступа",
                ScanStatus.CONNECTION_ERROR: "⚠️ Ошибка сети / DNS",
                ScanStatus.TIMEOUT: "⚠️ Таймаут",
                ScanStatus.NETWORK_ERROR: "⚠️ Ошибка сети",
                ScanStatus.INVALID_SYNTAX: "❌ Неверный формат",
                ScanStatus.CANCELLED: "⏹️ Отменено",
            }
        }
        lang_dict = status_text_map.get(lang, status_text_map["TR"])
        base_status = lang_dict.get(self.status, "❌ Bulunamadı")
        info_parts = []
        if self.display_name:
            info_parts.append(self.display_name)
        if self.evidence:
            ev_str = ""
            if isinstance(self.evidence, dict):
                parts = []
                if "followers" in self.evidence:
                    f_val = self.evidence["followers"]
                    f_tpl = TRANSLATIONS.get(lang, TRANSLATIONS["TR"]).get("evidence_followers", "{} followers")
                    parts.append(f_tpl.format(f_val))
                if "id" in self.evidence:
                    id_tpl = TRANSLATIONS.get(lang, TRANSLATIONS["TR"]).get("evidence_id", "ID: {}")
                    parts.append(id_tpl.format(self.evidence["id"]))
                if self.evidence.get("channel") == "active":
                    parts.append(TRANSLATIONS.get(lang, TRANSLATIONS["TR"]).get("evidence_active_channel", "Active Channel"))
                if self.evidence.get("source") == "API v2":
                    parts.append("API v2")
                if "ua_missing" in self.evidence:
                    parts.append(TRANSLATIONS.get(lang, TRANSLATIONS["TR"]).get("evidence_ua_missing", "Wikimedia UA contact not configured"))
                ev_str = ", ".join(parts)
            else:
                ev_str = str(self.evidence)
                if lang == "TR":
                    ev_str = ev_str.replace("followers", "Takipçi").replace("Active Channel", "Kanal Aktif")
                elif lang == "RU":
                    ev_str = ev_str.replace("followers", "подписчиков").replace("Active Channel", "Активный канал")
            if ev_str:
                info_parts.append(ev_str)
        if info_parts:
            base_status += f" ({', '.join(info_parts)})"
        prefix = ""
        if self.is_correlated:
            prefix += "🔗 "
        if self.is_pinned:
            prefix += "📌 "
        return prefix + base_status

    def __getitem__(self, index):
        if index == 0:
            return self.platform
        elif index == 1:
            return self.username
        elif index == 2:
            return self.url
        elif index == 3:
            return self.get_display_status()
        elif index == 4:
            return self.status
        elif index == 5:
            return self.confidence_score
        elif index == 6:
            return self.display_name
        elif index == 7:
            return self.rationale or self.candidate_reason
        raise IndexError(f"ScanResult index {index} out of range")

    def __len__(self):
        return 4

    def __iter__(self):
        yield self.platform
        yield self.username
        yield self.url
        yield self.get_display_status()

try:
    import pillow_heif
    pillow_heif.register_heif_opener()
    HEIF_SUPPORT = True
except ImportError:
    HEIF_SUPPORT = False

try:
    import exifread
    EXIFREAD_SUPPORT = True
except ImportError:
    EXIFREAD_SUPPORT = False


THEMES = {
    "dark": {
        "bg": "#090a0f",
        "panel": "#11131c",
        "card": "#161925",
        "input": "#0d0f17",
        "border": "#262b3d",
        "fg": "#f1f5f9",
        "muted": "#94a3b8",
        "dim": "#64748b",
        "accent": "#3b82f6",
        "cyan": "#06b6d4",
        "green": "#10b981",
        "red": "#ef4444",
        "amber": "#f59e0b",
        "purple": "#8b5cf6",
        "tree_sel": "#1e293b",
        "cat_bg": "#1e293b",
        "cat_fg": "#ffffff",
        "is_dark": True,
    },
    "light": {
        "bg": "#f1f5f9",
        "panel": "#ffffff",
        "card": "#ffffff",
        "input": "#f8fafc",
        "border": "#cbd5e1",
        "fg": "#0f172a",
        "muted": "#475569",
        "dim": "#64748b",
        "accent": "#2563eb",
        "cyan": "#0891b2",
        "green": "#059669",
        "red": "#dc2626",
        "amber": "#d97706",
        "purple": "#7c3aed",
        "tree_sel": "#dbeafe",
        "cat_bg": "#e2e8f0",
        "cat_fg": "#0f172a",
        "is_dark": False,
    }
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
]

CRAWLER_UA_FB = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
CRAWLER_UA_TW = "Twitterbot/1.0"

SUPPORTED_PLATFORMS = ["Instagram", "TikTok", "Twitter (X)", "YouTube", "Roblox", "Steam"]
DEPTH_KEYS = ["quick", "standard", "deep"]
DEPTH_BUDGETS = {"quick": 60, "standard": 180, "deep": 450}
MAX_FORENSIC_FILE_SIZE = 100 * 1024 * 1024  # 100 MB safety limit
THEME_KEYS = ["system", "dark", "light"]
SCOPE_PRESET_KEYS = ["core_6", "all_global", "tech", "social", "gaming", "creative", "identity"]

OSINT_SITE_CATALOG = {
    # ── Category 1: Tech / Coding (22 Platforms) ────────────────────────
    "GitHub": {
        "name": "GitHub", "category": "Tech / Coding",
        "url": "https://github.com/{}",
        "probe_url": "https://github.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$",
    },
    "GitLab": {
        "name": "GitLab", "category": "Tech / Coding",
        "url": "https://gitlab.com/{}",
        "probe_url": "https://gitlab.com/{}",
        "check_type": "gitlab_check",
        "regex": r"^[a-zA-Z0-9_\-\.]+$",
    },
    "DockerHub": {
        "name": "DockerHub", "category": "Tech / Coding",
        "url": "https://hub.docker.com/u/{}",
        "probe_url": "https://hub.docker.com/v2/users/{}/",
        "check_type": "status_code", "error_code": 404,
        "verified": True,
        "lowercase": True,
        "regex": r"^[a-z0-9]{4,30}$",
    },
    "Dev.to": {
        "name": "Dev.to", "category": "Tech / Coding",
        "url": "https://dev.to/{}",
        "probe_url": "https://dev.to/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Pastebin": {
        "name": "Pastebin", "category": "Tech / Coding",
        "url": "https://pastebin.com/u/{}",
        "probe_url": "https://pastebin.com/u/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Keybase": {
        "name": "Keybase", "category": "Tech / Coding",
        "url": "https://keybase.io/{}",
        "probe_url": "https://keybase.io/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_]{2,16}$",
    },
    "Codeberg": {
        "name": "Codeberg", "category": "Tech / Coding",
        "url": "https://codeberg.org/{}",
        "probe_url": "https://codeberg.org/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\-\.]+$",
    },
    "HackerNews": {
        "name": "HackerNews", "category": "Tech / Coding",
        "url": "https://news.ycombinator.com/user?id={}",
        "probe_url": "https://hacker-news.firebaseio.com/v0/user/{}.json",
        "check_type": "hackernews_json",
        "regex": r"^[a-zA-Z0-9_-]{2,15}$",
    },
    "Codewars": {
        "name": "Codewars", "category": "Tech / Coding",
        "url": "https://www.codewars.com/users/{}",
        "probe_url": "https://www.codewars.com/api/v1/users/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_ -]{1,30}$",
    },
    "WakaTime": {
        "name": "WakaTime", "category": "Tech / Coding",
        "url": "https://wakatime.com/@{}",
        "probe_url": "https://wakatime.com/@{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Codeforces": {
        "name": "Codeforces", "category": "Tech / Coding",
        "url": "https://codeforces.com/profile/{}",
        "probe_url": "https://codeforces.com/api/user.info?handles={}",
        "check_type": "status_code", "error_code": 400,
        "regex": r"^[a-zA-Z0-9_-]{3,24}$",
    },
    "Kaggle": {
        "name": "Kaggle", "category": "Tech / Coding",
        "url": "https://www.kaggle.com/{}",
        "probe_url": "https://www.kaggle.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_]{3,30}$",
    },
    "Launchpad": {
        "name": "Launchpad", "category": "Tech / Coding",
        "url": "https://launchpad.net/~{}",
        "probe_url": "https://launchpad.net/~{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\-\.]{1,30}$",
    },
    "HackerEarth": {
        "name": "HackerEarth", "category": "Tech / Coding",
        "url": "https://www.hackerearth.com/@{}",
        "probe_url": "https://www.hackerearth.com/@{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Packagist": {
        "name": "Packagist", "category": "Tech / Coding",
        "url": "https://packagist.org/users/{}/",
        "probe_url": "https://packagist.org/users/{}/",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "ArchWiki": {
        "name": "ArchWiki", "category": "Tech / Coding",
        "url": "https://wiki.archlinux.org/title/User:{}",
        "probe_url": "https://wiki.archlinux.org/title/User:{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\-\.]{1,40}$",
    },
    "Crates.io": {
        "name": "Crates.io", "category": "Tech / Coding",
        "url": "https://crates.io/users/{}",
        "probe_url": "https://crates.io/api/v1/users/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,64}$",
    },
    "RubyGems": {
        "name": "RubyGems", "category": "Tech / Coding",
        "url": "https://rubygems.org/profiles/{}",
        "probe_url": "https://rubygems.org/api/v1/owners/{}/gems.json",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,40}$",
    },
    "Arduino Forum": {
        "name": "Arduino Forum", "category": "Tech / Coding",
        "url": "https://forum.arduino.cc/u/{}",
        "probe_url": "https://forum.arduino.cc/u/{}.json",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "NPM": {
        "name": "NPM", "category": "Tech / Coding",
        "url": "https://www.npmjs.com/~{}",
        "probe_url": "https://www.npmjs.com/~{}",
        "check_type": "status_code", "error_code": 404,
        "absence_strings": ["Not Found", "404 Not Found"],
        "regex": r"^[a-zA-Z0-9_\-\.]{1,64}$",
    },
    "PyPI": {
        "name": "PyPI", "category": "Tech / Coding",
        "url": "https://pypi.org/user/{}/",
        "probe_url": "https://pypi.org/user/{}/",
        "check_type": "status_code", "error_code": 404,
        "absence_strings": ["User not found", "404 Not Found"],
        "regex": r"^[a-zA-Z0-9_\-\.]{1,64}$",
    },
    "Hashnode": {
        "name": "Hashnode", "category": "Tech / Coding",
        "url": "https://hashnode.com/@{}",
        "probe_url": "https://hashnode.com/@{}",
        "check_type": "absence_strings", "absence_strings": ["User not found"],
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },

    # ── Category 2: Social / Community (16 Platforms) ───────────────────
    "Telegram": {
        "name": "Telegram", "category": "Social / Community",
        "url": "https://t.me/{}",
        "probe_url": "https://t.me/{}",
        "check_type": "telegram_check",
        "regex": r"^[a-zA-Z0-9_]{5,32}$",
    },
    "Reddit": {
        "name": "Reddit", "category": "Social / Community",
        "url": "https://www.reddit.com/user/{}",
        "probe_url": "https://www.reddit.com/user/{}",
        "check_type": "reddit_crawler",
        "regex": r"^[a-zA-Z0-9_-]{3,20}$",
    },
    "Pinterest": {
        "name": "Pinterest", "category": "Social / Community",
        "url": "https://www.pinterest.com/{}/",
        "probe_url": "https://www.pinterest.com/{}/",
        "check_type": "absence_strings", "absence_strings": ["User not found", "resource not found", "page_not_found"],
        "regex": r"^[a-zA-Z0-9_]{3,30}$",
    },
    "Bluesky": {
        "name": "Bluesky", "category": "Social / Community",
        "url": "https://bsky.app/profile/{}.bsky.social",
        "probe_url": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social",
        "check_type": "status_code", "error_code": 400,
        "regex": r"^[a-zA-Z0-9_-]{3,30}$",
    },
    "Mastodon": {
        "name": "Mastodon", "category": "Social / Community",
        "url": "https://mastodon.social/@{}",
        "probe_url": "https://mastodon.social/@{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_]{1,30}$",
    },
    "SnapChat": {
        "name": "SnapChat", "category": "Social / Community",
        "url": "https://www.snapchat.com/add/{}",
        "probe_url": "https://www.snapchat.com/add/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\-\.]{3,30}$",
    },
    "Duolingo": {
        "name": "Duolingo", "category": "Social / Community",
        "url": "https://www.duolingo.com/profile/{}",
        "probe_url": "https://www.duolingo.com/2017-06-30/users?username={}",
        "check_type": "duolingo_json",
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },
    "Disqus": {
        "name": "Disqus", "category": "Social / Community",
        "url": "https://disqus.com/by/{}/",
        "probe_url": "https://disqus.com/by/{}/",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_]{3,30}$",
    },
    "Wattpad": {
        "name": "Wattpad", "category": "Social / Community",
        "url": "https://www.wattpad.com/user/{}",
        "probe_url": "https://www.wattpad.com/user/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\-\.]{2,30}$",
    },
    "Tumblr": {
        "name": "Tumblr", "category": "Social / Community",
        "url": "https://www.tumblr.com/{}",
        "probe_url": "https://www.tumblr.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9-]{1,32}$",
    },
    "VK": {
        "name": "VK", "category": "Social / Community",
        "url": "https://vk.com/{}",
        "probe_url": "https://vk.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\.]{3,32}$",
    },
    "Sublime Forum": {
        "name": "Sublime Forum", "category": "Social / Community",
        "url": "https://forum.sublimetext.com/u/{}",
        "probe_url": "https://forum.sublimetext.com/u/{}.json",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },
    "Discourse Meta": {
        "name": "Discourse Meta", "category": "Social / Community",
        "url": "https://meta.discourse.org/u/{}",
        "probe_url": "https://meta.discourse.org/u/{}.json",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },
    "Instagram": {
        "name": "Instagram", "category": "Social / Community",
        "url": "https://www.instagram.com/{}/",
        "probe_url": "https://www.instagram.com/{}/",
        "special": "check_instagram_profile",
    },
    "TikTok": {
        "name": "TikTok", "category": "Social / Community",
        "url": "https://www.tiktok.com/@{}",
        "probe_url": "https://www.tiktok.com/@{}",
        "special": "check_tiktok_profile",
    },
    "Twitter (X)": {
        "name": "Twitter (X)", "category": "Social / Community",
        "url": "https://x.com/{}",
        "probe_url": "https://x.com/{}",
        "special": "check_twitter_profile",
    },

    # ── Category 3: Gaming (12 Platforms) ───────────────────────────────
    "Steam": {
        "name": "Steam", "category": "Gaming",
        "url": "https://steamcommunity.com/id/{}",
        "probe_url": "https://steamcommunity.com/id/{}",
        "special": "check_steam_profile",
    },
    "Roblox": {
        "name": "Roblox", "category": "Gaming",
        "url": "https://www.roblox.com/search/users?keyword={}",
        "probe_url": "https://www.roblox.com/search/users?keyword={}",
        "special": "check_roblox_bulk",
    },
    "Chess.com": {
        "name": "Chess.com", "category": "Gaming",
        "url": "https://www.chess.com/member/{}",
        "probe_url": "https://api.chess.com/pub/player/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{3,30}$",
    },
    "Twitch": {
        "name": "Twitch", "category": "Gaming",
        "url": "https://www.twitch.tv/{}",
        "probe_url": "https://www.twitch.tv/{}",
        "check_type": "twitch_title",
        "regex": r"^[a-zA-Z0-9_]{4,25}$",
    },
    "Speedrun": {
        "name": "Speedrun", "category": "Gaming",
        "url": "https://www.speedrun.com/users/{}",
        "probe_url": "https://www.speedrun.com/api/v1/users/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Lichess": {
        "name": "Lichess", "category": "Gaming",
        "url": "https://lichess.org/@/{}",
        "probe_url": "https://lichess.org/api/user/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },
    "osu!": {
        "name": "osu!", "category": "Gaming",
        "url": "https://osu.ppy.sh/users/{}",
        "probe_url": "https://osu.ppy.sh/users/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_ -]{2,15}$",
    },
    "itch.io": {
        "name": "itch.io", "category": "Gaming",
        "url": "https://itch.io/profile/{}",
        "probe_url": "https://itch.io/profile/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{3,30}$",
    },
    "Scratch (MIT)": {
        "name": "Scratch (MIT)", "category": "Gaming",
        "url": "https://scratch.mit.edu/users/{}",
        "probe_url": "https://api.scratch.mit.edu/users/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{3,20}$",
    },
    "MyAnimeList": {
        "name": "MyAnimeList", "category": "Gaming",
        "url": "https://myanimelist.net/profile/{}",
        "probe_url": "https://myanimelist.net/profile/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,16}$",
    },
    "Instructables": {
        "name": "Instructables", "category": "Gaming",
        "url": "https://www.instructables.com/member/{}/",
        "probe_url": "https://www.instructables.com/member/{}/",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },
    "IFTTT": {
        "name": "IFTTT", "category": "Gaming",
        "url": "https://ifttt.com/p/{}",
        "probe_url": "https://ifttt.com/p/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{2,30}$",
    },

    # ── Category 4: Creative & Media (15 Platforms) ─────────────────────
    "YouTube": {
        "name": "YouTube", "category": "Creative / Media",
        "url": "https://www.youtube.com/@{}",
        "probe_url": "https://www.youtube.com/@{}",
        "special": "check_youtube_profile",
    },
    "SoundCloud": {
        "name": "SoundCloud", "category": "Creative / Media",
        "url": "https://soundcloud.com/{}",
        "probe_url": "https://soundcloud.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{3,30}$",
    },
    "Vimeo": {
        "name": "Vimeo", "category": "Creative / Media",
        "url": "https://vimeo.com/{}",
        "probe_url": "https://vimeo.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,32}$",
    },
    "Dribbble": {
        "name": "Dribbble", "category": "Creative / Media",
        "url": "https://dribbble.com/{}",
        "probe_url": "https://dribbble.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "DeviantArt": {
        "name": "DeviantArt", "category": "Creative / Media",
        "url": "https://www.deviantart.com/{}",
        "probe_url": "https://www.deviantart.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9-]{1,20}$",
    },
    "Flickr": {
        "name": "Flickr", "category": "Creative / Media",
        "url": "https://www.flickr.com/people/{}",
        "probe_url": "https://www.flickr.com/people/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_@\.-]{1,30}$",
    },
    "Freesound": {
        "name": "Freesound", "category": "Creative / Media",
        "url": "https://freesound.org/people/{}/",
        "probe_url": "https://freesound.org/people/{}/",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\.-]{3,30}$",
    },
    "DailyMotion": {
        "name": "DailyMotion", "category": "Creative / Media",
        "url": "https://www.dailymotion.com/{}",
        "probe_url": "https://api.dailymotion.com/user/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Goodreads": {
        "name": "Goodreads", "category": "Creative / Media",
        "url": "https://www.goodreads.com/{}",
        "probe_url": "https://www.goodreads.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "OpenStreetMap": {
        "name": "OpenStreetMap", "category": "Creative / Media",
        "url": "https://www.openstreetmap.org/user/{}",
        "probe_url": "https://www.openstreetmap.org/user/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\.-]{1,50}$",
    },
    "Wikipedia": {
        "name": "Wikipedia", "category": "Creative / Media",
        "url": "https://en.wikipedia.org/wiki/User:{}",
        "probe_url": "https://en.wikipedia.org/wiki/User:{}",
        "check_type": "status_code", "error_code": 404,
        "headers": {"User-Agent": "XR-OSINT-Research/6.0 (Windows NT 10.0; Win64; x64) UserVerificationTool/1.0"},
        "regex": r"^[a-zA-Z0-9_ -]{1,50}$",
    },
    "Wikimedia Commons": {
        "name": "Wikimedia Commons", "category": "Creative / Media",
        "url": "https://commons.wikimedia.org/wiki/User:{}",
        "probe_url": "https://commons.wikimedia.org/wiki/User:{}",
        "check_type": "status_code", "error_code": 404,
        "headers": {"User-Agent": "XR-OSINT-Research/6.0 (Windows NT 10.0; Win64; x64) UserVerificationTool/1.0"},
        "regex": r"^[a-zA-Z0-9_ -]{1,50}$",
    },
    "Wiktionary": {
        "name": "Wiktionary", "category": "Creative / Media",
        "url": "https://en.wiktionary.org/wiki/User:{}",
        "probe_url": "https://en.wiktionary.org/wiki/User:{}",
        "check_type": "status_code", "error_code": 404,
        "headers": {"User-Agent": "XR-OSINT-Research/6.0 (Windows NT 10.0; Win64; x64) UserVerificationTool/1.0"},
        "regex": r"^[a-zA-Z0-9_ -]{1,50}$",
    },
    "Mixcloud": {
        "name": "Mixcloud", "category": "Creative / Media",
        "url": "https://www.mixcloud.com/{}/",
        "probe_url": "https://api.mixcloud.com/{}/",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{3,32}$",
    },
    "Bandcamp": {
        "name": "Bandcamp", "category": "Creative / Media",
        "url": "https://{}.bandcamp.com",
        "probe_url": "https://{}.bandcamp.com",
        "check_type": "subdomain_ssl",
        "regex": r"^[a-zA-Z0-9-]{1,32}$",
    },

    # ── Category 5: Identity / Professional (6 Platforms) ───────────────
    "Gravatar": {
        "name": "Gravatar", "category": "Identity / Professional",
        "url": "https://gravatar.com/{}",
        "probe_url": "https://gravatar.com/{}.json",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_-]{1,30}$",
    },
    "Linktree": {
        "name": "Linktree", "category": "Identity / Professional",
        "url": "https://linktr.ee/{}",
        "probe_url": "https://linktr.ee/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\.]{2,30}$",
    },
    "About.me": {
        "name": "About.me", "category": "Identity / Professional",
        "url": "https://about.me/{}",
        "probe_url": "https://about.me/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_]{2,30}$",
    },
    "Carrd": {
        "name": "Carrd", "category": "Identity / Professional",
        "url": "https://{}.carrd.co",
        "probe_url": "https://{}.carrd.co",
        "check_type": "subdomain_ssl",
        "regex": r"^[a-zA-Z0-9-]{3,32}$",
    },
    "Substack": {
        "name": "Substack", "category": "Identity / Professional",
        "url": "https://{}.substack.com",
        "probe_url": "https://{}.substack.com",
        "check_type": "subdomain_ssl",
        "regex": r"^[a-zA-Z0-9-]{2,32}$",
    },
    "BuyMeACoffee": {
        "name": "BuyMeACoffee", "category": "Identity / Professional",
        "url": "https://www.buymeacoffee.com/{}",
        "probe_url": "https://www.buymeacoffee.com/{}",
        "check_type": "status_code", "error_code": 404,
        "regex": r"^[a-zA-Z0-9_\.]{3,30}$",
    },
}

TRANSLATIONS = {
    "TR": {
        "tab_scan": "🎯 Kullanıcı Adı OSINT",
        "tab_photo": "📸 Fotoğraf & EXIF OSINT",
        "tab_history": "📜 Geçmiş",
        "tab_settings": "⚙️ Ayarlar",
        "lbl_username": "Hedef Kullanıcı Adı:",
        "lbl_search_table": "Tabloda Ara:",
        "grp_platforms": "Hedef Platformlar",
        "lbl_preset": "Önayar Modu:",
        "preset_options": [
            "🎯 Core 6 (Varyasyon Modu)",
            "🌐 Tüm Siteler (60+ Global Tarama)",
            "💻 Yazılım & Geliştirici",
            "💬 Sosyal & Topluluk",
            "🎮 Oyun & Espor",
            "🎨 Medya & Yaratıcı",
            "🪪 Kimlik & Portfolyo"
        ],
        "scope_info_core": "🎯 6 Temel Platform (Varyasyon Modu: 60/180/450 permütasyon)",
        "scope_info_global": "🌐 70+ Doğrulanmış Global Platform (Sherlock / Maigret motoru)",
        "scope_info_tech": "💻 22 Geliştirici Platformu (GitHub, GitLab, Docker, Dev.to...)",
        "scope_info_social": "💬 16 Sosyal Platform (Telegram, Reddit, Pinterest, Bluesky...)",
        "scope_info_gaming": "🎮 12 Oyun Platformu (Steam, Roblox, Twitch, Chess.com...)",
        "scope_info_creative": "🎨 15 Yaratıcı Medya Platformu (YouTube, SoundCloud, Vimeo...)",
        "scope_info_identity": "🪪 6 Kimlik & Portfolyo Platformu (Gravatar, Linktree, Carrd...)",
        "status_scanning_global": "'{}' için Sherlock/Maigret global platform taraması çalışıyor...",
        "btn_select_all": "Tümünü Seç",
        "btn_start": "🚀 Taramayı Başlat",
        "btn_refresh": "🔄 Derin Varyasyon",
        "btn_cancel": "⏹️ Durdur",
        "btn_clear": "🧹 Temizle",
        "btn_export": "📥 Dışa Aktar",
        "lbl_min_conf": "Filtre:",
        "conf_options": ["Tümü (Sabitler + Yoklar)", "Sadece Bulunanlar (✓)", "Kesin Doğrulananlar (★)"],
        "cb_group": "📁 Grupla",
        "cb_show_not_found": "❌ Olmayanları Göster",
        "cb_auto_refresh": "🔄 Otomatik Tur",
        "card_total": "TOPLAM TARANAN",
        "card_found": "BULUNAN PROFİL",
        "card_not_found": "BULUNAMAYAN",
        "card_errors": "ENGEL / HATA",
        "card_time": "SÜRE / DURUM",
        "state_ready": "Hazır",
        "state_scanning": "Taranıyor...",
        "state_canceled": "Durduruldu",
        "state_cleared": "Temizlendi",
        "state_done": "Bitti ({})",
        "sec": "sn",
        "cycle_info": " [Tur {}/{}]",
        "lbl_depth": "Kapsam:",
        "depth_options": ["Hızlı (60 Aday)", "Standart (180 Aday)", "Derin (450 Aday)"],
        "status_ready": "Hazır. Hedef kullanıcı adını girip taramayı başlatın.",
        "status_scanning": "'{}' için insan-taklitli permütasyon taraması çalışıyor...",
        "status_refreshing": "'{}' için yeni varyasyon katmanı taranıyor...",
        "status_auto_waiting": "Tur {} tamamlandı. Yeni tur {} sn içinde...",
        "status_auto_finished": "Otomatik tur sınırına ulaşıldı.",
        "status_canceled": "Tarama durduruldu.",
        "status_completed": "Tarama {} içinde tamamlandı.",
        "rate_limit_wait": "Hız Koruması",
        "table_cleaned": "Tablo temizlendi.",
        "col_platform": "Platform",
        "col_user": "Kullanıcı Adı",
        "col_conf": "Durum / Doğruluk",
        "col_url": "Profil Bağlantısı",
        "ctx_open_isolated": "🌐 İzole / Gizli Pencerede Aç",
        "ctx_copy_url": "📋 Bağlantıyı Kopyala",
        "ctx_copy_username": "👤 Kullanıcı Adını Kopyala",
        "ctx_google_dork": "🔎 Google Dork İle Ara",
        "ctx_roblox_inspect": "🎮 Roblox Detaylarını İncele",
        "history_title": "Tarama Geçmişi",
        "history_search": "Geçmişte Ara:",
        "history_delete": "Seçiliyi Sil",
        "history_clear_all": "Tümünü Sil",
        "history_confirm_clear": "Tüm geçmiş kayıtları silinsin mi?",
        "history_cleared": "Geçmiş temizlendi.",
        "history_load": "Hedefi Taramaya Gönder",
        "settings_header": "Uygulama, Görünüm ve Motor Ayarları",
        "settings_lang": "Arayüz Dili:",
        "settings_theme": "Görünüm Teması:",
        "theme_options": ["Sistem Teması (Otomatik)", "Karanlık Tema (Dark)", "Beyaz Tema (Light)"],
        "settings_depth": "Varsayılan Tarama Kapsamı:",
        "settings_show_not_found": "Bulunamayan (❌) Hesapları Listele:",
        "settings_auto_cycle_limit": "Otomatik Yenileme Tur Sayısı:",
        "settings_twitter_token": "Twitter (X) Bearer Token:",
        "settings_token_hint": "Token girilirse resmi API v2, boş bırakılırsa adaptif crawler kullanılır.",
        "settings_interval": "Otomatik Yenileme Aralığı (Saniye):",
        "settings_proxy": "Proxy / Tor Bağlantısı:",
        "settings_proxy_hint": "Örnek: socks5h://127.0.0.1:9050 (Tor) veya http://127.0.0.1:8080",
        "btn_test_proxy": "🔌 Test Et",
        "settings_ua_contact": "Wikimedia / HTTP UA İletişim:",
        "settings_ua_hint": "Wikipedia ve Wikimedia kuralları gereği geçerli bir e-posta veya profil girin.",
        "proxy_test_title": "Proxy Testi",
        "proxy_test_enter": "Lütfen test etmek için bir proxy adresi girin.",
        "proxy_pysocks_missing": "SOCKS proxy kullanabilmek için 'PySocks' kütüphanesi gereklidir.\nLütfen terminalden 'pip install PySocks' komutunu çalıştırın.",
        "proxy_success": "Proxy bağlantısı başarılı!\n\nÇıkış IP Adresi: {}\nTor Çıkışı mı (IsTor): {}\nProxy: {}",
        "proxy_failed": "Proxy bağlantısı kurulamadı:\n{}",
        "dpapi_warn_title": "Güvenlik Uyarısı",
        "dpapi_warn_msg": "Twitter API Token DPAPI ile şifrelenemedi. Düz metin olarak saklanacaktır.",
        "evidence_followers": "{} Takipçi",
        "evidence_active_channel": "Kanal Aktif",
        "evidence_api_v2": "API v2",
        "evidence_id": "ID: {}",
        "evidence_ua_missing": "Wikimedia UA İletişimi Ayarlanmamış",
        "settings_save_btn": "💾 Ayarları Uygula ve Kaydet",
        "settings_saved_msg": "Ayarlar kaydedildi ve uygulandı.",
        "warn_no_user": "Lütfen bir kullanıcı adı girin.",
        "warn_no_plat": "En az bir platform seçmelisiniz.",
        "warn_select_roblox": "Lütfen bir Roblox satırı seçin.",
        "roblox_fetching": "'{}' için Roblox verileri alınıyor...",
        "roblox_report_title": "Roblox İstihbarat Dosyası - @{}",
        "roblox_open_btn": "Profili Aç ↗",
        "roblox_tab_games": "🎮 Deneyimler ({})",
        "roblox_tab_friends": "👥 Arkadaşlar ({})",
        "roblox_no_games": "Herkese açık oyun bulunamadı.",
        "roblox_play_btn": "Oyuna Git ↗",
        "roblox_no_places": "  • Alt bölüm bulunamadı.",
        "roblox_err_title": "Roblox Hatası",
        "roblox_err_msg": "'{}' için veri alınamadı.",
        "link_opened_msg": "Bağlantı {} ile açıldı.",
        "export_none": "Dışa aktarılacak veri yok.",
        "export_title": "Raporu Kaydet",
        "export_success": "Rapor kaydedildi:\n{}",
        "export_err": "Dışa aktarma hatası: {}",
        "err_generic": "Hata",
        "err_occurred": "Tarama sırasında hata oluştu.",
        "err_title": "Hata",
        "err_bg_proc": "Arka plan hatası: {}",
        "ph_title": "📸 FOTOĞRAF META VERİ (EXIF/GPS), KALINTI & GÖRSEL OSINT",
        "ph_sub": "Binary EXIF/GPS + ICC/XMP Kalıntı Tarama + Otomatik Açık Adres & Google Lens",
        "ph_btn_load": "📂 Fotoğraf Seç",
        "ph_btn_map": "🌍 Haritada Aç",
        "ph_btn_street": "🧭 Sokak Görünümü",
        "ph_btn_lens": "🔍 Google Lens",
        "ph_btn_yandex": "🔎 Yandex OSINT",
        "ph_btn_export": "💾 .TXT Kaydet",
        "ph_card_top": " 🖼️ Önizleme & Dosya Bütünlüğü ",
        "ph_card_gps": " 📍 Konum & GPS İstihbaratı ",
        "ph_card_dev": " 📱 Cihaz, Zaman & Kalıntı İzleri ",
        "ph_wait": "Fotoğraf\nBekleniyor",
        "ph_f_file": "Dosya & Boyut:",
        "ph_f_hash": "SHA-256 Özeti:",
        "ph_f_status": "Meta Veri Durumu:",
        "ph_f_coord": "Ondalık Koordinat:",
        "ph_f_dms": "DMS Koordinat:",
        "ph_f_addr": "Açık Adres (OSM):",
        "ph_f_gps_ext": "Rakım / Yön / Hız / Tarih:",
        "ph_f_dev": "Cihaz Marka / Model:",
        "ph_f_sw": "Lens & Yazılım:",
        "ph_f_dt": "Çekim Tarihi & Saati:",
        "ph_f_cam": "Kamera Ayarları:",
        "ph_f_trace": "Gizli Kalıntı (ICC/XMP):",
        "ph_tab_tags": " 📊 EXIF & GPS Etiketleri ",
        "ph_tab_forensic": " 🧬 Derin Kalıntı Analizi ",
        "ph_tab_report": " 📄 Tam Rapor ",
        "ph_search": "🔎 Etiket / Değer Ara:",
        "ph_col_layer": "Katman",
        "ph_col_id": "Tag ID",
        "ph_col_name": "Alan Adı",
        "ph_col_val": "Değer",
        "ph_status_ready": "Hazır. Analiz için bir fotoğraf seçin.",
        "ph_btn_thumb": "🖼️ Gömülü Önizleme (IFD1)",
        "opsec_upload_confirm_title": "OPSEC / Görsel Arama Onayı",
        "opsec_upload_confirm_msg": "Fotoğraf görsel arama servislerine (Google Lens / Yandex) gönderilmek üzere geçici güvenli barındırıcıya (Litterbox CDN - 1 saatlik geçici dosya) yüklenecektir.\n\nGizliliğinizi korumak için tüm EXIF, GPS, kamera seri numaraları ve gizli etiketler yüklenmeden önce TAMAMEN TEMİZLENECEKTİR.\n\nAncak görselin ham piksel içeriği harici arama motorlarına iletilecektir. Devam etmek istiyor musunuz?",
    },
    "EN": {
        "tab_scan": "🎯 Username OSINT",
        "tab_photo": "📸 Photo & EXIF OSINT",
        "tab_history": "📜 History",
        "tab_settings": "⚙️ Settings",
        "lbl_username": "Target Username:",
        "lbl_search_table": "Search Table:",
        "grp_platforms": "Target Platforms",
        "lbl_preset": "Scope Preset:",
        "preset_options": [
            "🎯 Core 6 (Variation Mode)",
            "🌐 All Sites (60+ Global Scan)",
            "💻 Tech & Coding",
            "💬 Social & Community",
            "🎮 Gaming & Esports",
            "🎨 Media & Creative",
            "🪪 Identity & Portfolio"
        ],
        "scope_info_core": "🎯 6 Core Platforms (Permutation Variation Mode: 60/180/450)",
        "scope_info_global": "🌐 70+ Verified Global Platforms (Sherlock / Maigret Engine)",
        "scope_info_tech": "💻 22 Developer Platforms (GitHub, GitLab, Docker, Dev.to...)",
        "scope_info_social": "💬 16 Social Platforms (Telegram, Reddit, Pinterest, Bluesky...)",
        "scope_info_gaming": "🎮 12 Gaming Platforms (Steam, Roblox, Twitch, Chess.com...)",
        "scope_info_creative": "🎨 15 Media & Creative Platforms (YouTube, SoundCloud, Vimeo...)",
        "scope_info_identity": "🪪 6 Identity & Portfolio Platforms (Gravatar, Linktree, Carrd...)",
        "status_scanning_global": "Running Sherlock/Maigret multi-site scan on 70+ platforms for '{}'...",
        "btn_select_all": "Select All",
        "btn_start": "🚀 Start Scan",
        "btn_refresh": "🔄 Deep Variations",
        "btn_cancel": "⏹️ Stop",
        "btn_clear": "🧹 Clear",
        "btn_export": "📥 Export",
        "lbl_min_conf": "Filter:",
        "conf_options": ["All (Pinned + Missing)", "Found Only (✓)", "Verified Only (★)"],
        "cb_group": "📁 Group",
        "cb_show_not_found": "Show ❌ Missing",
        "cb_auto_refresh": "🔄 Auto Cycle",
        "card_total": "TOTAL SCANNED",
        "card_found": "FOUND PROFILES",
        "card_not_found": "NOT FOUND",
        "card_errors": "BLOCKED / ERR",
        "card_time": "ELAPSED / STATE",
        "state_ready": "Ready",
        "state_scanning": "Scanning...",
        "state_canceled": "Stopped",
        "state_cleared": "Cleared",
        "state_done": "Done ({})",
        "sec": "s",
        "cycle_info": " [Round {}/{}]",
        "lbl_depth": "Scope:",
        "depth_options": ["Quick (60 Candidates)", "Standard (180 Candidates)", "Deep (450 Candidates)"],
        "status_ready": "Ready. Enter a target username to begin.",
        "status_scanning": "Scanning human-mimicking permutations for '{}'...",
        "status_refreshing": "Scanning extended variation pool for '{}'...",
        "status_auto_waiting": "Round {} finished. Next round in {}s...",
        "status_auto_finished": "Auto-refresh cycle limit reached.",
        "status_canceled": "Scan stopped by user.",
        "status_completed": "Scan completed in {}.",
        "rate_limit_wait": "Pacing",
        "table_cleaned": "Table cleared.",
        "col_platform": "Platform",
        "col_user": "Username",
        "col_conf": "Status / Confidence",
        "col_url": "Profile URL",
        "ctx_open_isolated": "🌐 Open in Isolated Window",
        "ctx_copy_url": "📋 Copy URL",
        "ctx_copy_username": "👤 Copy Username",
        "ctx_google_dork": "🔎 Google Dork Search",
        "ctx_roblox_inspect": "🎮 Inspect Roblox Details",
        "history_title": "Scan History",
        "history_search": "Filter History:",
        "history_delete": "Delete Selected",
        "history_clear_all": "Clear All",
        "history_confirm_clear": "Clear all scan history records?",
        "history_cleared": "History cleared.",
        "history_load": "Load Into Scanner",
        "settings_header": "Application, Appearance & Engine Settings",
        "settings_lang": "Interface Language:",
        "settings_theme": "Appearance Theme:",
        "theme_options": ["System Theme (Auto)", "Dark Theme", "Light Theme"],
        "settings_depth": "Default Scan Scope:",
        "settings_show_not_found": "Display Missing (❌) Accounts:",
        "settings_auto_cycle_limit": "Auto-Refresh Cycle Limit:",
        "settings_twitter_token": "Twitter (X) Bearer Token:",
        "settings_token_hint": "Uses official API v2 if set; otherwise adaptive crawler is used.",
        "settings_interval": "Auto-Refresh Interval (Seconds):",
        "settings_proxy": "Proxy / Tor Connection:",
        "settings_proxy_hint": "Example: socks5h://127.0.0.1:9050 (Tor) or http://127.0.0.1:8080",
        "btn_test_proxy": "🔌 Test Connection",
        "settings_ua_contact": "Wikimedia / HTTP UA Contact:",
        "settings_ua_hint": "Enter a valid email or GitHub profile as required by Wikimedia API policy.",
        "proxy_test_title": "Proxy Test",
        "proxy_test_enter": "Please enter a proxy address to test.",
        "proxy_pysocks_missing": "'PySocks' library is required to use SOCKS proxies.\nPlease run 'pip install PySocks' in your terminal.",
        "proxy_success": "Proxy connection successful!\n\nEgress IP: {}\nTor Exit Node (IsTor): {}\nProxy: {}",
        "proxy_failed": "Failed to connect through proxy:\n{}",
        "dpapi_warn_title": "Security Warning",
        "dpapi_warn_msg": "Twitter API Token could not be encrypted via DPAPI. It will be stored as plain text.",
        "evidence_followers": "{} followers",
        "evidence_active_channel": "Active Channel",
        "evidence_api_v2": "API v2",
        "evidence_id": "ID: {}",
        "evidence_ua_missing": "Wikimedia UA contact not configured",
        "settings_save_btn": "💾 Apply & Save Settings",
        "settings_saved_msg": "Settings saved and applied.",
        "warn_no_user": "Please enter a username.",
        "warn_no_plat": "Select at least one platform.",
        "warn_select_roblox": "Select a Roblox row first.",
        "roblox_fetching": "Fetching Roblox intel for '{}'...",
        "roblox_report_title": "Roblox Dossier - @{}",
        "roblox_open_btn": "Open Profile ↗",
        "roblox_tab_games": "🎮 Experiences ({})",
        "roblox_tab_friends": "👥 Friends ({})",
        "roblox_no_games": "No public games found.",
        "roblox_play_btn": "Open Game ↗",
        "roblox_no_places": "  • No sub-places found.",
        "roblox_err_title": "Roblox Error",
        "roblox_err_msg": "Could not fetch data for '{}'.",
        "link_opened_msg": "Opened via {}.",
        "export_none": "No results to export.",
        "export_title": "Save Report",
        "export_success": "Report saved:\n{}",
        "export_err": "Export failed: {}",
        "err_generic": "Error",
        "err_occurred": "An error occurred during scan.",
        "err_title": "Error",
        "err_bg_proc": "Background error: {}",
        "ph_title": "📸 PHOTO METADATA (EXIF/GPS), FORENSICS & VISUAL OSINT",
        "ph_sub": "Binary EXIF/GPS + ICC/XMP Trace Scanner + Reverse Geocoding & Google Lens",
        "ph_btn_load": "📂 Load Photo",
        "ph_btn_map": "🌍 Open Map",
        "ph_btn_street": "🧭 Street View",
        "ph_btn_lens": "🔍 Google Lens",
        "ph_btn_yandex": "🔎 Yandex OSINT",
        "ph_btn_export": "💾 Save .TXT",
        "ph_card_top": " 🖼️ Preview & File Integrity ",
        "ph_card_gps": " 📍 Location & GPS Intelligence ",
        "ph_card_dev": " 📱 Device, Time & Residual Traces ",
        "ph_wait": "Waiting for\nPhoto",
        "ph_f_file": "File & Resolution:",
        "ph_f_hash": "SHA-256 Hash:",
        "ph_f_status": "Metadata Status:",
        "ph_f_coord": "Decimal Coordinates:",
        "ph_f_dms": "DMS Coordinates:",
        "ph_f_addr": "Street Address (OSM):",
        "ph_f_gps_ext": "Altitude / Heading / Speed:",
        "ph_f_dev": "Device Make / Model:",
        "ph_f_sw": "Lens & Software:",
        "ph_f_dt": "Capture Date & Time:",
        "ph_f_cam": "Camera Settings:",
        "ph_f_trace": "Residual Trace (ICC/XMP):",
        "ph_tab_tags": " 📊 EXIF & GPS Tags ",
        "ph_tab_forensic": " 🧬 Deep Forensic Analysis ",
        "ph_tab_report": " 📄 Full Report ",
        "ph_search": "🔎 Filter Tag / Value:",
        "ph_col_layer": "Layer",
        "ph_col_id": "Tag ID",
        "ph_col_name": "Field Name",
        "ph_col_val": "Value",
        "ph_status_ready": "Ready. Load an image file to inspect.",
        "ph_btn_thumb": "🖼️ Embedded Preview (IFD1)",
        "opsec_upload_confirm_title": "OPSEC / Visual Search Confirmation",
        "opsec_upload_confirm_msg": "The image will be uploaded to a temporary host (Litterbox CDN - 1 hour temporary file) for visual search (Google Lens / Yandex).\n\nTo protect operational security and privacy, all EXIF, GPS, camera serials, and metadata will be COMPLETELY SANITIZED before upload.\n\nHowever, the visual pixel content will be sent to external search engines. Do you want to proceed?",
    },
    "RU": {
        "tab_scan": "🎯 Поиск никнейма",
        "tab_photo": "📸 Фото и EXIF OSINT",
        "tab_history": "📜 История",
        "tab_settings": "⚙️ Настройки",
        "lbl_username": "Целевой никнейм:",
        "lbl_search_table": "Поиск в таблице:",
        "grp_platforms": "Целевые платформы",
        "lbl_preset": "Предустановка:",
        "preset_options": [
            "🎯 Core 6 (Режим вариаций)",
            "🌐 Все сайты (60+ глобальный поиск)",
            "💻 Разработка и код",
            "💬 Соцсети и сообщества",
            "🎮 Игры и киберспорт",
            "🎨 Медиа и творчество",
            "🪪 Профили и портфолио"
        ],
        "scope_info_core": "🎯 6 основных платформ (Режим вариаций: 60/180/450)",
        "scope_info_global": "🌐 70+ проверенных глобальных платформ (Sherlock / Maigret)",
        "scope_info_tech": "💻 22 платформы разработки (GitHub, GitLab, Docker, Dev.to...)",
        "scope_info_social": "💬 16 платформ сообществ (Telegram, Reddit, Pinterest...)",
        "scope_info_gaming": "🎮 12 игровых платформ (Steam, Roblox, Twitch, Chess.com...)",
        "scope_info_creative": "🎨 15 творческих платформ (YouTube, SoundCloud, Vimeo...)",
        "scope_info_identity": "🪪 6 платформ профилей (Gravatar, Linktree, Carrd...)",
        "status_scanning_global": "Глобальное сканирование на 70+ платформах по алгоритмам Sherlock/Maigret для '{}'...",
        "btn_select_all": "Выбрать все",
        "btn_start": "🚀 Начать поиск",
        "btn_refresh": "🔄 Глубокие вариации",
        "btn_cancel": "⏹️ Стоп",
        "btn_clear": "🧹 Очистить",
        "btn_export": "📥 Экспорт",
        "lbl_min_conf": "Фильтр:",
        "conf_options": ["Все (Закрепленные + Нет)", "Только найденные (✓)", "Точно подтвержденные (★)"],
        "cb_group": "📁 Группировать",
        "cb_show_not_found": "Показывать ❌",
        "cb_auto_refresh": "🔄 Авто-цикл",
        "card_total": "ВСЕГО ПРОВЕРЕНО",
        "card_found": "НАЙДЕНО",
        "card_not_found": "НЕ НАЙДЕНО",
        "card_errors": "БЛОК / ОШИБКИ",
        "card_time": "ВРЕМЯ / СТАТУС",
        "state_ready": "Готово",
        "state_scanning": "Поиск...",
        "state_canceled": "Остановлено",
        "state_cleared": "Очищено",
        "state_done": "Готово ({})",
        "sec": "с",
        "cycle_info": " [Цикл {}/{}]",
        "lbl_depth": "Охват:",
        "depth_options": ["Быстро (60 канд.)", "Стандарт (180 канд.)", "Глубоко (450 канд.)"],
        "status_ready": "Готово. Введите никнейм для начала поиска.",
        "status_scanning": "Сканирование человекоподобных вариаций для '{}'...",
        "status_refreshing": "Сканирование расширенного пула вариаций для '{}'...",
        "status_auto_waiting": "Цикл {} завершен. Новый через {} с...",
        "status_auto_finished": "Лимит авто-циклов достигнут.",
        "status_canceled": "Поиск остановлен.",
        "status_completed": "Поиск завершен за {}.",
        "rate_limit_wait": "Пауза",
        "table_cleaned": "Таблица очищена.",
        "col_platform": "Платформа",
        "col_user": "Никнейм",
        "col_conf": "Статус / Точность",
        "col_url": "URL профиля",
        "ctx_open_isolated": "🌐 Открыть в изолированном окне",
        "ctx_copy_url": "📋 Копировать URL",
        "ctx_copy_username": "👤 Копировать никнейм",
        "ctx_google_dork": "🔎 Поиск Google Dork",
        "ctx_roblox_inspect": "🎮 Детали Roblox",
        "history_title": "Архив поиска",
        "history_search": "Фильтр архива:",
        "history_delete": "Удалить запись",
        "history_clear_all": "Очистить все",
        "history_confirm_clear": "Удалить всю историю поиска?",
        "history_cleared": "История очищена.",
        "history_load": "Загрузить в поиск",
        "settings_header": "Настройки приложения, темы и движка",
        "settings_lang": "Язык интерфейса:",
        "settings_theme": "Тема оформления:",
        "theme_options": ["Системная тема (Авто)", "Темная тема (Dark)", "Светлая тема (Light)"],
        "settings_depth": "Глубина сканирования:",
        "settings_show_not_found": "Показывать ненайденные (❌):",
        "settings_auto_cycle_limit": "Лимит авто-циклов:",
        "settings_twitter_token": "Twitter (X) Bearer Token:",
        "settings_token_hint": "При наличии токена используется API v2, иначе адаптивный краулер.",
        "settings_interval": "Интервал автообновления (сек):",
        "settings_proxy": "Прокси / Tor Соединение:",
        "settings_proxy_hint": "Пример: socks5h://127.0.0.1:9050 (Tor) или http://127.0.0.1:8080",
        "btn_test_proxy": "🔌 Тест соединения",
        "settings_ua_contact": "Контакт Wikimedia / HTTP UA:",
        "settings_ua_hint": "Укажите действительный email или профиль GitHub согласно правилам Wikimedia.",
        "proxy_test_title": "Тест прокси",
        "proxy_test_enter": "Пожалуйста, введите адрес прокси для проверки.",
        "proxy_pysocks_missing": "Для использования SOCKS прокси требуется библиотека 'PySocks'.\nПожалуйста, выполните команду 'pip install PySocks' в терминале.",
        "proxy_success": "Подключение через прокси успешно!\n\nВыходной IP: {}\nУзел Tor (IsTor): {}\nПрокси: {}",
        "proxy_failed": "Не удалось подключиться через прокси:\n{}",
        "dpapi_warn_title": "Предупреждение безопасности",
        "dpapi_warn_msg": "Токен Twitter API не удалось зашифровать с помощью DPAPI. Он будет сохранен в виде обычного текста.",
        "evidence_followers": "{} подписчиков",
        "evidence_active_channel": "Активный канал",
        "evidence_api_v2": "API v2",
        "evidence_id": "ID: {}",
        "evidence_ua_missing": "Контакт Wikimedia UA не настроен",
        "settings_save_btn": "💾 Применить и сохранить",
        "settings_saved_msg": "Настройки сохранены и применены.",
        "warn_no_user": "Введите имя пользователя.",
        "warn_no_plat": "Выберите хотя бы одну платформу.",
        "warn_select_roblox": "Выберите строку Roblox.",
        "roblox_fetching": "Загрузка данных Roblox для '{}'...",
        "roblox_report_title": "Досье Roblox - @{}",
        "roblox_open_btn": "Открыть профиль ↗",
        "roblox_tab_games": "🎮 Игры ({})",
        "roblox_tab_friends": "👥 Друзья ({})",
        "roblox_no_games": "Публичные игры не найдены.",
        "roblox_play_btn": "К игре ↗",
        "roblox_no_places": "  • Под-плейсы не найдены.",
        "roblox_err_title": "Ошибка Roblox",
        "roblox_err_msg": "Не удалось получить данные для '{}'.",
        "link_opened_msg": "Открыто через {}.",
        "export_none": "Нет данных для экспорта.",
        "export_title": "Сохранить отчет",
        "export_success": "Отчет сохранен:\n{}",
        "export_err": "Ошибка экспорта: {}",
        "err_generic": "Ошибка",
        "err_occurred": "Ошибка при сканировании.",
        "err_title": "Ошибка",
        "err_bg_proc": "Фоновая ошибка: {}",
        "ph_title": "📸 МЕТАДАННЫЕ ФОТО (EXIF/GPS), КРИМИНАЛИСТИКА И ВИЗУАЛЬНЫЙ OSINT",
        "ph_sub": "Чтение EXIF/GPS + следы ICC/XMP + обратное геокодирование и Google Lens",
        "ph_btn_load": "📂 Выбрать фото",
        "ph_btn_map": "🌍 На карте",
        "ph_btn_street": "🧭 Панорама улиц",
        "ph_btn_lens": "🔍 Google Lens",
        "ph_btn_yandex": "🔎 Yandex OSINT",
        "ph_btn_export": "💾 Сохранить .TXT",
        "ph_card_top": " 🖼️ Превью и целостность файла ",
        "ph_card_gps": " 📍 Геолокация и данные GPS ",
        "ph_card_dev": " 📱 Устройство, время и следы ",
        "ph_wait": "Ожидание\nфото",
        "ph_f_file": "Файл и размер:",
        "ph_f_hash": "SHA-256 хеш:",
        "ph_f_status": "Статус метаданных:",
        "ph_f_coord": "Десятичные координаты:",
        "ph_f_dms": "Координаты DMS:",
        "ph_f_addr": "Точный адрес (OSM):",
        "ph_f_gps_ext": "Высота / Азимут / Скорость:",
        "ph_f_dev": "Марка / Модель:",
        "ph_f_sw": "Объектив и ПО:",
        "ph_f_dt": "Дата и время съемки:",
        "ph_f_cam": "Параметры камеры:",
        "ph_f_trace": "Скрытые следы (ICC/XMP):",
        "ph_tab_tags": " 📊 Теги EXIF и GPS ",
        "ph_tab_forensic": " 🧬 Глубокий анализ следов ",
        "ph_tab_report": " 📄 Полный отчет ",
        "ph_search": "🔎 Поиск тега / значения:",
        "ph_col_layer": "Слой",
        "ph_col_id": "Tag ID",
        "ph_col_name": "Поле",
        "ph_col_val": "Значение",
        "ph_status_ready": "Готово. Загрузите изображение для анализа.",
        "ph_btn_thumb": "🖼️ Превью IFD1",
        "opsec_upload_confirm_title": "OPSEC / Поиск по фото",
        "opsec_upload_confirm_msg": "Изображение будет загружено на временный хостинг (Litterbox CDN - хранение 1 час) для визуального поиска (Google Lens / Yandex).\n\nВсе метаданные EXIF, GPS и серийные номера камер будут ПОЛНОСТЬЮ УДАЛЕНЫ перед отправкой.\n\nОднако само пиксельное изображение будет передано поисковым системам. Продолжить?",
    }
}


def detect_system_theme():
    if sys.platform.startswith("win"):
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            ) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if int(val) == 1 else "dark"
        except Exception:
            return "dark"
    return "dark"


def resolve_palette(theme_mode):
    mode = detect_system_theme() if theme_mode == "system" else theme_mode
    return derive_palette(THEMES.get(mode, THEMES["dark"]))


def get_conf_score(conf_item):
    if hasattr(conf_item, "confidence_score") and conf_item.confidence_score is not None:
        return conf_item.confidence_score
    if isinstance(conf_item, ScanStatus):
        return STATUS_SCORE_MAP.get(conf_item, 0)
    if isinstance(conf_item, (list, tuple)):
        if len(conf_item) > 5 and isinstance(conf_item[5], int):
            return conf_item[5]
        if len(conf_item) > 4 and isinstance(conf_item[4], ScanStatus):
            return STATUS_SCORE_MAP.get(conf_item[4], 0)
        if len(conf_item) > 3:
            conf_item = conf_item[3]

    c = str(conf_item).replace("📌", "").replace("🔗", "").strip().lower()
    if any(k in c for k in ["doğrulanamadı", "unverified", "не проверено", "не подтверждено", "belirsiz"]):
        return -4
    if any(k in c for k in ["⏹️", "🚫", "iptal", "cancelled", "отменено"]):
        return 0
    if c.startswith("✓"):
        head = c[1:].strip()
        if head.startswith(("orta", "medium", "сред", "muhtemel", "likely", "şüpheli", "suspicious", "подозрител")):
            return 2
        return 3
    if c.startswith("⛔") or any(k in c for k in ["engellendi", "blocked", "erisim", "erişim", "доступа", "access denied", "доступ"]):
        return -3
    if "⏳" in c or "rate limit" in c or "ограничение" in c:
        return -1
    if "⚠️" in c or any(k in c for k in ["ağ hatası", "network error", "zaman aşımı", "timeout", "ошибка"]):
        return -2
    if any(k in c for k in ["❌", "bulunamadı", "not found", "не найден", "не найдено", "geçersiz", "неверный"]):
        return 0
    if any(k in c for k in ["kesin", "exact", "точно", "doğrulandı", "verified", "yüksek", "подтверждено"]):
        return 3
    if any(k in c for k in ["şüpheli", "suspicious", "orta", "medium", "muhtemel", "likely", "подозрител"]):
        return 2
    return 1


def get_isolated_browser_command(url):
    candidates = [
        ("Tor Browser", [
            os.path.expandvars(r"%USERPROFILE%\Desktop\Tor Browser\Browser\firefox.exe"),
            os.path.expandvars(r"%LOCALAPPDATA%\Tor Browser\Browser\firefox.exe"),
            r"C:\Tor Browser\Browser\firefox.exe",
        ], []),
        ("Brave", [
            shutil.which("brave"),
            os.path.expandvars(r"%PROGRAMFILES%\BraveSoftware\Brave-Browser\Application\brave.exe"),
            os.path.expandvars(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ], ["--incognito"]),
        ("Mozilla Firefox", [
            shutil.which("firefox"),
            os.path.expandvars(r"%PROGRAMFILES%\Mozilla Firefox\firefox.exe"),
            os.path.expandvars(r"%LOCALAPPDATA%\Mozilla Firefox\firefox.exe"),
        ], ["-private-window"]),
        ("Google Chrome", [
            shutil.which("chrome"),
            os.path.expandvars(r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"),
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ], ["--incognito"]),
        ("Microsoft Edge", [
            shutil.which("msedge"),
            os.path.expandvars(r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application\msedge.exe"),
            os.path.expandvars(r"%PROGRAMFILES%\Microsoft\Edge\Application\msedge.exe"),
        ], ["-inprivate"]),
    ]
    for name, paths, flags in candidates:
        for p in paths:
            if p and os.path.exists(p):
                return name, [p] + flags + [url]
    return "Default Browser", None


def open_url_clean_session(url):
    name, cmd = get_isolated_browser_command(url)
    if cmd:
        try:
            cflags = 0x08000000 if sys.platform == "win32" else 0
            subprocess.Popen(cmd, creationflags=cflags)
            return name
        except Exception:
            pass
    webbrowser.open(url)
    return "Default Browser"


APP_DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "XR_OSINT")
os.makedirs(APP_DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(APP_DATA_DIR, "osint_history.db")


def init_db():
    with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
        with conn:
            c = conn.cursor()
            c.execute('''CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                target TEXT,
                found_count INTEGER DEFAULT 0,
                total_count INTEGER DEFAULT 0
            )''')
            c.execute('''CREATE TABLE IF NOT EXISTS results (
                scan_id INTEGER,
                platform TEXT,
                username TEXT,
                confidence TEXT,
                url TEXT,
                status_code TEXT DEFAULT ''
            )''')
            c.execute('''CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )''')
            c.execute('''CREATE INDEX IF NOT EXISTS idx_results_scan_id ON results(scan_id);''')
            c.execute('''CREATE INDEX IF NOT EXISTS idx_results_target ON results(username);''')
            c.execute('''CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);''')

            # Genuine schema migration
            cur_ver = c.execute("PRAGMA user_version;").fetchone()[0]
            if cur_ver < 10:
                col_names = [col[1] for col in c.execute("PRAGMA table_info(results);").fetchall()]
                if "status" not in col_names:
                    try:
                        c.execute("ALTER TABLE results ADD COLUMN status TEXT DEFAULT '';")
                    except Exception:
                        pass
                    if "status_code" in col_names:
                        try:
                            c.execute("UPDATE results SET status = status_code WHERE status = '';")
                        except Exception:
                            pass
                if "display_name" not in col_names:
                    try:
                        c.execute("ALTER TABLE results ADD COLUMN display_name TEXT DEFAULT '';")
                    except Exception:
                        pass
                if "evidence" not in col_names:
                    try:
                        c.execute("ALTER TABLE results ADD COLUMN evidence TEXT DEFAULT '';")
                    except Exception:
                        pass
                if "rationale" not in col_names:
                    try:
                        c.execute("ALTER TABLE results ADD COLUMN rationale TEXT DEFAULT '';")
                    except Exception:
                        pass
                c.execute("PRAGMA user_version = 10;")


def get_db_setting(key, default=""):
    try:
        with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row[0] if row else default
    except Exception:
        return default


def set_db_setting(key, value):
    try:
        with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
            with conn:
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    except Exception:
        pass


def save_scan_to_db(target, results):
    if not results:
        return
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    found_c = sum(1 for r in results if get_conf_score(r) > 0)
    try:
        with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
            with conn:
                c = conn.cursor()
                c.execute(
                    "INSERT INTO scans (timestamp, target, found_count, total_count) VALUES (?, ?, ?, ?)",
                    (now, target, found_c, len(results))
                )
                scan_id = c.lastrowid
                row_data = []
                for r in results:
                    if isinstance(r, ScanResult):
                        status_str = r.status.value
                        disp_str = r.get_display_status()
                        ev_serialized = json.dumps(r.evidence) if isinstance(r.evidence, dict) else str(r.evidence or "")
                        rat_str = getattr(r, "rationale", "")
                        row_data.append((scan_id, r.platform, r.username, disp_str, r.url, status_str, r.display_name or "", ev_serialized, rat_str))
                    else:
                        row_data.append((scan_id, r[0], r[1], str(r[3]), r[2], "", "", "", ""))
                c.executemany(
                    "INSERT INTO results (scan_id, platform, username, confidence, url, status, display_name, evidence, rationale) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row_data
                )
    except Exception:
        pass

def get_session(pool_size=35):
    session = requests.Session()
    retries = Retry(total=2, backoff_factor=0.3, status_forcelist=[500, 502, 503, 504])
    adapter = HTTPAdapter(max_retries=retries, pool_connections=pool_size, pool_maxsize=pool_size + 10)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


_worker_thread_local = threading.local()
_ACTIVE_SESSIONS = set()
_ACTIVE_SESSIONS_LOCK = threading.Lock()


def get_thread_session(pool_size=15):
    """Her işçi (worker) thread için bağımsız ve thread-safe bir requests.Session nesnesi döndürür (Proxy / SOCKS5h destekli)."""
    sess = getattr(_worker_thread_local, "session", None)
    with _ACTIVE_SESSIONS_LOCK:
        if sess is None or sess not in _ACTIVE_SESSIONS:
            sess = get_session(pool_size=pool_size)
            proxy_url = get_db_setting("proxy_url", "").strip()
            if proxy_url:
                # DNS sızıntılarını önlemek için socks5:// yerine socks5h:// protokolüne yükselt
                if proxy_url.lower().startswith("socks5://"):
                    proxy_url = "socks5h://" + proxy_url[9:]
                sess.proxies = {"http": proxy_url, "https": proxy_url}
            _worker_thread_local.session = sess
            _ACTIVE_SESSIONS.add(sess)
    return sess

def close_all_active_sessions():
    """Tüm aktif worker oturumlarını anında kapatır ve açık kalan soketleri serbest bırakır."""
    with _ACTIVE_SESSIONS_LOCK:
        sessions = list(_ACTIVE_SESSIONS)
        _ACTIVE_SESSIONS.clear()
    for s in sessions:
        try:
            s.close()
        except Exception:
            pass


_TR_FOLD = str.maketrans({
    "ç": "c", "Ç": "C", "ğ": "g", "Ğ": "G", "ı": "i", "İ": "I",
    "ö": "o", "Ö": "O", "ş": "s", "Ş": "S", "ü": "u", "Ü": "U"
})


def ascii_fold(text):
    folded = unicodedata.normalize("NFKD", str(text).translate(_TR_FOLD))
    return "".join(ch for ch in folded if not unicodedata.combining(ch) and ord(ch) < 128)


def explain_candidate_derivation(base_name: str, candidate: str, lang: str = "TR") -> str:
    """Explains why and how a candidate handle was derived from the base handle."""
    orig = (base_name or "").strip()
    cand = (candidate or "").strip()
    if not orig or not cand:
        return ""
    if orig.lower() == cand.lower():
        if orig == cand:
            return {"TR": "Hedef kullanıcı adı (Tam eşleşme)", "EN": "Target handle (Exact match)", "RU": "Целевое имя (Точное совпадение)"}.get(lang, "Target handle")
        return {"TR": "Büyük/küçük harf normalizasyonu (Normalizasyon)", "EN": "Case normalization (Normalization)", "RU": "Нормализация регистра (Нормализация)"}.get(lang, "Case normalization")

    orig_clean = re.sub(r"[^a-zA-Z0-9]", "", orig).lower()
    cand_clean = re.sub(r"[^a-zA-Z0-9]", "", cand).lower()

    for prefix in ("real_", "the_", "iam_", "its_", "official_", "pro_", "ben_", "not_", "mr_", "dr_"):
        if cand.lower().startswith(prefix) and orig_clean in cand_clean:
            tag = prefix.strip("_")
            return {"TR": f"Sosyal önek eklendi ('{tag}')", "EN": f"Social prefix added ('{tag}')", "RU": f"Добавлен префикс ('{tag}')"}.get(lang, f"Prefix added ('{tag}')")

    for suffix in ("_tr", "_official", "_real", "_yt", "_priv", "_backup", "_gaming", "_gg", "_x", "_hq", "_live", "_tv", "_page", "_vip"):
        if cand.lower().endswith(suffix) and orig_clean in cand_clean:
            tag = suffix.strip("_")
            return {"TR": f"Sosyal sonek/persona eklendi ('{tag}')", "EN": f"Social suffix added ('{tag}')", "RU": f"Добавлен суффикс ('{tag}')"}.get(lang, f"Suffix added ('{tag}')")

    m_cand_num = re.search(r"\d+$", cand)
    m_orig_num = re.search(r"\d+$", orig)
    if m_cand_num and (not m_orig_num or m_cand_num.group(0) != m_orig_num.group(0)):
        num = m_cand_num.group(0)
        return {"TR": f"Sayısal son ek eklendi ({num})", "EN": f"Numeric tail added ({num})", "RU": f"Добавлен номерной суффикс ({num})"}.get(lang, f"Numeric tail added ({num})")

    if "." in cand and "." not in orig:
        return {"TR": "Nokta ayracı eklendi", "EN": "Dot delimiter inserted", "RU": "Добавлена точка"}.get(lang, "Dot delimiter inserted")
    if "_" in cand and "_" not in orig:
        return {"TR": "Alt tire ayracı eklendi", "EN": "Underscore delimiter inserted", "RU": "Добавлено подчеркивание"}.get(lang, "Underscore inserted")
    if "_" in orig and "_" not in cand:
        return {"TR": "Ayraç kaldırıldı (birleşik yazım)", "EN": "Delimiter removed (joined)", "RU": "Разделитель удален"}.get(lang, "Delimiter removed")

    orig_tokens = [t.lower() for t in re.split(r"[_\-\.\s]+", orig) if t]
    cand_tokens = [t.lower() for t in re.split(r"[_\-\.\s]+", cand) if t]
    if len(orig_tokens) >= 2 and set(orig_tokens) == set(cand_tokens) and orig_tokens != cand_tokens:
        return {"TR": "Kelime/ad sırası takas edildi", "EN": "Token sequence swapped", "RU": "Порядок слов изменен"}.get(lang, "Token sequence swapped")

    if any(ch in cand for ch in "0123457") and not any(ch in orig for ch in "0123457"):
        return {"TR": "Leetspeak karakter dönüşümü (örn. E->3, A->4)", "EN": "Leetspeak substitution (e.g. E->3, A->4)", "RU": "Leetspeak замена (напр. E->3, A->4)"}.get(lang, "Leetspeak substitution")

    if set(cand_clean).issubset(set(orig_clean)) and len(cand_clean) < len(orig_clean):
        return {"TR": "Sesli harf kısaltması", "EN": "Vowel omission abbreviation", "RU": "Сокращение гласных"}.get(lang, "Vowel omission abbreviation")

    return {"TR": "Türetilmiş varyasyon adayı", "EN": "Derived variation candidate", "RU": "Производный кандидат"}.get(lang, "Derived variation candidate")


def generate_variations(base_name, platform=None, refresh_mode=False, exclude_set=None, budget=450):
    raw_input = ascii_fold(base_name).strip()
    base = re.sub(r"\s+", "_", raw_input)
    if not base:
        return []
    budget = max(1, int(budget))
    exclude_set = set(exclude_set) if exclude_set else set()

    allow_dot = platform in ("Instagram", "TikTok", "YouTube", "Steam")
    allow_dash = platform in ("YouTube", "Steam")
    max_len = {"Twitter (X)": 15, "Roblox": 20, "TikTok": 24, "Instagram": 30, "YouTube": 30, "Steam": 32}.get(platform, 30)
    min_len = 3 if platform == "Roblox" else (2 if platform in ("TikTok", "Steam") else 1)

    clean_alnum = re.sub(r"[^a-zA-Z0-9]", "", base).lower()
    if not clean_alnum:
        return []

    tokens = [t.lower() for t in re.split(r"[_.\-\s]+", base) if t]
    if len(tokens) == 1:
        camel = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|\W|$)|\d+", base)
        if len(camel) > 1:
            tokens = [t.lower() for t in camel]

    alpha_part = re.sub(r"\d+$", "", clean_alnum) or clean_alnum
    num_tail = re.findall(r"\d+$", clean_alnum)
    existing_num = num_tail[0] if num_tail else ""

    tier_exact = [base, base.lower(), clean_alnum, alpha_part]

    tier_tokens = []
    if len(tokens) >= 2:
        t0, t1 = tokens[0], tokens[1]
        tier_tokens.extend([
            f"{t0}{t1}", f"{t0}_{t1}", f"{t1}{t0}", f"{t1}_{t0}",
            f"{t0[0]}{t1}", f"{t0[0]}_{t1}", f"{t0}{t1[0]}", f"{t0}_{t1[0]}",
            f"{t1[0]}{t0}", f"{t0}__{t1}"
        ])
        if allow_dot:
            tier_tokens.extend([f"{t0}.{t1}", f"{t1}.{t0}", f"{t0[0]}.{t1}", f"{t0}.{t1[0]}"])
        if allow_dash:
            tier_tokens.extend([f"{t0}-{t1}", f"{t1}-{t0}"])
        if existing_num:
            tier_tokens.extend([f"{t0}{t1}{existing_num}", f"{t0}_{t1}{existing_num}"])

        # Token-wise vowel dropping (e.g. ahmet_yilmaz -> ahmt_ylmz, ahmet_ylmz, ahmt_yilmaz)
        def _drop_v(w):
            return (w[0] + re.sub(r"[aeiou]", "", w[1:])) if len(w) > 3 else w

        v0, v1 = _drop_v(t0), _drop_v(t1)
        if v0 != t0 or v1 != t1:
            tier_tokens.extend([
                f"{v0}_{v1}", f"{v0}{v1}",
                f"{t0}_{v1}", f"{v0}_{t1}",
                f"{t0}{v1}", f"{v0}{t1}"
            ])
            if allow_dot:
                tier_tokens.extend([f"{v0}.{v1}", f"{t0}.{v1}", f"{v0}.{t1}"])

    tier_human_edits = [
        f"{alpha_part}_", f"_{alpha_part}", f"_{alpha_part}_",
        f"{alpha_part}__", f"__{alpha_part}",
        f"{alpha_part}x", f"x{alpha_part}", f"x_{alpha_part}", f"{alpha_part}_x",
        f"xx{alpha_part}xx", f"{alpha_part}q", f"{alpha_part}v", f"{alpha_part}z", f"{alpha_part}s"
    ]
    if allow_dot:
        tier_human_edits.extend([f"{alpha_part}.", f".{alpha_part}", f"{alpha_part}.."])

    if len(alpha_part) >= 3:
        tier_human_edits.extend([
            f"{alpha_part}{alpha_part[-1]}",
            f"{alpha_part}{alpha_part[-1]}{alpha_part[-1]}",
            f"{alpha_part[0]}{alpha_part}",
            f"{alpha_part[0]}{alpha_part[0]}{alpha_part}",
        ])
        for m in re.finditer(r"[aeiou]", alpha_part):
            idx = m.start()
            doubled_vowel = alpha_part[:idx] + alpha_part[idx] * 2 + alpha_part[idx + 1:]
            tier_human_edits.append(doubled_vowel)
            break
        # Middle consonant doubling (realistic human typo / handle variations)
        cons = [i for i, ch in enumerate(alpha_part) if ch not in "aeiou0123456789"]
        if len(cons) >= 2:
            mid_c = cons[len(cons)//2]
            tier_human_edits.append(alpha_part[:mid_c] + alpha_part[mid_c] * 2 + alpha_part[mid_c+1:])

    alt_accounts = ["priv", "prv", "real", "official", "yedek", "alt", "spam", "backup", "main", "hq", "1", "2"]
    social_prefixes = ["iam", "its", "im", "the", "real", "hey", "just", "only", "not", "ben", "mr", "dr"]
    social_suffixes = ["tr", "off", "official", "real", "live", "tv", "yt", "media", "world", "page", "vip", "x"]
    gamer_prefixes = ["pro", "el", "lord", "king", "dark", "ghost", "its", "not", "solo", "team"]
    gamer_suffixes = ["gg", "fps", "yt", "ttv", "pro", "rbx", "plays", "gamer", "gaming", "fn", "val", "cs"]

    tier_personas = []
    for tag in alt_accounts:
        tier_personas.extend([f"{alpha_part}{tag}", f"{alpha_part}_{tag}", f"{tag}_{alpha_part}"])
        if allow_dot:
            tier_personas.extend([f"{alpha_part}.{tag}", f"{tag}.{alpha_part}"])

    if platform in ("Roblox", "Steam"):
        for gp in gamer_prefixes:
            tier_personas.extend([f"{gp}_{alpha_part}", f"{gp}{alpha_part}"])
        for gs in gamer_suffixes:
            tier_personas.extend([f"{alpha_part}_{gs}", f"{alpha_part}{gs}"])

    for sp in social_prefixes:
        tier_personas.extend([f"{sp}_{alpha_part}", f"{sp}{alpha_part}"])
        if allow_dot:
            tier_personas.append(f"{sp}.{alpha_part}")

    for ss in social_suffixes:
        tier_personas.extend([f"{alpha_part}_{ss}", f"{alpha_part}{ss}"])
        if allow_dot:
            tier_personas.append(f"{alpha_part}.{ss}")

    common_numbers = [
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
        "00", "01", "06", "07", "10", "11", "12", "16", "19", "20", "21", "23", "27", "34", "35",
        "42", "53", "55", "61", "69", "77", "81", "88", "90", "95", "96", "97", "98", "99",
        "000", "007", "100", "111", "123", "321", "333", "404", "420", "555", "666", "777", "888", "999",
        "1234", "1453", "1903", "1905", "1907", "1923", "1938",
        "1995", "1996", "1997", "1998", "1999", "2000", "2001", "2002", "2003", "2004", "2005", "2006", "2007", "2008"
    ]
    tier_numbers = []
    for n in common_numbers:
        tier_numbers.append(f"{alpha_part}{n}")
        tier_numbers.append(f"{alpha_part}_{n}")
        if allow_dot:
            tier_numbers.append(f"{alpha_part}.{n}")

    tier_phonetic = []
    if len(alpha_part) > 4:
        no_vowels = alpha_part[0] + re.sub(r"[aeiou]", "", alpha_part[1:])
        if len(no_vowels) >= 3 and no_vowels != alpha_part:
            tier_phonetic.extend([no_vowels, f"{no_vowels}_", f"_{no_vowels}", f"{no_vowels}1", f"real_{no_vowels}"])

    leet_pairs = [("e", "3"), ("a", "4"), ("o", "0"), ("i", "1"), ("s", "5"), ("z", "2"), ("t", "7")]
    for src, dst in leet_pairs:
        if src in alpha_part:
            single_sub = alpha_part.replace(src, dst, 1)
            all_sub = alpha_part.replace(src, dst)
            tier_phonetic.extend([single_sub, all_sub, f"{single_sub}_"])

    full_leet = alpha_part.translate(str.maketrans({"e": "3", "a": "4", "o": "0", "i": "1", "s": "5"}))
    if full_leet != alpha_part:
        tier_phonetic.extend([full_leet, f"{full_leet}_", f"{full_leet}1"])

    ordered_pool = (
        tier_exact
        + tier_tokens
        + tier_human_edits
        + tier_personas[:45]
        + tier_numbers[:60]
        + tier_phonetic
        + tier_personas[45:]
        + tier_numbers[60:]
    )

    seen = set(exclude_set)
    if refresh_mode:
        seen.add(base.lower())
        seen.add(clean_alnum.lower())
        if alpha_part:
            seen.add(alpha_part.lower())
    results = []

    for item in ordered_pool:
        cand = item
        if not allow_dot and "." in cand:
            cand = cand.replace(".", "_")

        if platform in ("Twitter (X)", "Roblox"):
            cand = re.sub(r"[^a-zA-Z0-9_]", "", cand)
            if platform == "Roblox":
                cand = re.sub(r"_+", "_", cand).strip("_")
                if cand.count("_") > 1:
                    continue
        elif platform == "Instagram":
            cand = re.sub(r"[^a-zA-Z0-9_.]", "", cand)
            cand = re.sub(r"\.+", ".", cand).strip(".")
        elif platform == "TikTok":
            cand = re.sub(r"[^a-zA-Z0-9_.]", "", cand).strip(".")
        elif platform in ("YouTube", "Steam"):
            cand = re.sub(r"[^a-zA-Z0-9_.\-]", "", cand).strip(".-")

        if not (min_len <= len(cand) <= max_len):
            continue

        key = cand.lower()
        if key not in seen:
            seen.add(key)
            results.append(cand)
            if len(results) >= budget:
                break

    return results


class AdaptivePacer:
    """Her platform için istek hızını, jitter gecikmesini ve 429 geri çekilmelerini yönetir."""
    def __init__(self):
        self._lock = threading.Lock()
        self._next_allowed = {}
        self._base_intervals = {
            "Instagram": 0.42,
            "TikTok": 0.34,
            "Twitter (X)": 0.28,
            "YouTube": 0.22,
            "Steam": 0.36,
            "Roblox": 0.25,
        }
        self._penalty_multiplier = {p: 1.0 for p in SUPPORTED_PLATFORMS}

    def wait_turn(self, platform, cancel_event=None):
        if cancel_event and cancel_event.is_set():
            return False
        base = self._base_intervals.get(platform, 0.30)
        with self._lock:
            now = time.time()
            mult = self._penalty_multiplier.get(platform, 1.0)
            interval = base * mult + random.uniform(0.06, 0.22)
            scheduled = max(now, self._next_allowed.get(platform, now))
            wait_sec = scheduled - now
            if wait_sec > 8.0:
                # Cooldown aktif: slot rezerve etmeden reddet (aksi halde bekleme süresi şişer)
                return False
            self._next_allowed[platform] = scheduled + interval

        if wait_sec > 0:
            end_time = time.time() + wait_sec
            while time.time() < end_time:
                if cancel_event and cancel_event.is_set():
                    return False
                time.sleep(min(0.1, end_time - time.time()))
        return not (cancel_event and cancel_event.is_set())

    def register_success(self, platform):
        with self._lock:
            cur = self._penalty_multiplier.get(platform, 1.0)
            if cur > 1.0:
                self._penalty_multiplier[platform] = max(1.0, cur * 0.88)

    def register_rate_limit(self, platform, retry_after=None):
        with self._lock:
            cur = self._penalty_multiplier.get(platform, 1.0)
            self._penalty_multiplier[platform] = min(5.0, cur * 1.65)
            pause_sec = None
            if retry_after:
                try:
                    pause_sec = max(2.0, float(retry_after))
                except (ValueError, TypeError):
                    try:
                        import email.utils
                        dt = email.utils.parsedate_to_datetime(str(retry_after))
                        pause_sec = max(2.0, dt.timestamp() - time.time())
                    except Exception:
                        pause_sec = None
            if pause_sec is None:
                pause_sec = random.uniform(2.5, 4.5)
            # Respect server requested Retry-After header with 120s safety ceiling
            self._next_allowed[platform] = max(self._next_allowed.get(platform, 0), time.time() + min(pause_sec, 120.0))

    def is_cooling_down(self, platform):
        with self._lock:
            return self._next_allowed.get(platform, 0) - time.time() > 1.8


def check_instagram_profile(username, session=None, cancel_event=None, pacer=None):
    session = session or get_thread_session()
    url = f"https://www.instagram.com/{urllib.parse.quote(username)}/"
    if not pacer.wait_turn("Instagram", cancel_event):
        return ScanResult("Instagram", username, url, ScanStatus.RATE_LIMITED, -1)

    headers = {
        "User-Agent": CRAWLER_UA_FB,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        r = session.get(url, headers=headers, timeout=6, allow_redirects=True)
        if r.status_code == 429:
            pacer.register_rate_limit("Instagram", r.headers.get("Retry-After"))
            return ScanResult("Instagram", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429, rationale="Instagram istek hız sınırı (429 Too Many Requests)")

        pacer.register_success("Instagram")
        r_st = r.status_code if isinstance(getattr(r, "status_code", None), int) else 0
        if r_st >= 500:
            return ScanResult("Instagram", username, url, ScanStatus.UNVERIFIED, -4, http_status=r_st, rationale=f"Instagram sunucu hatası (HTTP {r_st})")
        if r.status_code in (401, 403):
            return ScanResult("Instagram", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=r.status_code)
        if r.status_code == 404:
            return ScanResult("Instagram", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        if any(kw in r.url.lower() for kw in ["/accounts/login/", "/accounts/onetap/", "/challenge/"]):
            return ScanResult("Instagram", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=200)

        m = re.search(r'<meta [^>]*property=["\']og:title["\'] content=["\'](.*?)["\']', r.text, re.IGNORECASE)
        if m:
            og_title = html.unescape(m.group(1))
            user_match = re.search(r"\(@([^)]+)\)", og_title)
            if user_match and user_match.group(1).lower() == username.lower():
                desc_m = re.search(r'<meta [^>]*property=["\']og:description["\'] content=["\'](.*?)["\']', r.text, re.IGNORECASE)
                f_ev = ""
                stat_m = None
                if desc_m:
                    stat_m = re.search(r"([\d.,KMkm]+)\s*Followers", html.unescape(desc_m.group(1)), re.IGNORECASE)
                    if stat_m:
                        f_ev = f"{stat_m.group(1)} followers"
                disp_name = ""
                m_pn = re.search(r"^([^(@]+)\s*\(@", og_title)
                if m_pn:
                    cand = m_pn.group(1).strip()
                    if cand.lower() != username.lower():
                        disp_name = cand
                return ScanResult("Instagram", username, url, ScanStatus.CONFIRMED, 3, display_name=disp_name, evidence={"followers": stat_m.group(1)} if stat_m else "", http_status=200, rationale="HTTP 200 ve og:title kullanıcı adı eşleşmesi")
            if f"@{username.lower()}" in og_title.lower():
                return ScanResult("Instagram", username, url, ScanStatus.CONFIRMED, 3, http_status=200)

        # 200 returned but og:title missing or blocked by login wall
        return ScanResult("Instagram", username, url, ScanStatus.UNVERIFIED, -4, http_status=200)
    except requests.exceptions.Timeout:
        return ScanResult("Instagram", username, url, ScanStatus.TIMEOUT, -2)
    except requests.exceptions.RequestException:
        return ScanResult("Instagram", username, url, ScanStatus.NETWORK_ERROR, -2)


def check_tiktok_profile(username, session=None, cancel_event=None, pacer=None):
    session = session or get_thread_session()
    url = f"https://www.tiktok.com/@{urllib.parse.quote(username)}"
    if not pacer.wait_turn("TikTok", cancel_event):
        return ScanResult("TikTok", username, url, ScanStatus.RATE_LIMITED, -1)

    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        r = session.get(url, headers=headers, timeout=6, allow_redirects=True)
        if r.status_code == 429:
            pacer.register_rate_limit("TikTok", r.headers.get("Retry-After"))
            return ScanResult("TikTok", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429, rationale="TikTok istek hız sınırı (429 Too Many Requests)")

        pacer.register_success("TikTok")
        r_st = r.status_code if isinstance(getattr(r, "status_code", None), int) else 0
        if r_st >= 500:
            return ScanResult("TikTok", username, url, ScanStatus.UNVERIFIED, -4, http_status=r_st, rationale=f"TikTok sunucu hatası (HTTP {r_st})")
        if r.status_code in (401, 403):
            return ScanResult("TikTok", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=403)
        if r.status_code == 404:
            return ScanResult("TikTok", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)

        m = re.search(r'<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', r.text, re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(1))
                user_detail = data.get("__DEFAULT_SCOPE__", {}).get("webapp.user-detail", {})
                status_code = user_detail.get("statusCode")
                user_info = user_detail.get("userInfo", {})
                user_obj = user_info.get("user") if user_info else None
                if status_code == 0 and user_obj:
                    if user_obj.get("uniqueId", "").lower() == username.lower():
                        followers = user_info.get("stats", {}).get("followerCount", 0)
                        f_ev = f"{followers} followers" if followers else ""
                        nick = user_obj.get("nickname", "").strip()
                        disp_name = nick if (nick and nick.lower() != username.lower()) else ""
                        return ScanResult("TikTok", username, url, ScanStatus.CONFIRMED, 3, display_name=disp_name, evidence={"followers": followers} if followers else "", http_status=200, rationale="HTTP 200 ve webapp.user-detail API doğrulaması")
                elif status_code == 10221:
                    return ScanResult("TikTok", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            except Exception:
                pass

        if not pacer.wait_turn("TikTok", cancel_event):
            return ScanResult("TikTok", username, url, ScanStatus.RATE_LIMITED, -1)
        r_fb = session.get(url, headers={"User-Agent": CRAWLER_UA_FB}, timeout=5)
        if r_fb.status_code == 200:
            og_t = re.search(r'<meta [^>]*property=["\']og:title["\'] content=["\'](.*?)["\']', r_fb.text)
            if og_t:
                title_val = html.unescape(og_t.group(1)).lower()
                if "visit tiktok to discover" not in title_val and "on tiktok" in title_val:
                    return ScanResult("TikTok", username, url, ScanStatus.CONFIRMED, 3, http_status=200)
            return ScanResult("TikTok", username, url, ScanStatus.UNVERIFIED, -4, http_status=200)
        elif r_fb.status_code == 404:
            return ScanResult("TikTok", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        elif r_fb.status_code == 429:
            pacer.register_rate_limit("TikTok", r_fb.headers.get("Retry-After"))
            return ScanResult("TikTok", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429)
        return ScanResult("TikTok", username, url, ScanStatus.UNVERIFIED, -4, http_status=r_fb.status_code)
    except requests.exceptions.Timeout:
        return ScanResult("TikTok", username, url, ScanStatus.TIMEOUT, -2)
    except requests.exceptions.RequestException:
        return ScanResult("TikTok", username, url, ScanStatus.NETWORK_ERROR, -2)


def check_twitter_profile(username, session=None, cancel_event=None, pacer=None, cooldowns=None, bearer_token=""):
    session = session or get_thread_session()
    if cooldowns is None:
        cooldowns = {}
    url = f"https://x.com/{urllib.parse.quote(username)}"
    if not pacer.wait_turn("Twitter (X)", cancel_event):
        return ScanResult("Twitter (X)", username, url, ScanStatus.RATE_LIMITED, -1)

    if bearer_token:
        api_url = f"https://api.twitter.com/2/users/by/username/{urllib.parse.quote(username)}"
        try:
            r = session.get(api_url, headers={"Authorization": f"Bearer {bearer_token}", "User-Agent": "XR-OSINT"}, timeout=5)
            if r.status_code == 200:
                pacer.register_success("Twitter (X)")
                data = r.json()
                if "data" in data and "username" in data["data"]:
                    t_name = data["data"].get("name", "").strip()
                    disp_name = t_name if (t_name and t_name.lower() != username.lower()) else ""
                    return ScanResult("Twitter (X)", username, f"https://x.com/{data['data']['username']}", ScanStatus.CONFIRMED, 3, display_name=disp_name, evidence={"source": "API v2"}, http_status=200, rationale="Twitter API v2 resmi endpoint yanıtı")
                return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            elif r.status_code == 404:
                return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            elif r.status_code == 429:
                pacer.register_rate_limit("Twitter (X)")
        except Exception:
            pass

    if time.time() >= cooldowns.get("Twitter_avail_disabled", 0):
        try:
            r_avail = session.get(
                f"https://api.x.com/i/users/username_available.json?username={urllib.parse.quote(username)}",
                headers={"User-Agent": random.choice(USER_AGENTS)},
                timeout=4
            )
            if r_avail.status_code == 200:
                pacer.register_success("Twitter (X)")
                avail_data = r_avail.json()
                if avail_data.get("valid") is False and avail_data.get("reason") == "taken":
                    return ScanResult("Twitter (X)", username, url, ScanStatus.CONFIRMED, 3, http_status=200)
                elif avail_data.get("valid") is True:
                    return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            elif r_avail.status_code == 429:
                cooldowns["Twitter_avail_disabled"] = time.time() + 300
        except Exception:
            pass

    try:
        r = session.get(url, headers={"User-Agent": CRAWLER_UA_TW}, timeout=5, allow_redirects=True)
        if r.status_code == 429:
            pacer.register_rate_limit("Twitter (X)")
            if not pacer.wait_turn("Twitter (X)", cancel_event):
                return ScanResult("Twitter (X)", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429)
            r = session.get(url, headers={"User-Agent": CRAWLER_UA_FB}, timeout=5, allow_redirects=True)
            if r.status_code == 429:
                return ScanResult("Twitter (X)", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429)

        pacer.register_success("Twitter (X)")
        if r.status_code == 403:
            return ScanResult("Twitter (X)", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=403)
        if r.status_code == 404:
            return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        if r.status_code == 200:
            m = re.search(r"<title>(.*?)</title>", r.text, re.IGNORECASE)
            title_text = html.unescape(m.group(1)) if m else ""
            if "User Profile Not Found" in title_text or "404" in title_text:
                return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            if f"@{username.lower()}" in title_text.lower() or f"/{username.lower()}" in title_text.lower():
                return ScanResult("Twitter (X)", username, url, ScanStatus.CONFIRMED, 3, http_status=200)
        return ScanResult("Twitter (X)", username, url, ScanStatus.NOT_FOUND, 0, http_status=r.status_code)
    except requests.exceptions.Timeout:
        return ScanResult("Twitter (X)", username, url, ScanStatus.TIMEOUT, -2)
    except requests.exceptions.RequestException:
        return ScanResult("Twitter (X)", username, url, ScanStatus.NETWORK_ERROR, -2)


def check_youtube_profile(username, session=None, cancel_event=None, pacer=None):
    session = session or get_thread_session()
    url = f"https://www.youtube.com/@{urllib.parse.quote(username)}"
    if not pacer.wait_turn("YouTube", cancel_event):
        return ScanResult("YouTube", username, url, ScanStatus.RATE_LIMITED, -1)

    headers = {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "en-US,en;q=0.9"}
    try:
        r = session.get(url, headers=headers, cookies={"SOCS": "CAI"}, timeout=6, allow_redirects=True)
        if r.status_code == 429:
            pacer.register_rate_limit("YouTube", r.headers.get("Retry-After"))
            return ScanResult("YouTube", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429, rationale="YouTube istek hız sınırı (429 Too Many Requests)")

        pacer.register_success("YouTube")
        r_st = r.status_code if isinstance(getattr(r, "status_code", None), int) else 0
        if r_st >= 500:
            return ScanResult("YouTube", username, url, ScanStatus.UNVERIFIED, -4, http_status=r_st, rationale=f"YouTube sunucu hatası (HTTP {r_st})")
        if r.status_code == 404:
            return ScanResult("YouTube", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        if r.status_code == 403:
            return ScanResult("YouTube", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=403)
        if r.status_code == 200:
            text_l = r.text.lower()
            if "bu kanal mevcut değil" in text_l or "this channel does not exist" in text_l or "404 not found" in text_l:
                return ScanResult("YouTube", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            m = re.search(r'<meta [^>]*property=["\']og:title["\'] content=["\'](.*?)["\']', r.text)
            ch_name = html.unescape(m.group(1)) if m else ""
            if ch_name and ch_name != "YouTube" and ch_name.lower() != f"@{username.lower()}":
                return ScanResult("YouTube", username, r.url, ScanStatus.CONFIRMED, 3, display_name=ch_name, evidence={"channel": "active"}, http_status=200, rationale="Kanal aktif ve og:title doğrulandı")
            return ScanResult("YouTube", username, r.url, ScanStatus.SUSPICIOUS, 2, display_name="", evidence="Active Channel", http_status=200)
        return ScanResult("YouTube", username, url, ScanStatus.NOT_FOUND, 0, http_status=r.status_code)
    except requests.exceptions.Timeout:
        return ScanResult("YouTube", username, url, ScanStatus.TIMEOUT, -2)
    except requests.exceptions.RequestException:
        return ScanResult("YouTube", username, url, ScanStatus.NETWORK_ERROR, -2)


def check_steam_profile(username, session=None, cancel_event=None, pacer=None):
    session = session or get_thread_session()
    url = f"https://steamcommunity.com/id/{urllib.parse.quote(username)}"
    if not pacer.wait_turn("Steam", cancel_event):
        return ScanResult("Steam", username, url, ScanStatus.RATE_LIMITED, -1)

    headers = {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "en-US,en;q=0.9"}
    try:
        r = session.get(url, headers=headers, timeout=6, allow_redirects=True)
        if r.status_code == 429:
            pacer.register_rate_limit("Steam", r.headers.get("Retry-After"))
            return ScanResult("Steam", username, url, ScanStatus.RATE_LIMITED, -1, http_status=429, rationale="Steam istek hız sınırı (429 Too Many Requests)")

        pacer.register_success("Steam")
        r_st = r.status_code if isinstance(getattr(r, "status_code", None), int) else 0
        if r_st >= 500:
            return ScanResult("Steam", username, url, ScanStatus.UNVERIFIED, -4, http_status=r_st, rationale=f"Steam sunucu hatası (HTTP {r_st})")
        if r.status_code in (401, 403):
            return ScanResult("Steam", username, url, ScanStatus.ACCESS_DENIED, -3, http_status=r.status_code)
        if r.status_code == 404:
            return ScanResult("Steam", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        if r.status_code == 200:
            if "The specified profile could not be found" in r.text or "Steam Community :: Error" in r.text:
                return ScanResult("Steam", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
            m_name = re.search(r'<span class="actual_persona_name">([^<]+)</span>', r.text)
            if m_name:
                return ScanResult("Steam", username, url, ScanStatus.CONFIRMED, 3, display_name=html.unescape(m_name.group(1)).strip(), http_status=200)
            m_t = re.search(r"<title>Steam Community :: ([^<]+)</title>", r.text)
            if m_t and "Error" not in m_t.group(1):
                return ScanResult("Steam", username, url, ScanStatus.CONFIRMED, 3, display_name=html.unescape(m_t.group(1)).strip(), http_status=200)
            return ScanResult("Steam", username, url, ScanStatus.NOT_FOUND, 0, http_status=404)
        return ScanResult("Steam", username, url, ScanStatus.NOT_FOUND, 0, http_status=r.status_code)
    except requests.exceptions.Timeout:
        return ScanResult("Steam", username, url, ScanStatus.TIMEOUT, -2)
    except requests.exceptions.RequestException:
        return ScanResult("Steam", username, url, ScanStatus.NETWORK_ERROR, -2)


def check_roblox_bulk(args):
    usernames, session, cancel_event, pacer = args
    session = session or get_thread_session()
    if cancel_event.is_set():
        return []

    found_profiles = []
    found_names_set = set()
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    api_endpoints = [
        "https://users.roproxy.com/v1/usernames/users",
        "https://users.roblox.com/v1/usernames/users"
    ]

    chunk_size = 50
    for i in range(0, len(usernames), chunk_size):
        if not pacer.wait_turn("Roblox", cancel_event):
            stop_status = ScanStatus.CANCELLED if cancel_event.is_set() else ScanStatus.RATE_LIMITED
            for u in usernames[i:]:
                p_url = f"https://www.roblox.com/search/users?keyword={urllib.parse.quote(u)}"
                found_profiles.append(ScanResult("Roblox", u, p_url, stop_status))
            break
        chunk = usernames[i:i + chunk_size]
        fail_status = ScanStatus.NETWORK_ERROR
        response_ok = False

        for endpoint in api_endpoints:
            try:
                r = session.post(
                    endpoint,
                    json={"usernames": chunk, "excludeBannedUsers": False},
                    headers=headers,
                    timeout=5
                )
                if r.status_code == 200:
                    pacer.register_success("Roblox")
                    for u_data in r.json().get("data", []):
                        name = u_data.get("name")
                        uid = u_data.get("id")
                        if name and uid:
                            prof_url = f"https://www.roblox.com/users/{uid}/profile"
                            disp_name = u_data.get("displayName", "").strip()
                            if disp_name.lower() == name.lower():
                                disp_name = ""
                            found_profiles.append(ScanResult("Roblox", name, prof_url, ScanStatus.CONFIRMED, 3, display_name=disp_name, evidence={"id": uid}, http_status=200, rationale="Roblox Users API v1 doğrulaması"))
                            found_names_set.add(name.lower())
                    response_ok = True
                    break
                elif r.status_code == 429:
                    pacer.register_rate_limit("Roblox")
                    fail_status = ScanStatus.RATE_LIMITED
                    time.sleep(1.2)
                else:
                    fail_status = ScanStatus.NETWORK_ERROR
            except requests.exceptions.ConnectionError:
                fail_status = ScanStatus.CONNECTION_ERROR
            except requests.exceptions.Timeout:
                fail_status = ScanStatus.TIMEOUT
            except Exception:
                fail_status = ScanStatus.NETWORK_ERROR

        for u in chunk:
            if u.lower() not in found_names_set:
                p_url = f"https://www.roblox.com/search/users?keyword={urllib.parse.quote(u)}"
                if response_ok:
                    found_profiles.append(ScanResult("Roblox", u, p_url, ScanStatus.NOT_FOUND, 0, http_status=404))
                else:
                    found_profiles.append(ScanResult("Roblox", u, p_url, fail_status))

    return found_profiles



# ── Canary Testing & Response Differential Architecture ───────────────────────
CANARY_CACHE = {}  # {site_name: {"status": int, "len": int, "title": str, "time": float, "ok": bool, "canary_user": str, "skeleton": str}}
_CANARY_LOCKS = {}
_CANARY_LOCKS_GUARD = threading.Lock()

def get_site_canary_lock(name: str) -> threading.Lock:
    with _CANARY_LOCKS_GUARD:
        if name not in _CANARY_LOCKS:
            _CANARY_LOCKS[name] = threading.Lock()
        return _CANARY_LOCKS[name]

def extract_html_skeleton_hash(html_content: str) -> str:
    """Extracts structural DOM tag sequence signature hash for dynamic-length soft-404 detection."""
    if not html_content:
        return ""
    tags = re.findall(r"<([a-zA-Z0-9]+)(?:[\s/>]|$)", html_content)
    structural = [t.lower() for t in tags if t.lower() in {
        "div", "span", "header", "footer", "main", "nav", "section", "article",
        "h1", "h2", "h3", "p", "form", "input", "button", "table", "ul", "ol", "li", "title"
    }]
    if not structural:
        return ""
    tag_seq = "|".join(structural)
    return hashlib.md5(tag_seq.encode("utf-8")).hexdigest()[:16]

def normalize_title_for_comparison(title: str, user: str) -> str:
    """Replaces username with placeholder and normalizes spacing for template matching."""
    if not title:
        return ""
    t_clean = (title or "").strip()
    if user and user.strip():
        try:
            pattern = re.compile(re.escape(user.strip()), re.IGNORECASE)
            t_clean = pattern.sub("{u}", t_clean)
        except Exception:
            pass
    return re.sub(r"\s+", " ", t_clean).strip().lower()

def get_site_canary_profile(site_meta, session, headers, timeout=5.0, canary_user=None) -> dict:
    """Probes a guaranteed non-existent random handle to profile site baseline and soft-404 behavior.
    Thread-safe with per-site locking and error-resilient caching (only caches when ok=True)."""
    name = site_meta.get("name", "Unknown")
    now_ts = time.time()

    lock = get_site_canary_lock(name)
    with lock:
        cached = CANARY_CACHE.get(name)
        if cached and (now_ts - cached.get("time", 0) < 86400):  # 24-hour cache
            return cached

        if not canary_user:
            canary_user = "xr" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=12))
        profile_url_tpl = site_meta.get("url", "https://{}")
        probe_url_tpl = site_meta.get("probe_url", profile_url_tpl)
        canary_url = probe_url_tpl.format(canary_user) if "{}" in probe_url_tpl else probe_url_tpl

        res_data = {
            "status": 0, "len": 0, "title": "", "time": now_ts, "ok": False,
            "canary_user": canary_user, "skeleton": ""
        }
        try:
            r = session.get(canary_url, headers=headers, timeout=timeout, allow_redirects=True)
            st = getattr(r, "status_code", 0)
            res_data["status"] = st
            c_text = getattr(r, "text", "")
            res_data["len"] = len(c_text)
            m_t = re.search(r"<title>([^<]+)</title>", c_text, re.I)
            if m_t:
                res_data["title"] = html.unescape(m_t.group(1)).strip()
            res_data["skeleton"] = extract_html_skeleton_hash(c_text)
            # Only cache as trusted baseline if request succeeded without 429 or server errors
            if st and st != 429 and st < 500:
                res_data["ok"] = True
        except Exception:
            res_data["ok"] = False

        if res_data.get("ok"):
            CANARY_CACHE[name] = res_data
        return res_data


def is_username_in_title(user: str, title: str) -> bool:
    """Accurate handle/word-boundary title check. Prevents substring false positives (e.g. 'ali' in 'Application')."""
    if not user or not title:
        return False
    u_clean = user.strip()
    if not u_clean:
        return False
    pattern = r'(?:^|[-@\(\[\{{_/\\|.,:;\x22\x27\s])' + re.escape(u_clean) + r'(?:$|[-@\)\]\}}_/\\|.,:;\x22\x27\s]|\x27s\b)'
    return bool(re.search(pattern, title, re.IGNORECASE))


def probe_catalog_site(site_meta, username, session=None, cancel_event=None, pacer=None, timeout=6.0, canary_profile=None):
    if not site_meta or not username:
        return ScanResult("Unknown", username, "", ScanStatus.NOT_FOUND, 0)

    session = session or get_thread_session()

    if isinstance(site_meta, str):
        site_name = site_meta
        site_meta = OSINT_SITE_CATALOG.get(site_name, {"name": site_name, "url": "https://{}"})

    name = site_meta.get("name", "Unknown")
    
    # ── Site-specific username normalization (e.g. DockerHub lowercase) ──
    if site_meta.get("lowercase", False):
        username = username.lower()

    profile_url_tpl = site_meta.get("url", "https://{}")
    probe_url_tpl = site_meta.get("probe_url", profile_url_tpl)
    encoded_user = urllib.parse.quote(username)
    profile_url = profile_url_tpl.format(encoded_user)

    # ── Layer 1: Pre-flight Syntax Validation (re.fullmatch) ─────────────
    regex = site_meta.get("regex")
    if regex and not re.fullmatch(regex, username):
        return ScanResult(name, username, profile_url, ScanStatus.INVALID_SYNTAX, 0)

    if cancel_event and cancel_event.is_set():
        return ScanResult(name, username, profile_url, ScanStatus.CANCELLED, 0)

    # ── Layer 2: Adaptive Pacing & Dedicated UA/Header Routing ──────────
    if pacer and not pacer.wait_turn(name, cancel_event):
        return ScanResult(name, username, profile_url, ScanStatus.RATE_LIMITED, -1)

    if "{}" in probe_url_tpl:
        probe_url = probe_url_tpl.format(encoded_user)
    else:
        probe_url = probe_url_tpl

    check_type = site_meta.get("check_type", "status_code")
    headers = site_meta.get("headers")
    if not headers:
        if check_type == "reddit_crawler":
            headers = {"User-Agent": CRAWLER_UA_FB}
        elif name in ("Wikipedia", "Wikimedia Commons", "Wiktionary"):
            wm_contact = get_db_setting("custom_ua_contact", "").strip()
            if not wm_contact:
                return ScanResult(
                    name, username, profile_url, ScanStatus.UNVERIFIED, -4,
                    evidence={"ua_missing": True},
                    rationale="Wikimedia API policy requires contact information in User-Agent header (Settings -> UA Contact)"
                )
            headers = {"User-Agent": f"XR-OSINT-Suite/8.0 (Windows NT 10.0; Win64; x64; {wm_contact}) UserVerificationTool/1.0"}
        else:
            headers = {
                "User-Agent": random.choice(USER_AGENTS),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }

    # ── Layer 3: Network Execution & Status / Subdomain SSL Inspection ──
    try:
        r = session.get(probe_url, headers=headers, timeout=timeout, allow_redirects=True)
    except requests.exceptions.ProxyError:
        return ScanResult(name, username, profile_url, ScanStatus.CONNECTION_ERROR, -2)
    except (requests.exceptions.SSLError, requests.exceptions.ConnectionError):
        if check_type == "subdomain_ssl":
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0)
        return ScanResult(name, username, profile_url, ScanStatus.CONNECTION_ERROR, -2)
    except requests.exceptions.Timeout:
        return ScanResult(name, username, profile_url, ScanStatus.TIMEOUT, -2)
    except Exception:
        return ScanResult(name, username, profile_url, ScanStatus.NETWORK_ERROR, -2)

    status = getattr(r, "status_code", 0)
    raw_resp_text = getattr(r, "text", "")
    r_text = raw_resp_text if isinstance(raw_resp_text, str) else ""

    if status == 429:
        if pacer:
            pacer.register_rate_limit(name, getattr(r, "headers", {}).get("Retry-After"))
        return ScanResult(name, username, profile_url, ScanStatus.RATE_LIMITED, -1, http_status=429, rationale="Hız sınırı (429 Too Many Requests)")

    if status >= 500:
        return ScanResult(name, username, profile_url, ScanStatus.UNVERIFIED, -4, http_status=status, rationale=f"Sunucu hatası (HTTP {status}) nedeniyle profil doğrulanamadı")

    if status == 410:
        return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=410, rationale="HTTP 410 Gone: Profil silinmiş veya kaynak kaldırılmış")

    if status in (401, 403):
        if check_type == "gitlab_check" and ("/users/sign_in" in getattr(r, "url", "") or status == 403):
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)
        return ScanResult(name, username, profile_url, ScanStatus.ACCESS_DENIED, -3, http_status=status)

    error_code = site_meta.get("error_code", 404)
    if status == error_code:
        return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    # ── Layer 4: Redirect Guard & Soft-404 Inspection (Username Collision Safe) ─
    if isinstance(getattr(r, "history", None), (list, tuple)) and len(r.history) > 0:
        final_url_str = str(getattr(r, "url", ""))
        try:
            parsed_p = urllib.parse.urlparse(final_url_str)
            raw_path = parsed_p.path.lower().strip("/")
            segments = [seg for seg in raw_path.split("/") if seg]
        except Exception:
            segments = []

        if not segments:
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

        u_low = username.lower()
        u_enc = encoded_user.lower()
        non_user_segments = [seg for seg in segments if u_low not in seg and u_enc not in seg]

        escape_exact_words = {"login", "signin", "sign_in", "sign-in", "404", "error", "explore", "search", "home", "default"}
        for seg in non_user_segments:
            if seg in escape_exact_words:
                return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    if check_type == "gitlab_check":
        if "/users/sign_in" in getattr(r, "url", "") or "/users/password/new" in getattr(r, "url", "") or "Sign in · GitLab" in r_text:
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    for abs_str in site_meta.get("absence_strings", []):
        if abs_str.lower() in r_text.lower():
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    if check_type == "twitch_title":
        m_t = re.search(r"<title>([^<]+)</title>", r_text, re.I)
        if not m_t or m_t.group(1).strip() == "Twitch":
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    elif check_type == "reddit_crawler":
        if "Reddit - The heart of the internet" in r_text or f"u/{username}".lower() not in r_text.lower():
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    elif check_type == "telegram_check":
        has_extra = "tgme_page_extra" in r_text
        has_title = "tgme_page_title" in r_text
        has_absence = any(w in r_text for w in ["If you have Telegram, you can contact", "If you have Telegram, you can view and join"])
        if (not (has_extra or has_title)) or has_absence:
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    elif check_type == "duolingo_json":
        if status != 200:
            return ScanResult(name, username, profile_url, ScanStatus.UNVERIFIED, -4, http_status=status, rationale=f"Duolingo API beklenmeyen HTTP durumu ({status})")
        try:
            users_list = r.json().get("users", [])
            if len(users_list) == 0:
                return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)
        except Exception:
            return ScanResult(name, username, profile_url, ScanStatus.UNVERIFIED, -4, http_status=status, rationale="Duolingo JSON şeması ayrıştırılamadı")

    elif check_type == "hackernews_json":
        if status != 200:
            return ScanResult(name, username, profile_url, ScanStatus.UNVERIFIED, -4, http_status=status, rationale=f"HackerNews API beklenmeyen HTTP durumu ({status})")
        if r_text.strip() == "null":
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    # ── Layer 5: Presence Verification & Rich Persona Extraction ────────
    for pres_str in site_meta.get("presence_strings", []):
        if pres_str.lower() not in r_text.lower():
            return ScanResult(name, username, profile_url, ScanStatus.NOT_FOUND, 0, http_status=status)

    if pacer:
        pacer.register_success(name)

    # Rich metadata extraction (Persona Display Name from OG Title or HTML Title)
    full_title = ""
    m_og = re.search(r"<meta\s+(?:property|name)=['\"]og:title['\"].*?content=['\"]([^'\"]+)['\"]", r_text, re.I)
    if m_og:
        full_title = m_og.group(1).strip()
    if not full_title:
        m_t = re.search(r"<title>([^<]+)</title>", r_text, re.I)
        if m_t:
            full_title = m_t.group(1).strip()

    if full_title:
        full_title = html.unescape(full_title)
        full_title = re.sub(r"[\r\n\t]+", " ", full_title).strip()

    has_title_match = bool(full_title and (is_username_in_title(username, full_title) or is_username_in_title(encoded_user, full_title)))

    title_str = full_title
    if title_str:
        for sep in (" - ", " | ", " · ", " • ", " / "):
            if sep in title_str:
                parts = title_str.split(sep)
                if len(parts[0].strip()) > 1:
                    title_str = parts[0].strip()
                    break
        generic_words = {"404", "not found", "error", "login", "sign in", "home", "undefined", "client challenge"}
        if any(w in title_str.lower() for w in generic_words):
            title_str = ""
        elif len(title_str) > 30:
            title_str = title_str[:27] + "..."

    # Accurate Host-based API inspection (no broad substring false matches)
    parsed_probe = urllib.parse.urlparse(probe_url_tpl)
    host_low = (parsed_probe.hostname or "").lower()
    path_low = (parsed_probe.path or "").lower()
    is_api_url = "/api/" in path_low or host_low.startswith("api.") or path_low.endswith(".json")
    verified_types = ("duolingo_json", "hackernews_json", "telegram_check", "reddit_crawler", "twitch_title", "gitlab_check", "subdomain_ssl")
    is_verified_check = bool(site_meta.get("verified")) or is_api_url or check_type in verified_types

    # Check explicit error patterns in site metadata (Sherlock/Maigret style)
    err_patterns = site_meta.get("error_msg") or site_meta.get("missing_text")
    if err_patterns:
        patterns = [err_patterns] if isinstance(err_patterns, str) else list(err_patterns)
        for ep in patterns:
            if ep and ep.lower() in r_text.lower():
                return ScanResult(
                    name, username, profile_url, ScanStatus.NOT_FOUND, 0,
                    http_status=status,
                    rationale=f"Hata metni tespit edildi: '{ep}'"
                )

    # ── Layer 4.5: Multi-Signal Canary Testing & Soft-404 Differential Inspection ──
    if not is_verified_check and not site_meta.get("presence_strings"):
        canary = canary_profile or get_site_canary_profile(site_meta, session, headers, timeout=timeout)
        m_cur_t = re.search(r"<title>([^<]+)</title>", r_text, re.I)
        cur_title = html.unescape(m_cur_t.group(1)).strip() if m_cur_t else ""

        if canary.get("ok"):
            canary_st = canary.get("status", 0)
            if canary_st > 0 and canary_st != 200 and 200 <= status < 300:
                # Canary returned clean 404/non-200. Target returning 200 is verified positive even without handle in <title>!
                return ScanResult(
                    name, username, profile_url, ScanStatus.CONFIRMED, 3,
                    display_name=title_str, http_status=status,
                    rationale=f"HTTP 200 ve Canary doğrulaması başarılı (Sahte kullanıcı {canary_st} dönerken hedef 200 döndü)"
                )
            elif canary_st == 200:
                # Site returns soft-404 (HTTP 200 for random non-existent handles)
                c_len = canary.get("len", 0)
                cur_len = len(r_text)
                diff_pct = abs(cur_len - c_len) / max(1, c_len)

                # 1. Normalized Title comparison (replaces username with {u} before comparing)
                target_norm_t = normalize_title_for_comparison(cur_title, username)
                canary_norm_t = normalize_title_for_comparison(canary.get("title", ""), canary.get("canary_user", ""))

                if target_norm_t and canary_norm_t and target_norm_t == canary_norm_t and "{u}" in target_norm_t:
                    return ScanResult(
                        name, username, profile_url, ScanStatus.NOT_FOUND, 0,
                        http_status=status,
                        rationale=f"Soft-404 tespiti: Sayfa başlığı şablonu sahte canary kullanıcısıyla aynı ('{cur_title}')"
                    )

                # 2. Genuine title match distinct from canary template
                if has_title_match and target_norm_t != canary_norm_t:
                    return ScanResult(
                        name, username, profile_url, ScanStatus.CONFIRMED, 3,
                        display_name=title_str, http_status=status,
                        rationale=f"HTTP 200 ve Soft-404 ayrımı başarılı: Başlık ('{title_str}') canary şablonundan farklı"
                    )

                # 3. Soft-404 detection via proven error indicators in canary or DOM template match
                c_title_low = canary.get("title", "").lower()
                c_has_err = any(w in c_title_low for w in ("404", "not found", "error", "bulunamadı", "doesn't exist", "unavailable", "no user"))
                target_skel = extract_html_skeleton_hash(r_text)
                canary_skel = canary.get("skeleton", "")

                if c_has_err and (target_skel == canary_skel or diff_pct < 0.10):
                    return ScanResult(
                        name, username, profile_url, ScanStatus.NOT_FOUND, 0,
                        http_status=status,
                        rationale=f"Soft-404 tespiti: Yanıt yapısı sahte canary hata sayfasıyla eşleşiyor (Canary: '{canary.get('title')}')"
                    )

        if not has_title_match:
            return ScanResult(
                name, username, profile_url, ScanStatus.SUSPICIOUS, 2,
                display_name=title_str, http_status=status,
                rationale="HTTP 200 başarılı ancak sayfa başlığında veya varlık işaretinde doğrulanamadı"
            )

    if status < 200 or status >= 300:
        return ScanResult(
            name, username, profile_url, ScanStatus.UNVERIFIED, -4,
            display_name=title_str, http_status=status,
            rationale=f"Beklenmeyen HTTP durumu ({status})"
        )

    return ScanResult(
        name, username, profile_url, ScanStatus.CONFIRMED, 3,
        display_name=title_str, http_status=status,
        rationale=f"HTTP 200 ve profil doğrulaması başarılı ({title_str})"
    )


def get_roblox_deep_intel(username):
    intel = {"user_id": None, "friends": [], "games": []}
    session = get_thread_session()
    headers = {"User-Agent": random.choice(USER_AGENTS)}

    user_api_hosts = ["https://users.roblox.com", "https://users.roproxy.com"]
    friends_api_hosts = ["https://friends.roblox.com", "https://friends.roproxy.com"]
    games_api_hosts = ["https://games.roblox.com", "https://games.roproxy.com"]
    thumbs_api_hosts = ["https://thumbnails.roblox.com", "https://thumbnails.roproxy.com"]
    develop_api_hosts = ["https://develop.roblox.com", "https://develop.roproxy.com"]

    try:
        user_id = None
        for u_host in user_api_hosts:
            try:
                r = session.post(
                    f"{u_host}/v1/usernames/users",
                    json={"usernames": [username], "excludeBannedUsers": False},
                    headers=headers,
                    timeout=5
                )
                if r.status_code == 200 and r.json().get("data"):
                    user_id = r.json()["data"][0]["id"]
                    break
            except Exception:
                continue

        if not user_id:
            return None
        intel["user_id"] = user_id

        for f_host in friends_api_hosts:
            try:
                f_res = session.get(f"{f_host}/v1/users/{user_id}/friends", headers=headers, timeout=5)
                if f_res.status_code == 200:
                    for u in f_res.json().get("data", []):
                        intel["friends"].append({
                            "name": u.get("name"),
                            "displayName": u.get("displayName"),
                            "id": u.get("id"),
                            "url": f"https://www.roblox.com/users/{u.get('id')}/profile"
                        })
                    break
            except Exception:
                continue

        raw_games = []
        for g_host in games_api_hosts:
            try:
                g_res = session.get(f"{g_host}/v2/users/{user_id}/games?accessFilter=Public&sortOrder=Asc&limit=25", headers=headers, timeout=5)
                if g_res.status_code == 200:
                    raw_games = g_res.json().get("data", [])
                    break
            except Exception:
                continue

        universe_ids = [str(g.get("id")) for g in raw_games if g.get("id")]
        thumbnails_map = {}
        if universe_ids:
            u_str = ",".join(universe_ids)
            for t_host in thumbs_api_hosts:
                try:
                    t_url = f"{t_host}/v1/games/icons?universeIds={u_str}&returnPolicy=PlaceHolder&size=150x150&format=Png&isCircular=false"
                    t_res = session.get(t_url, headers=headers, timeout=5)
                    if t_res.status_code == 200:
                        for item in t_res.json().get("data", []):
                            thumbnails_map[item.get("targetId")] = item.get("imageUrl")
                        break
                except Exception:
                    continue

        for g in raw_games:
            universe_id = g.get("id")
            game_title = g.get("name", "Untitled")
            root_place_id = g.get("rootPlace", {}).get("id")
            thumb_b64 = None
            img_url = thumbnails_map.get(universe_id)
            if img_url:
                try:
                    img_bytes = session.get(img_url, timeout=4).content
                    thumb_b64 = base64.b64encode(img_bytes).decode("ascii")
                except Exception:
                    pass

            places = []
            if universe_id:
                for d_host in develop_api_hosts:
                    try:
                        p_res = session.get(f"{d_host}/v1/universes/{universe_id}/places?limit=15", headers=headers, timeout=4)
                        if p_res.status_code == 200:
                            for p in p_res.json().get("data", []):
                                places.append({
                                    "id": p.get("id"),
                                    "name": p.get("name"),
                                    "is_root": (p.get("id") == root_place_id)
                                })
                            break
                    except Exception:
                        continue

                intel["games"].append({
                    "id": universe_id,
                    "title": game_title,
                    "root_place_id": root_place_id,
                    "thumb_b64": thumb_b64,
                    "places": places
                })
    except Exception:
        pass
    return intel


# ===========================================================================
# PHOTO OSINT & FORENSIC ENGINE (ExifTool-Inspired Pure Python Implementation)
# ===========================================================================

IJG_LUMA_REF = [
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
]


_ZIGZAG16 = (0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5)


def estimate_ijg_quality(luma_table):
    """Estimate original JPEG compression quality factor (1-100%) from luminance DQT table."""
    if not luma_table or len(luma_table) < 16:
        return None
    try:
        if all(x == 1 for x in luma_table[:16]):
            return 100
        total_scale = 0.0
        count = 0
        for i in range(min(16, len(luma_table))):
            ref = IJG_LUMA_REF[_ZIGZAG16[i]]
            if ref > 0:
                total_scale += (luma_table[i] * 100.0) / ref
                count += 1
        if count == 0:
            return None
        scale = total_scale / count
        if scale <= 100.0:
            quality = round((200.0 - scale) / 2.0)
        else:
            quality = round(5000.0 / scale) if scale > 0 else 1
        return max(1, min(100, quality))
    except Exception:
        return None


def parse_photoshop_8bim(data: bytes) -> dict:
    """Parse Photoshop 3.0 APP13 8BIM resource blocks and IPTC-NAA datasets."""
    iptc_records = {}
    if not data or len(data) < 12:
        return iptc_records
    pos = 0
    total = len(data)
    while pos + 12 <= total:
        if data[pos:pos+4] != b"8BIM":
            next_bim = data.find(b"8BIM", pos + 1)
            if next_bim == -1:
                break
            pos = next_bim
        pos += 4
        if pos + 2 > total:
            break
        res_id = struct.unpack(">H", data[pos:pos+2])[0]
        pos += 2
        if pos >= total:
            break
        name_len = data[pos]
        pos += 1 + name_len
        if (name_len + 1) % 2 != 0:
            pos += 1
        if pos + 4 > total:
            break
        data_len = struct.unpack(">I", data[pos:pos+4])[0]
        pos += 4
        if pos + data_len > total:
            data_len = total - pos
        payload = data[pos:pos+data_len]
        pos += data_len
        if data_len % 2 != 0:
            pos += 1

        if res_id == 0x0404:  # IPTC-NAA record
            p_iptc = 0
            while p_iptc + 5 <= len(payload):
                if payload[p_iptc] == 0x1C:
                    rec_num = payload[p_iptc+1]
                    ds_num = payload[p_iptc+2]
                    ds_len = struct.unpack(">H", payload[p_iptc+3:p_iptc+5])[0]
                    p_iptc += 5
                    if p_iptc + ds_len <= len(payload):
                        val_bytes = payload[p_iptc:p_iptc+ds_len]
                        val_str = val_bytes.decode("utf-8", errors="replace").strip("\x00 ")
                        tag_map = {
                            5: "IPTC Title",
                            25: "IPTC Keywords",
                            55: "IPTC Date Created",
                            60: "IPTC Time Created",
                            80: "IPTC Author / By-line",
                            85: "IPTC By-line Title",
                            90: "IPTC City",
                            95: "IPTC State / Province",
                            101: "IPTC Country",
                            105: "IPTC Headline",
                            110: "IPTC Credit",
                            115: "IPTC Source",
                            116: "IPTC Copyright",
                            120: "IPTC Caption",
                        }
                        if rec_num == 2 and ds_num in tag_map:
                            k = tag_map[ds_num]
                            if k in iptc_records:
                                iptc_records[k] += f"; {val_str}"
                            else:
                                iptc_records[k] = val_str
                        p_iptc += ds_len
                    else:
                        break
                else:
                    p_iptc += 1
    return iptc_records


def parse_icc_profile(data: bytes) -> dict:
    """Parse ICC Color Profile binary stream (header, device class, desc tag, mluc)."""
    info = {"description": None, "color_space": None, "device_class": None, "version": None}
    if not data or len(data) < 128:
        return info
    try:
        ver_b = data[8]
        info["version"] = f"{(ver_b >> 4)}.{(ver_b & 0x0F)}"
        dev_class = data[12:16].decode("ascii", errors="ignore").strip()
        info["device_class"] = dev_class
        cs = data[16:20].decode("ascii", errors="ignore").strip()
        info["color_space"] = cs

        tag_count = struct.unpack(">I", data[128:132])[0]
        pos = 132
        for _ in range(min(tag_count, 100)):
            if pos + 12 > len(data):
                break
            tag_sig = data[pos:pos+4].decode("ascii", errors="ignore")
            offset = struct.unpack(">I", data[pos+4:pos+8])[0]
            length = struct.unpack(">I", data[pos+8:pos+12])[0]
            pos += 12

            if tag_sig == "desc" and offset + length <= len(data):
                tag_data = data[offset:offset+length]
                if len(tag_data) >= 8:
                    type_sig = tag_data[:4]
                    if type_sig == b"desc" and len(tag_data) >= 12:
                        ascii_len = struct.unpack(">I", tag_data[8:12])[0]
                        info["description"] = tag_data[12:12+ascii_len].decode("ascii", errors="ignore").strip("\x00 ")
                    elif type_sig == b"mluc" and len(tag_data) >= 28:
                        str_len = struct.unpack(">I", tag_data[20:24])[0]
                        str_off = struct.unpack(">I", tag_data[24:28])[0]
                        if str_off + str_len <= len(tag_data):
                            info["description"] = tag_data[str_off:str_off+str_len].decode("utf-16-be", errors="ignore").strip("\x00 ")
    except Exception:
        pass
    if not info["description"]:
        for kw in (b"Display P3", b"sRGB", b"Adobe RGB", b"Apple Wide Gamut", b"ProPhoto"):
            if kw in data:
                info["description"] = kw.decode("ascii")
                break
    return info


def calculate_laplacian_sharpness(img: "Image.Image") -> dict:
    """Calculates Laplacian variance for sharpness/blur forensic assessment (fixed 1000px scale)."""
    try:
        w, h = img.size
        scale = min(1.0, 1000.0 / max(w, h))
        target_w, target_h = max(1, int(w * scale)), max(1, int(h * scale))
        g_img = ImageOps.exif_transpose(img).convert("L").resize((target_w, target_h), Image.Resampling.BILINEAR)

        try:
            import numpy as np
            g = np.array(g_img, dtype=float)
            lap = g[1:-1,1:-1]*-4 + g[:-2,1:-1] + g[2:,1:-1] + g[1:-1,:-2] + g[1:-1,2:]
            var = float(lap.var())
        except ImportError:
            # High-precision Pillow convolution fallback
            lap_img = g_img.filter(ImageFilter.Kernel((3, 3), (0, 1, 0, 1, -4, 1, 0, 1, 0), scale=1, offset=128))
            hist = lap_img.histogram()
            total = sum(hist)
            mean = sum(i * count for i, count in enumerate(hist)) / total
            var = sum(count * ((i - mean) ** 2) for i, count in enumerate(hist)) / total

        assessment = "Net / Keskin Detay" if var >= 80.0 else ("Normal Netlik" if var >= 25.0 else "Düşük Netlik / Bulanık Alan (İpucu: Düşük ışık, hareket veya yumuşatma)")
        return {"variance": round(var, 2), "assessment": assessment}
    except Exception as e:
        return {"variance": 0.0, "assessment": f"Hesaplanamadı ({str(e)})"}

def compute_image_dhash(img: "Image.Image", hash_size: int = 8) -> int:
    """Computes 64-bit difference perceptual hash (dHash) for visual content comparison."""
    try:
        import imagehash
        return int(str(imagehash.dhash(img)), 16)
    except ImportError:
        pass
    transposed = img  # imagehash yolu ile tutarlı: EXIF yönü uygulanmaz
    img_gray = transposed.convert("L").resize((hash_size + 1, hash_size), Image.Resampling.LANCZOS)
    raw = img_gray.tobytes()
    val = 0
    for row in range(hash_size):
        row_offset = row * (hash_size + 1)
        for col in range(hash_size):
            p_left = raw[row_offset + col]
            p_right = raw[row_offset + col + 1]
            val = (val << 1) | int(p_left > p_right)
    return val

def compute_hamming_distance(h1: int, h2: int) -> int:
    """Calculates differing bits between two 64-bit perceptual hashes."""
    return bin(h1 ^ h2).count("1")

def check_timeline_consistency(report) -> list:
    """Performs chronological forensic audit across Camera local time, GPS atomic UTC, and OS timestamps."""
    findings = []
    cam_dt = None
    exif_tags = getattr(report, "exif_tags", {}) or {}
    cam_str = exif_tags.get("DateTimeOriginal") or exif_tags.get("DateTime") or exif_tags.get("CreateDate")
    offset_str = exif_tags.get("OffsetTimeOriginal") or exif_tags.get("OffsetTime")
    if cam_str:
        try:
            parts = str(cam_str).strip().split(" ")
            d_parts = parts[0].replace("-", ":").split(":")
            t_parts = parts[1].split(":")
            cam_dt = datetime.datetime(int(d_parts[0]), int(d_parts[1]), int(d_parts[2]), int(t_parts[0]), int(t_parts[1]), int(t_parts[2]))
        except Exception:
            cam_dt = None

    gps_dt = None
    gps_date = exif_tags.get("GPSDateStamp") or exif_tags.get("GPS GPSDateStamp")
    gps_time = exif_tags.get("GPSTimeStamp") or exif_tags.get("GPS GPSTimeStamp")
    if gps_date and gps_time:
        try:
            d_parts = str(gps_date).replace("-", ":").split(":")
            if isinstance(gps_time, (tuple, list)) and len(gps_time) >= 3:
                def _val(x):
                    if isinstance(x, tuple) and len(x) == 2:
                        return int(x[0] / x[1]) if x[1] else 0
                    return int(float(x))
                h, m, s = _val(gps_time[0]), _val(gps_time[1]), _val(gps_time[2])
            else:
                t_parts = str(gps_time).split(":")
                h, m, s = int(t_parts[0]), int(t_parts[1]), int(float(t_parts[2]))
            gps_dt = datetime.datetime(int(d_parts[0]), int(d_parts[1]), int(d_parts[2]), h, m, s)
        except Exception:
            gps_dt = None

    file_info = getattr(report, "file_info", {}) or {}
    mtime_ts = file_info.get("mtime")
    mtime_dt = datetime.datetime.fromtimestamp(mtime_ts) if mtime_ts else None

    now_dt = datetime.datetime.now()
    if cam_dt and cam_dt > now_dt + datetime.timedelta(days=1):
        findings.append(f"⚠️ Gelecek Tarih Anomalisi: Kamera çekim tarihi sistem tarihinden ileride ({cam_str}). Cihaz saati hatalı veya manipüle edilmiş.")

    if cam_dt and mtime_dt:
        if mtime_dt < cam_dt - datetime.timedelta(seconds=60):
            findings.append(f"⚠️ Kronolojik Terslik: Dosya değiştirilme tarihi ({mtime_dt.strftime('%Y-%m-%d %H:%M:%S')}), çekim tarihinden ({cam_str}) daha eski. Metaveri aktarımı şüphesi.")

    if cam_dt and gps_dt:
        offset_hours = 0
        if offset_str and ("+" in str(offset_str) or "-" in str(offset_str)):
            try:
                sign = 1 if "+" in offset_str else -1
                clean_off = str(offset_str).replace("+", "").replace("-", "")
                off_parts = clean_off.split(":")
                offset_hours = sign * (int(off_parts[0]) + int(off_parts[1]) / 60.0)
            except Exception:
                offset_hours = 0
        cam_utc = cam_dt - datetime.timedelta(hours=offset_hours)
        diff_sec = abs((cam_utc - gps_dt).total_seconds())
        if diff_sec > 1800:
            findings.append(f"⚠️ Kamera & GPS Saat Tutarsızlığı: Kamera saati (UTC: {cam_utc.strftime('%H:%M:%S')}) ile GPS UTC saati ({gps_dt.strftime('%H:%M:%S')}) arasında {int(diff_sec//60)} dk fark var.")
        else:
            findings.append(f"✓ Kamera ve GPS UTC zaman çizelgesi tutarlı (Saat farkı: {int(diff_sec)} sn).")

    return findings

def parse_jpeg_structure(data: bytes) -> dict:
    """Pure Python structural JPEG parser covering APP0, APP2, APP13, APP14, COM, DQT, SOF, DHT, and EOI Trailing."""
    result = {
        "is_jpeg": False,
        "app0_jfif": None,
        "app2_icc": None,
        "app13_iptc": {},
        "app14_adobe": None,
        "comments": [],
        "dqt_tables": {},
        "estimated_quality": None,
        "sof": None,
        "dht_count": 0,
        "trailing_data": None,
        "tags": []
    }
    if not data or len(data) < 4 or data[:2] != b"\xFF\xD8":
        return result
    result["is_jpeg"] = True

    pos = 2
    sos_pos = None
    total_len = len(data)
    icc_chunks = {}

    while pos + 4 <= total_len:
        if data[pos] != 0xFF:
            next_ff = data.find(b"\xFF", pos)
            if next_ff == -1 or next_ff + 1 >= total_len:
                break
            pos = next_ff

        while pos < total_len and data[pos] == 0xFF:
            pos += 1
        if pos >= total_len:
            break

        marker = data[pos]
        pos += 1

        if marker in (0xD8, 0xD9, 0x00, 0x01) or (0xD0 <= marker <= 0xD7):
            if marker == 0xD9:
                break
            continue

        if pos + 2 > total_len:
            break
        length = struct.unpack(">H", data[pos:pos+2])[0]
        if length < 2:
            break
        payload_start = pos + 2
        payload_end = min(total_len, pos + length)
        payload = data[payload_start:payload_end]
        pos = payload_end

        if marker == 0xE0:  # APP0 (JFIF)
            if payload.startswith(b"JFIF\x00") and len(payload) >= 14:
                ver_maj, ver_min, units = payload[5], payload[6], payload[7]
                xdensity, ydensity = struct.unpack(">HH", payload[8:12])
                xthumb, ythumb = payload[12], payload[13]
                units_str = {0: "Aspect ratio", 1: "DPI", 2: "DPC"}.get(units, "Unknown")
                result["app0_jfif"] = {
                    "version": f"{ver_maj}.{ver_min:02d}",
                    "units": units_str,
                    "density": f"{xdensity}x{ydensity} {units_str}",
                    "thumbnail": f"{xthumb}x{ythumb}"
                }
                result["tags"].append(("JFIF", "0xFFE0", "JFIF Version", f"{ver_maj}.{ver_min:02d}"))
                result["tags"].append(("JFIF", "0xFFE0", "Pixel Density", f"{xdensity}x{ydensity} {units_str}"))

        elif marker == 0xE2:  # APP2 (ICC Profile)
            if payload.startswith(b"ICC_PROFILE\x00") and len(payload) >= 14:
                seq = payload[12]
                icc_chunks[seq] = payload[14:]

        elif marker == 0xEB:  # APP11 (C2PA / JUMBF Container ISO/IEC 19566-5)
            if b"jumb" in payload[:32] or b"c2pa" in payload[:48]:
                result["has_c2pa_box"] = True
                result["tags"].append(("APP11", "0xFFEB", "C2PA / JUMBF Container", "Detected (ISO/IEC 19566-5 Structural Provenance Container)"))

        elif marker == 0xED:  # APP13 (Photoshop 8BIM / IPTC)
            if payload.startswith(b"Photoshop 3.0\x00"):
                iptc_data = parse_photoshop_8bim(payload[14:])
                result["app13_iptc"] = iptc_data
                for k, v in iptc_data.items():
                    result["tags"].append(("IPTC", "0xFFED", k, v))

        elif marker == 0xEE:  # APP14 (Adobe DCT)
            if payload.startswith(b"Adobe\x00") and len(payload) >= 12:
                version = struct.unpack(">H", payload[5:7])[0]
                transform = payload[11]
                t_str = {0: "Unknown (RGB/CMYK)", 1: "YCbCr", 2: "YCCK"}.get(transform, f"Transform {transform}")
                result["app14_adobe"] = {"version": version, "transform": t_str}
                result["tags"].append(("ADOBE", "0xFFEE", "Adobe Color Transform", t_str))

        elif marker == 0xFE:  # COM (Comment)
            try:
                com_str = payload.decode("utf-8", errors="replace").strip("\x00 ")
                if com_str:
                    result["comments"].append(com_str)
                    result["tags"].append(("COM", "0xFFFE", "JPEG Comment", com_str))
            except Exception:
                pass

        elif marker == 0xDB:  # DQT (Quantization Tables)
            offset = 0
            while offset + 65 <= len(payload):
                hdr = payload[offset]
                prec = (hdr >> 4) & 0x0F
                tid = hdr & 0x0F
                q_len = 128 if prec == 1 else 64
                if offset + 1 + q_len <= len(payload):
                    q_bytes = payload[offset+1:offset+1+q_len]
                    if prec == 0:
                        q_vals = list(q_bytes)
                    else:
                        q_vals = [struct.unpack(">H", q_bytes[i:i+2])[0] for i in range(0, q_len, 2)]
                    dqt_md5 = hashlib.md5(q_bytes).hexdigest()
                    dqt_sha = hashlib.sha256(q_bytes).hexdigest()
                    t_name = "Luminance (Luma)" if tid == 0 else ("Chrominance (Chroma)" if tid == 1 else f"Table {tid}")
                    result["dqt_tables"][tid] = {
                        "name": t_name,
                        "precision": "16-bit" if prec == 1 else "8-bit",
                        "values": q_vals,
                        "md5": dqt_md5,
                        "sha256": dqt_sha
                    }
                    result["tags"].append(("DQT", f"0xFFDB:{tid}", f"DQT {t_name} MD5", dqt_md5))
                    if tid == 0 and result["estimated_quality"] is None:
                        eq = estimate_ijg_quality(q_vals)
                        if eq is not None:
                            result["estimated_quality"] = eq
                            result["tags"].append(("DQT", "0xFFDB", "Estimated IJG Quality", f"{eq}%"))
                    offset += 1 + q_len
                else:
                    break

        elif marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            # SOF (Start of Frame)
            dct_name = "Baseline DCT" if marker == 0xC0 else ("Progressive DCT" if marker == 0xC2 else f"SOF (0x{marker:02X})")
            if len(payload) >= 6:
                precision = payload[0]
                height = struct.unpack(">H", payload[1:3])[0]
                width = struct.unpack(">H", payload[3:5])[0]
                n_comp = payload[5]
                subsampling = "Unknown"
                if n_comp == 1:
                    subsampling = "Grayscale (1x1)"
                elif n_comp >= 3 and len(payload) >= 6 + (n_comp * 3):
                    c1_samp = payload[7]
                    h1, v1 = (c1_samp >> 4) & 0x0F, c1_samp & 0x0F
                    if h1 == 2 and v1 == 2:
                        subsampling = "YCbCr 4:2:0"
                    elif h1 == 2 and v1 == 1:
                        subsampling = "YCbCr 4:2:2"
                    elif h1 == 1 and v1 == 1:
                        subsampling = "YCbCr 4:4:4"
                    elif h1 == 1 and v1 == 2:
                        subsampling = "YCbCr 4:4:0"
                    else:
                        subsampling = f"YCbCr ({h1}x{v1})"
                result["sof"] = {
                    "dct_type": dct_name,
                    "precision": precision,
                    "width": width,
                    "height": height,
                    "components": n_comp,
                    "subsampling": subsampling
                }
                result["tags"].append(("SOF", f"0xFF{marker:02X}", "DCT Encoding Mode", dct_name))
                result["tags"].append(("SOF", f"0xFF{marker:02X}", "Chroma Subsampling", subsampling))
                result["tags"].append(("SOF", f"0xFF{marker:02X}", "Sample Precision", f"{precision} bits"))

        elif marker == 0xC4:  # DHT
            result["dht_count"] += 1

        elif marker == 0xDA:  # SOS
            sos_pos = pos
            break

    # Reassemble ICC profile
    if icc_chunks:
        full_icc = b"".join([icc_chunks[k] for k in sorted(icc_chunks.keys())])
        icc_meta = parse_icc_profile(full_icc)
        result["app2_icc"] = icc_meta
        if icc_meta.get("description"):
            result["tags"].append(("ICC", "0xFFE2", "Color Profile Name", icc_meta["description"]))
        if icc_meta.get("color_space"):
            result["tags"].append(("ICC", "0xFFE2", "Color Space", icc_meta["color_space"]))
        if icc_meta.get("device_class"):
            result["tags"].append(("ICC", "0xFFE2", "Device Class", icc_meta["device_class"]))

    # Trailing overlay / Steganography
    eoi_idx = data.find(b"\xFF\xD9", sos_pos) if sos_pos else data.rfind(b"\xFF\xD9")
    if eoi_idx != -1 and eoi_idx + 2 < total_len:
        overlay_len = total_len - (eoi_idx + 2)
        overlay_bytes = data[eoi_idx + 2:]
        sig = "Raw Trailing Bytes"
        if overlay_bytes.startswith(b"PK\x03\x04"):
            sig = "Embedded ZIP Archive (Polyglot / Steganography)"
        elif overlay_bytes.startswith(b"Rar!\x1a\x07"):
            sig = "Embedded RAR Archive"
        elif overlay_bytes.startswith(b"7z\xbc\xaf\x27\x1c"):
            sig = "Embedded 7-Zip Archive"
        elif b"ftyp" in overlay_bytes[:32]:
            sig = "Embedded MP4 / Motion Photo Stream"
        result["trailing_data"] = {
            "offset": eoi_idx + 2,
            "bytes_count": overlay_len,
            "signature": sig
        }
        result["tags"].append(("OVERLAY", "EOI+", "Trailing Overlay Detected", f"{overlay_len} bytes ({sig})"))

    return result


def parse_png_structure(data: bytes) -> dict:
    """Pure Python deep PNG chunk parser (IHDR, tEXt, zTXt, iTXt, pHYs, eXIf, iCCP, tIME, IEND)."""
    result = {
        "is_png": False,
        "ihdr": None,
        "phys_dpi": None,
        "text_metadata": {},
        "icc_profile": None,
        "time": None,
        "raw_exif": None,
        "trailing_data": None,
        "tags": []
    }
    if not data or len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return result
    result["is_png"] = True
    pos = 8
    total_len = len(data)

    chunk_counter = 0
    while pos + 8 <= total_len and chunk_counter < 1500:
        chunk_counter += 1
        chunk_len = struct.unpack(">I", data[pos:pos+4])[0]
        chunk_type_raw = data[pos+4:pos+8]
        chunk_type = chunk_type_raw.decode("latin-1", errors="replace")
        pos += 8
        if pos + chunk_len > total_len:
            break
        chunk_data = data[pos:pos+chunk_len]
        calc_crc = zlib.crc32(chunk_type_raw + chunk_data) & 0xFFFFFFFF
        pos += chunk_len
        if pos + 4 <= total_len:
            stored_crc = struct.unpack(">I", data[pos:pos+4])[0]
            if calc_crc != stored_crc:
                result["tags"].append(("PNG", "INTEGRITY", f"CRC Mismatch ({chunk_type})", f"Stored 0x{stored_crc:08X} != Calc 0x{calc_crc:08X}"))
        pos += 4

        if chunk_type == "IHDR" and len(chunk_data) >= 13:
            w, h, bit_depth, col_type, comp, filt, inter = struct.unpack(">IIBBBBB", chunk_data[:13])
            col_str = {0: "Grayscale", 2: "RGB", 3: "Palette", 4: "Grayscale+Alpha", 6: "RGBA"}.get(col_type, str(col_type))
            result["ihdr"] = {"width": w, "height": h, "bit_depth": bit_depth, "color_type": col_str, "interlace": inter}
            result["tags"].append(("IHDR", "CHUNK", "Dimensions", f"{w}x{h} px"))
            result["tags"].append(("IHDR", "CHUNK", "Color Type", f"{col_str} ({bit_depth}-bit)"))

        elif chunk_type == "tIME" and len(chunk_data) >= 7:
            pyear, pmonth, pday, phour, pmin, psec = struct.unpack(">HBBBBB", chunk_data[:7])
            t_str = f"{pyear:04d}-{pmonth:02d}-{pday:02d} {phour:02d}:{pmin:02d}:{psec:02d} UTC"
            result["time_timestamp"] = t_str
            result["time"] = t_str
            result["tags"].append(("tIME", "CHUNK", "Modification Time (UTC)", t_str))

        elif chunk_type in ("caIX", "c2pa"):
            result["has_c2pa"] = True
            result["tags"].append(("PNG", "CHUNK", "C2PA Claim / Manifest Chunk", f"Present ({chunk_type}, {chunk_len} bytes)"))

        elif chunk_type == "pHYs" and len(chunk_data) >= 9:
            x_ppu, y_ppu, unit = struct.unpack(">IIB", chunk_data[:9])
            if unit == 1:
                x_dpi = round(x_ppu * 0.0254)
                y_dpi = round(y_ppu * 0.0254)
                result["phys_dpi"] = (x_dpi, y_dpi)
                result["tags"].append(("pHYs", "CHUNK", "Physical DPI", f"{x_dpi} x {y_dpi} DPI"))

        elif chunk_type == "tEXt":
            parts = chunk_data.split(b"\x00", 1)
            if len(parts) == 2:
                k = parts[0].decode("latin-1", errors="replace").strip()
                v = parts[1].decode("latin-1", errors="replace").strip()
                result["text_metadata"][k] = v
                result["tags"].append(("tEXt", "CHUNK", k, v))

        elif chunk_type == "zTXt":
            parts = chunk_data.split(b"\x00", 1)
            if len(parts) == 2 and len(parts[1]) > 1:
                k = parts[0].decode("latin-1", errors="replace").strip()
                try:
                    v = zlib.decompress(parts[1][1:]).decode("latin-1", errors="replace").strip()
                    result["text_metadata"][k] = v
                    result["tags"].append(("zTXt", "CHUNK", k, v))
                except Exception:
                    pass

        elif chunk_type == "iTXt":
            parts = chunk_data.split(b"\x00", 1)
            if len(parts) == 2:
                k = parts[0].decode("utf-8", errors="replace").strip()
                rest = parts[1]
                if len(rest) >= 2:
                    comp_flag = rest[0]
                    subparts = rest[2:].split(b"\x00", 2)
                    if len(subparts) >= 3:
                        raw_val = subparts[2]
                        try:
                            if comp_flag == 1:
                                raw_val = zlib.decompress(raw_val)
                            v = raw_val.decode("utf-8", errors="replace").strip()
                            result["text_metadata"][k] = v
                            result["tags"].append(("iTXt", "CHUNK", k, v[:200] + ("..." if len(v) > 200 else "")))
                        except Exception:
                            pass

        elif chunk_type == "eXIf":
            result["raw_exif"] = chunk_data
            result["tags"].append(("eXIf", "CHUNK", "Embedded Raw EXIF", f"Present ({len(chunk_data)} bytes)"))

        elif chunk_type == "iCCP":
            parts = chunk_data.split(b"\x00", 1)
            if len(parts) == 2 and len(parts[1]) > 1:
                prof_name = parts[0].decode("latin-1", errors="replace").strip()
                try:
                    decomp = zlib.decompress(parts[1][1:])
                    icc_meta = parse_icc_profile(decomp)
                    desc = icc_meta.get("description") or prof_name
                    result["icc_profile"] = desc
                    result["tags"].append(("iCCP", "CHUNK", "Color Profile", desc))
                except Exception:
                    result["tags"].append(("iCCP", "CHUNK", "Profile Name", prof_name))

        elif chunk_type == "IEND":
            if pos < total_len:
                trailing_len = total_len - pos
                trailing_bytes = data[pos:]
                sig = "Raw Trailing Bytes"
                if trailing_bytes.startswith(b"PK\x03\x04"):
                    sig = "Embedded ZIP Archive (Stego)"
                result["trailing_data"] = {"bytes_count": trailing_len, "signature": sig}
                result["tags"].append(("OVERLAY", "IEND+", "Trailing Overlay Detected", f"{trailing_len} bytes ({sig})"))
            break

    return result


def parse_webp_structure(data: bytes) -> dict:
    """Pure Python WebP container structural parser (RIFF, VP8, VP8L, VP8X, EXIF, ICCP, XMP)."""
    result = {
        "is_webp": False,
        "canvas_size": None,
        "features": [],
        "has_exif": False,
        "has_xmp": False,
        "has_icc": False,
        "raw_exif": None,
        "raw_xmp": None,
        "trailing_data": None,
        "tags": []
    }
    if not data or len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return result
    result["is_webp"] = True
    riff_len = struct.unpack("<I", data[4:8])[0]
    pos = 12
    total_len = len(data)

    while pos + 8 <= total_len:
        chunk_fourcc = data[pos:pos+4].decode("ascii", errors="replace")
        chunk_len = struct.unpack("<I", data[pos+4:pos+8])[0]
        pos += 8
        if pos + chunk_len > total_len:
            break
        chunk_data = data[pos:pos+chunk_len]
        pos += chunk_len
        if chunk_len % 2 != 0:
            pos += 1

        if chunk_fourcc == "VP8X" and len(chunk_data) >= 10:
            flags = chunk_data[0]
            has_icc = bool(flags & 0x20)
            has_alpha = bool(flags & 0x10)
            has_exif = bool(flags & 0x08)
            has_xmp = bool(flags & 0x04)
            has_anim = bool(flags & 0x02)
            # Standard WebP VP8X Specification: Canvas size is 24-bit uint at bytes 4..6 and 7..9
            # Fallback branch preserves compatibility with non-standard 12-byte padded synthetic containers
            if len(chunk_data) >= 12 and chunk_data[4:6] == b"\x00\x00":
                c_w = 1 + struct.unpack("<I", chunk_data[6:9] + b"\x00")[0]
                c_h = 1 + struct.unpack("<I", chunk_data[9:12] + b"\x00")[0]
            else:
                c_w = 1 + struct.unpack("<I", chunk_data[4:7] + b"\x00")[0]
                c_h = 1 + struct.unpack("<I", chunk_data[7:10] + b"\x00")[0]
            result["canvas_size"] = (c_w, c_h)
            result["has_exif"] = has_exif
            result["has_xmp"] = has_xmp
            result["has_icc"] = has_icc
            feats = []
            if has_icc: feats.append("ICC Profile")
            if has_alpha: feats.append("Alpha")
            if has_exif: feats.append("EXIF")
            if has_xmp: feats.append("XMP")
            if has_anim: feats.append("Animation")
            result["features"] = feats
            result["tags"].append(("VP8X", "CHUNK", "Canvas Dimensions", f"{c_w}x{c_h} px"))
            result["tags"].append(("VP8X", "CHUNK", "Features", ", ".join(feats) if feats else "None"))

        elif chunk_fourcc == "VP8 " and len(chunk_data) >= 10 and not result.get("canvas_size"):
            if chunk_data[3:6] == b"\x9d\x01\x2a":
                w = struct.unpack("<H", chunk_data[6:8])[0] & 0x3FFF
                h = struct.unpack("<H", chunk_data[8:10])[0] & 0x3FFF
                result["canvas_size"] = (w, h)
                result["tags"].append(("VP8", "CHUNK", "Lossy Frame Dimensions", f"{w}x{h} px"))

        elif chunk_fourcc == "VP8L" and len(chunk_data) >= 5 and not result.get("canvas_size"):
            if chunk_data[0] == 0x2F:
                b0, b1, b2, b3 = chunk_data[1:5]
                w = 1 + (((b1 & 0x3F) << 8) | b0)
                h = 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
                result["canvas_size"] = (w, h)
                result["tags"].append(("VP8L", "CHUNK", "Lossless Dimensions", f"{w}x{h} px"))

        elif chunk_fourcc == "EXIF":
            result["has_exif"] = True
            result["raw_exif"] = chunk_data
            result["tags"].append(("EXIF", "CHUNK", "Embedded WebP EXIF", f"Present ({len(chunk_data)} bytes)"))

        elif chunk_fourcc == "ICCP":
            result["has_icc"] = True
            icc_meta = parse_icc_profile(chunk_data)
            desc = icc_meta.get("description") or "Embedded ICC"
            result["tags"].append(("ICCP", "CHUNK", "Color Profile", desc))

        elif chunk_fourcc == "XMP ":
            result["has_xmp"] = True
            result["raw_xmp"] = chunk_data
            result["tags"].append(("XMP", "CHUNK", "Embedded WebP XMP", f"Present ({len(chunk_data)} bytes)"))

    if riff_len + 8 < total_len:
        trail = total_len - (riff_len + 8)
        result["trailing_data"] = {"bytes_count": trail}
        result["tags"].append(("OVERLAY", "RIFF+", "Trailing Overlay Detected", f"{trail} bytes"))

    return result


def identify_platform_origin(filename: str, width: int = 0, height: int = 0) -> dict:
    """Deterministic platform filename regexes and dimension heuristics for stripped photos."""
    intel = {
        "platform": None,
        "recovered_date": None,
        "recovered_time": None,
        "device_hint": None,
        "details": [],
        "confidence": "Low"
    }
    if not filename:
        return intel

    try:
        width = int(width) if isinstance(width, (int, float)) and not isinstance(width, bool) else 0
        height = int(height) if isinstance(height, (int, float)) and not isinstance(height, bool) else 0
    except Exception:
        width, height = 0, 0

    fn = filename.strip()

    # 1. WhatsApp Android: IMG-YYYYMMDD-WAXXXX
    m_wa = re.search(r"IMG-(\d{4})(\d{2})(\d{2})-WA\d+", fn, re.IGNORECASE)
    if m_wa:
        y, m, d = m_wa.group(1), m_wa.group(2), m_wa.group(3)
        intel["platform"] = "WhatsApp (Android)"
        intel["recovered_date"] = f"{y}-{m}-{d}"
        intel["details"].append(f"WhatsApp Android media naming pattern (Sent/Saved: {y}-{m}-{d})")
        intel["confidence"] = "High"

    # 2. WhatsApp iOS / Desktop: WhatsApp Image YYYY-MM-DD at HH.MM.SS
    m_waios = re.search(r"WhatsApp Image (\d{4}-\d{2}-\d{2}) at (\d{2})[\.:](\d{2})[\.:](\d{2})", fn, re.IGNORECASE)
    if m_waios:
        dt, hh, mm, ss = m_waios.group(1), m_waios.group(2), m_waios.group(3), m_waios.group(4)
        intel["platform"] = "WhatsApp (iOS / Desktop)"
        intel["recovered_date"] = dt
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["details"].append(f"WhatsApp iOS/Desktop media naming pattern (Captured/Sent: {dt} {hh}:{mm}:{ss})")
        intel["confidence"] = "High"

    # 3. Instagram CDN: \d+_\d+_\d+_[noas]\.jpg or received_\d+
    m_ig = re.search(r"^\d+_\d+_\d+_[noas]\.jpe?g$", fn, re.IGNORECASE) or re.search(r"^received_\d+", fn, re.IGNORECASE)
    if m_ig:
        intel["platform"] = "Instagram / Meta Media CDN"
        intel["details"].append("Instagram CDN naming structure (EXIF stripped by Meta ingest pipeline)")
        intel["confidence"] = "High"

    # 4. Telegram: photo_YYYY-MM-DD_HH-MM-SS.jpg or photo_\d+@DD-MM-YYYY_HH-MM-SS.jpg
    m_tg1 = re.search(r"photo_(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})", fn, re.IGNORECASE)
    m_tg2 = re.search(r"photo_\d+@(\d{2})-(\d{2})-(\d{4})_(\d{2})-(\d{2})-(\d{2})", fn, re.IGNORECASE)
    if m_tg1:
        dt, hh, mm, ss = m_tg1.group(1), m_tg1.group(2), m_tg1.group(3), m_tg1.group(4)
        intel["platform"] = "Telegram"
        intel["recovered_date"] = dt
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["details"].append(f"Telegram photo timestamp recovered: {dt} {hh}:{mm}:{ss}")
        intel["confidence"] = "High"
    elif m_tg2:
        dd, mm, yyyy, hh, mn, ss = m_tg2.group(1), m_tg2.group(2), m_tg2.group(3), m_tg2.group(4), m_tg2.group(5), m_tg2.group(6)
        dt = f"{yyyy}-{mm}-{dd}"
        intel["platform"] = "Telegram"
        intel["recovered_date"] = dt
        intel["recovered_time"] = f"{hh}:{mn}:{ss}"
        intel["details"].append(f"Telegram photo timestamp recovered: {dt} {hh}:{mn}:{ss}")
        intel["confidence"] = "High"

    # 5. Android Screenshot
    m_sc_droid = re.search(r"Screenshot_(\d{4})(\d{2})(\d{2})[-_](\d{2})(\d{2})(\d{2})", fn, re.IGNORECASE)
    if m_sc_droid:
        y, m, d, hh, mm, ss = m_sc_droid.group(1), m_sc_droid.group(2), m_sc_droid.group(3), m_sc_droid.group(4), m_sc_droid.group(5), m_sc_droid.group(6)
        intel["platform"] = "Android System (Screenshot)"
        intel["recovered_date"] = f"{y}-{m}-{d}"
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["details"].append(f"Android screenshot capture timestamp: {y}-{m}-{d} {hh}:{mm}:{ss}")
        intel["confidence"] = "High"

    # 6. Windows Screenshot
    m_sc_win = re.search(r"(?:Screenshot|Ekran görüntüsü)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2})(\d{2})(\d{2})", fn, re.IGNORECASE)
    if m_sc_win:
        dt, hh, mm, ss = m_sc_win.group(1), m_sc_win.group(2), m_sc_win.group(3), m_sc_win.group(4)
        intel["platform"] = "Windows Snipping Tool (Screenshot)"
        intel["recovered_date"] = dt
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["details"].append(f"Windows screenshot capture timestamp: {dt} {hh}:{mm}:{ss}")
        intel["confidence"] = "High"

    # 7. Google Pixel Camera
    m_pxl = re.search(r"PXL_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})", fn, re.IGNORECASE)
    if m_pxl:
        y, m, d, hh, mm, ss = m_pxl.group(1), m_pxl.group(2), m_pxl.group(3), m_pxl.group(4), m_pxl.group(5), m_pxl.group(6)
        intel["platform"] = "Google Pixel Camera"
        intel["device_hint"] = "Google Pixel"
        intel["recovered_date"] = f"{y}-{m}-{d}"
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["confidence"] = "High"

    # 8. Samsung Camera
    m_sam = re.search(r"^(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})\.jpe?g$", fn, re.IGNORECASE)
    if m_sam:
        y, m, d, hh, mm, ss = m_sam.group(1), m_sam.group(2), m_sam.group(3), m_sam.group(4), m_sam.group(5), m_sam.group(6)
        intel["platform"] = "Samsung Camera"
        intel["device_hint"] = "Samsung Galaxy"
        intel["recovered_date"] = f"{y}-{m}-{d}"
        intel["recovered_time"] = f"{hh}:{mm}:{ss}"
        intel["confidence"] = "Medium"

    # Screen resolution profiling
    dims = (width, height)
    rev_dims = (height, width)
    screen_profiles = {
        (1170, 2532): "iPhone 12 / 13 / 14 Display",
        (1179, 2556): "iPhone 14 Pro / 15 / 15 Pro Display",
        (1290, 2796): "iPhone 14 Pro Max / 15 Pro Max Display",
        (1284, 2778): "iPhone 12 Pro Max / 13 Pro Max Display",
        (1080, 2400): "Android FHD+ Display (Samsung Galaxy / Xiaomi)",
        (1080, 2340): "Android Display (19.5:9)",
        (1440, 3200): "Android QHD+ Display (Samsung Galaxy Ultra)",
        (1920, 1080): "Desktop / Laptop Full HD 1080p Display",
        (2560, 1440): "Desktop 1440p QHD Display",
        (3840, 2160): "Desktop 4K UHD Display",
    }
    for known_dims, desc in screen_profiles.items():
        if dims == known_dims or rev_dims == known_dims:
            intel["device_hint"] = f"Screen: {desc}"
            intel["details"].append(f"Dimension profiling matches {desc} ({width}x{height})")
            break

    if width == 1080 and height in (1080, 1350, 566, 1920):
        if not intel["platform"]:
            intel["platform"] = "Instagram Ingest Profile"
        intel["details"].append(f"Standard Instagram width clamp detected (1080x{height} px)")

    if max(width, height) in (1600, 2048) or min(width, height) in (1200, 1536):
        intel["details"].append(f"Standard WhatsApp image resolution clamp detected ({width}x{height} px)")

    return intel


def extract_embedded_thumbnail(data: bytes, exif_dict: dict = None) -> dict:
    """Extract IFD1 / EXIF preview thumbnail from raw image stream or EXIF metadata."""
    result = {"present": False, "size": 0, "width": 0, "height": 0, "bytes": None}
    if not data:
        return result

    if exif_dict and "JPEGThumbnail" in exif_dict:
        tb = exif_dict["JPEGThumbnail"]
        if isinstance(tb, bytes) and len(tb) > 0:
            result["present"] = True
            result["size"] = len(tb)
            result["bytes"] = tb
            try:
                with Image.open(io.BytesIO(tb)) as ti:
                    result["width"] = ti.width
                    result["height"] = ti.height
            except Exception:
                pass
            return result

    pos = 2
    limit = min(len(data), 256 * 1024)
    while pos < limit:
        idx = data.find(b"\xFF\xD8\xFF", pos)
        if idx == -1:
            break
        eoi = data.find(b"\xFF\xD9", idx + 2)
        if eoi != -1 and (eoi - idx) > 500:
            tb = data[idx:eoi+2]
            try:
                with Image.open(io.BytesIO(tb)) as ti:
                    result["present"] = True
                    result["size"] = len(tb)
                    result["width"] = ti.width
                    result["height"] = ti.height
                    result["bytes"] = tb
                    return result
            except Exception:
                pass
        pos = idx + 2
    return result


def build_geo_intel(lat: float, lon: float, alt_val=None, alt_ref=None, heading: float = None, utc_timestamp: str = None) -> dict:
    """Generate high-precision coordinates, altitude reference, and 5-service map links."""
    links = {}
    if lat is not None and lon is not None:
        links["google_maps"] = f"https://www.google.com/maps?q={lat:.7f},{lon:.7f}"
        links["openstreetmap"] = f"https://www.openstreetmap.org/?mlat={lat:.7f}&mlon={lon:.7f}#map=17/{lat:.7f}/{lon:.7f}"
        links["bing_maps"] = f"https://www.bing.com/maps?cp={lat:.7f}~{lon:.7f}&lvl=17"
        links["yandex_maps"] = f"https://yandex.com/maps/?pt={lon:.7f},{lat:.7f}&z=17&l=map"
        hdg_param = f"&heading={heading:.1f}" if heading is not None else ""
        links["google_street_view"] = f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat:.7f},{lon:.7f}{hdg_param}"

    alt_str = None
    if alt_val is not None:
        try:
            a = float(alt_val)
            if alt_ref in (1, b"\x01", "1", "Below Sea Level"):
                a = -abs(a)
                ref_lbl = "Below Sea Level"
            else:
                ref_lbl = "Above Sea Level"
            alt_str = f"{a:.1f} m ({ref_lbl})"
        except Exception:
            pass

    return {
        "latitude": lat,
        "longitude": lon,
        "altitude_formatted": alt_str,
        "heading": heading,
        "atomic_utc": utc_timestamp,
        "map_links": links
    }


class ForensicReport:
    """Structured report returned by PhotoForensicEngine."""
    def __init__(self):
        self.file_info = {}
        self.structural_jpeg = {}
        self.structural_png = {}
        self.structural_webp = {}
        self.social_intel = {}
        self.exif_tags = {}
        self.embedded_thumbnail = {}
        self.gps_data = {}
        self.error_status = None
        self.table_rows = []
        self.forensic_narrative = []

    def to_dict(self):
        return {
            "file_info": self.file_info,
            "structural_jpeg": self.structural_jpeg,
            "structural_png": self.structural_png,
            "structural_webp": self.structural_webp,
            "social_intel": self.social_intel,
            "exif_tags": self.exif_tags,
            "embedded_thumbnail": self.embedded_thumbnail,
            "gps_data": self.gps_data,
            "error_status": self.error_status,
            "table_rows": self.table_rows,
            "forensic_narrative": self.forensic_narrative,
        }

    def __getitem__(self, item):
        return getattr(self, item, None)

    def get(self, item, default=None):
        return getattr(self, item, default)

    def __contains__(self, item):
        return hasattr(self, item)



def parse_xmp_data(raw_bytes: bytes) -> dict:
    """Robust XMP metadata parser extracting both XML attributes and element text with edit history."""
    xmp_res = {"tags": {}, "software": [], "history": []}
    if not raw_bytes:
        return xmp_res
    xmp_start = raw_bytes.find(b"<x:xmpmeta")
    xmp_end = raw_bytes.find(b"</x:xmpmeta>")
    if xmp_start == -1 or xmp_end == -1:
        xmp_start = raw_bytes.find(b"<rdf:RDF")
        xmp_end = raw_bytes.find(b"</rdf:RDF>")
        if xmp_start == -1 or xmp_end == -1:
            return xmp_res
        chunk = raw_bytes[xmp_start:xmp_end + 10]
    else:
        chunk = raw_bytes[xmp_start:xmp_end + 12]

    xmp_str = chunk.decode("utf-8", errors="ignore")
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xmp_str)
        for elem in root.iter():
            tag_local = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
            for ak, av in elem.attrib.items():
                ak_local = ak.split("}")[-1] if "}" in ak else ak
                if av and av.strip():
                    xmp_res["tags"][ak_local] = av.strip()
            text = (elem.text or "").strip()
            if text and len(text) < 500:
                if tag_local in ("softwareAgent", "CreatorTool", "Software"):
                    if text not in xmp_res["software"]:
                        xmp_res["software"].append(text)
                if tag_local in ("action", "when", "softwareAgent", "changed"):
                    xmp_res["history"].append(f"{tag_local}: {text}")
                if tag_local not in ("RDF", "Description", "xmpmeta", "Seq", "Bag", "Alt", "li"):
                    xmp_res["tags"].setdefault(tag_local, text)
    except Exception:
        for k, v in re.findall(r'([a-zA-Z0-9_]+:[a-zA-Z0-9_]+)="([^"]+)"', xmp_str):
            clean_k = k.split(":")[-1]
            xmp_res["tags"][clean_k] = v
        for k, v in re.findall(r'<([a-zA-Z0-9_]+:[a-zA-Z0-9_]+)>([^<]+)</\1>', xmp_str):
            clean_k = k.split(":")[-1]
            xmp_res["tags"][clean_k] = v.strip()
    return xmp_res

def detect_structural_format(raw_bytes: bytes, fext: str) -> str:
    """Yapısal ayrıştırıcıyı magic byte'a göre seçer; uzantı yalnızca imza tanınmazsa yedek."""
    if raw_bytes.startswith(b"\xFF\xD8"):
        return "jpeg"
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return "webp"
    return {".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".webp": "webp"}.get(fext, "")


class PhotoForensicEngine:
    """ExifTool-inspired pure Python forensic extraction engine."""
    def __init__(self):
        pass

    def analyze_image(self, file_path: str) -> ForensicReport:
        report = ForensicReport()
        if not file_path or not os.path.exists(file_path):
            report.error_status = "File does not exist"
            return report

        try:
            fname = os.path.basename(file_path)
            fext = os.path.splitext(fname)[1].lower()

            disk_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
            if disk_size > MAX_FORENSIC_FILE_SIZE:
                report.error_status = f"Dosya boyutu güvenlik sınırını aşıyor ({disk_size / (1024*1024):.1f} MB > 100 MB)"
                report.table_rows.append(("FILE", "—", "Security Warning", f"Dosya boyutu 100 MB sınırını aşıyor ({disk_size / (1024*1024):.1f} MB)"))
                report.forensic_narrative.append(f"⚠️ Dosya boyutu güvenlik limitini aşıyor: {disk_size / (1024*1024):.1f} MB (Üst sınır: 100 MB).")
                return report

            with open(file_path, "rb") as f:
                raw_bytes = f.read()

            fsize = len(raw_bytes)
            sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
            md5_hash = hashlib.md5(raw_bytes).hexdigest()
            report.raw_bytes = raw_bytes

            report.file_info = {
                "name": fname,
                "size_bytes": fsize,
                "size_kb": fsize / 1024.0,
                "extension": fext,
                "mtime": os.path.getmtime(file_path),
                "sha256": sha256_hash,
                "md5": md5_hash,
                "format": "Unknown",
                "dimensions": "0x0",
                "mode": "Unknown"
            }

            if fsize == 0:
                report.error_status = "Empty / 0-byte file"
                report.table_rows.append(("FILE", "—", "Status", "Empty File (0 Bytes)"))
                report.table_rows.append(("FILE", "—", "MD5", md5_hash))
                report.table_rows.append(("FILE", "—", "SHA-256", sha256_hash))
                report.forensic_narrative.append("File size is 0 bytes. No image data or metadata available.")
                return report

            img_format = "Unknown"
            img_width, img_height = 0, 0
            img_mode = "Unknown"
            exif_dict = {}
            gps_dict = {}

            try:
                with Image.open(io.BytesIO(raw_bytes)) as opened_img:
                    img_format = opened_img.format or "Unknown"
                    img_width, img_height = opened_img.width, opened_img.height
                    img_mode = opened_img.mode
                    report.file_info["format"] = img_format
                    report.file_info["dimensions"] = f"{img_width}x{img_height}"
                    report.file_info["mode"] = img_mode

                    report.table_rows.append(("FILE", "—", "Format & Dimensions", f"{img_format} | {img_width}x{img_height} px | {img_mode}"))
                    # Laplacian Sharpness Assessment
                    sharpness = calculate_laplacian_sharpness(opened_img)
                    report.table_rows.append(("QUALITY", "LAPLACIAN", "Laplacian Netlik Skoru", f"Varyans: {sharpness['variance']} ({sharpness['assessment']})"))
                    report.table_rows.append(("FILE", "—", "File Size", f"{fsize / 1024.0:.1f} KB ({fsize:,} bytes)"))
                    report.table_rows.append(("FILE", "—", "MD5", md5_hash))
                    report.table_rows.append(("FILE", "—", "SHA-256", sha256_hash))

                    # 1. Structural JPEG Parsing
                    struct_fmt = detect_structural_format(raw_bytes, fext)
                    if struct_fmt == "jpeg":
                        jpeg_info = parse_jpeg_structure(raw_bytes)
                        report.structural_jpeg = jpeg_info
                        for tag in jpeg_info.get("tags", []):
                            report.table_rows.append(tag)

                    # 2. Structural PNG Parsing
                    elif struct_fmt == "png":
                        png_info = parse_png_structure(raw_bytes)
                        report.structural_png = png_info
                        for tag in png_info.get("tags", []):
                            report.table_rows.append(tag)

                    # 3. Structural WebP Parsing
                    elif struct_fmt == "webp":
                        webp_info = parse_webp_structure(raw_bytes)
                        report.structural_webp = webp_info
                        for tag in webp_info.get("tags", []):
                            report.table_rows.append(tag)

                    # 4. Standard EXIF / IFD parsing via Pillow (Inside active stream context)
                    try:
                        exif_data = opened_img.getexif()
                        if exif_data:
                            for tag_id, value in exif_data.items():
                                tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                                if tag_name in ("ExifOffset", "GPSInfo", "InteropOffset"):
                                    continue
                                exif_dict[tag_name] = value
                                report.table_rows.append(("IFD0", f"0x{tag_id:04X}", tag_name, PhotoOSINTPanel._sanitize_val(value)))

                            try:
                                for tag_id, value in exif_data.get_ifd(0x8769).items():
                                    tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                                    exif_dict[tag_name] = value
                                    report.table_rows.append(("EXIF", f"0x{tag_id:04X}", tag_name, PhotoOSINTPanel._sanitize_val(value)))
                            except Exception:
                                pass

                            try:
                                for tag_id, value in exif_data.get_ifd(0x8825).items():
                                    tag_name = ExifTags.GPSTAGS.get(tag_id, f"GPS_{tag_id}")
                                    gps_dict[tag_name] = value
                                    report.table_rows.append(("GPS", f"0x{tag_id:04X}", tag_name, PhotoOSINTPanel._sanitize_val(value)))
                            except Exception:
                                pass
                    except Exception:
                        pass
            except Exception as e:
                report.file_info["format"] = fext.replace(".", "").upper()
                report.error_status = f"Pillow open warning: {str(e)}"
                report.table_rows.append(("FILE", "—", "Format & Dimensions", f"{report.file_info['format']} | 0x0 px | Unknown"))
                report.table_rows.append(("FILE", "—", "File Size", f"{fsize / 1024.0:.1f} KB ({fsize:,} bytes)"))
                report.table_rows.append(("FILE", "—", "MD5", md5_hash))
                report.table_rows.append(("FILE", "—", "SHA-256", sha256_hash))
                struct_fmt = detect_structural_format(raw_bytes, fext)
                if struct_fmt == "jpeg":
                    jpeg_info = parse_jpeg_structure(raw_bytes)
                    report.structural_jpeg = jpeg_info
                    for tag in jpeg_info.get("tags", []):
                        report.table_rows.append(tag)
                elif struct_fmt == "png":
                    png_info = parse_png_structure(raw_bytes)
                    report.structural_png = png_info
                    for tag in png_info.get("tags", []):
                        report.table_rows.append(tag)
                elif struct_fmt == "webp":
                    webp_info = parse_webp_structure(raw_bytes)
                    report.structural_webp = webp_info
                    for tag in webp_info.get("tags", []):
                        report.table_rows.append(tag)

            # 5. ExifRead enrichment
            if EXIFREAD_SUPPORT:
                try:
                    er_tags = exifread.process_file(io.BytesIO(raw_bytes), details=True)
                    existing_names = {r[2].lower() for r in report.table_rows}
                    for k, v in er_tags.items():
                        if k == "JPEGThumbnail":
                            exif_dict["JPEGThumbnail"] = v
                            continue
                        short_k = k.split(" ")[-1]
                        if short_k.lower() not in existing_names:
                            report.table_rows.append(("EXIFREAD", "—", k, str(v).strip()))
                            exif_dict.setdefault(short_k, str(v).strip())
                            if k.startswith("GPS "):
                                gps_dict.setdefault(short_k, v)
                except Exception:
                    pass

                # PNG and WebP raw_exif chunk inspection
                raw_chunk_exif = (report.structural_png.get("raw_exif") if report.structural_png else None) or \
                                 (report.structural_webp.get("raw_exif") if report.structural_webp else None)
                if raw_chunk_exif and isinstance(raw_chunk_exif, bytes):
                    try:
                        tiff_data = raw_chunk_exif[6:] if raw_chunk_exif.startswith(b"Exif\x00\x00") else raw_chunk_exif
                        er_chunk_tags = exifread.process_file(io.BytesIO(tiff_data), details=True)
                        existing_names = {r[2].lower() for r in report.table_rows}
                        for k, v in er_chunk_tags.items():
                            if k == "JPEGThumbnail":
                                exif_dict["JPEGThumbnail"] = v
                                continue
                            short_k = k.split(" ")[-1]
                            if short_k.lower() not in existing_names:
                                report.table_rows.append(("EXIFREAD", "CHUNK", k, str(v).strip()))
                                exif_dict.setdefault(short_k, str(v).strip())
                                if k.startswith("GPS "):
                                    gps_dict.setdefault(short_k, v)
                    except Exception:
                        pass

            for _gk in ("GPSDateStamp", "GPSTimeStamp"):
                if _gk in gps_dict:
                    exif_dict.setdefault(_gk, gps_dict[_gk])
            report.exif_tags = exif_dict
            orient_val = exif_dict.get("Orientation") or exif_dict.get("Image Orientation")
            if orient_val:
                try:
                    o_int = int(str(orient_val).split()[0])
                except Exception:
                    o_int = 1
                orient_desc = {
                    1: "Normal (0°)", 2: "Yatay Aynalı", 3: "180° Döndürülmüş", 4: "Dikey Aynalı",
                    5: "Aynalı + 90° CCW", 6: "90° CW (Dikey Görünüm)", 7: "Aynalı + 90° CW", 8: "90° CCW (Dikey Görünüm)"
                }.get(o_int, str(orient_val))
                disp_dims = f"{img_height}x{img_width} px" if o_int in (5, 6, 7, 8) else f"{img_width}x{img_height} px"
                report.table_rows.append(("IFD0", "0x0112", "Orientation", f"{orient_val} ({orient_desc}) | Ekran Boyutu: {disp_dims}"))

            # 6. Embedded Thumbnail Extraction & Mismatch Detection
            thumb_info = extract_embedded_thumbnail(raw_bytes, exif_dict)
            report.embedded_thumbnail = thumb_info
            if thumb_info.get("present"):
                report.table_rows.append((
                    "THUMBNAIL", "IFD1", "Embedded Thumbnail Preview",
                    f"Present ({thumb_info['size']} bytes, {thumb_info['width']}x{thumb_info['height']} px)"
                ))
                if img_width > 0 and img_height > 0 and thumb_info.get("width", 0) > 0 and thumb_info.get("height", 0) > 0:
                    # Orientation-normalized aspect ratio comparison (min/max)
                    main_ar = min(img_width, img_height) / max(img_width, img_height)
                    tb_ar = min(thumb_info["width"], thumb_info["height"]) / max(thumb_info["width"], thumb_info["height"])
                    diff_pct = abs(main_ar - tb_ar) / max(0.001, main_ar) * 100.0
                    phash_dist = None

                    if thumb_info.get("bytes"):
                        try:
                            with Image.open(io.BytesIO(thumb_info["bytes"])) as tb_opened, Image.open(io.BytesIO(raw_bytes)) as main_opened:
                                h_main = compute_image_dhash(main_opened)
                                h_tb = compute_image_dhash(tb_opened)
                                phash_dist = compute_hamming_distance(h_main, h_tb)
                                thumb_info["phash_dist"] = phash_dist
                        except Exception:
                            pass

                    if phash_dist is not None and phash_dist > 22:
                        thumb_info["mismatch"] = True
                        thumb_info["content_mismatch"] = True
                        report.forensic_narrative.insert(
                            0,
                            f"⚠️ İncelemeye Değer Tutarsızlık: Gömülü küçük resim ile ana görsel arasında içerik farkı tespit edildi (Perceptual Hash Mesafesi: {phash_dist}/64). Ana görsel kırpılmış, düzenlenmiş veya eski kalıntı olabilir."
                        )
                    elif diff_pct > 8.0:
                        thumb_info["mismatch"] = True
                        thumb_info["diff_pct"] = diff_pct
                        report.forensic_narrative.insert(
                            0,
                            f"⚠️ İncelemeye Değer Tutarsızlık: Gömülü önizleme (IFD1 Thumbnail) ile ana görselin yön-bağımsız en/boy oranı farklı (%{diff_pct:.1f} fark - Ana: {img_width}x{img_height}, Önizleme: {thumb_info['width']}x{thumb_info['height']}). Bu durum kırpma veya eski önizleme kalıntısına işaret edebilir."
                        )
                    elif phash_dist is not None and phash_dist <= 10:
                        thumb_info["mismatch"] = False
                        report.forensic_narrative.append(f"✓ Gömülü küçük resim ana görselle içerik olarak tam uyumlu (Perceptual Hash Mesafesi: {phash_dist}/64).")

            # 7. Social Media & Platform Origin Intelligence
            social_intel = identify_platform_origin(fname, img_width, img_height)
            report.social_intel = social_intel
            if social_intel.get("platform"):
                report.table_rows.append(("ORIGIN", "HEURISTIC", "Platform Origin", f"{social_intel['platform']} (Düşük Güven / Heuristik İpucu)"))
            if social_intel.get("recovered_date"):
                dt_str = social_intel["recovered_date"]
                if social_intel.get("recovered_time"):
                    dt_str += f" {social_intel['recovered_time']}"
                report.table_rows.append(("ORIGIN", "HEURISTIC", "Recovered Timestamp", dt_str))
            if social_intel.get("device_hint"):
                report.table_rows.append(("ORIGIN", "HEURISTIC", "Device Form-Factor", social_intel["device_hint"]))

            # Chronological Timeline Consistency Audit
            timeline_findings = check_timeline_consistency(report)
            for tf in timeline_findings:
                report.forensic_narrative.append(tf)
                report.table_rows.append(("TIMELINE", "AUDIT", "Kronolojik Tutarlılık", tf))

            # 8. Geospatial Normalization & Map Links
            lat, lat_dms = PhotoOSINTPanel._parse_gps_coordinate(gps_dict.get("GPSLatitude"), gps_dict.get("GPSLatitudeRef"))
            lon, lon_dms = PhotoOSINTPanel._parse_gps_coordinate(gps_dict.get("GPSLongitude"), gps_dict.get("GPSLongitudeRef"))
            alt_val = gps_dict.get("GPSAltitude")
            alt_ref = gps_dict.get("GPSAltitudeRef")
            dir_raw = gps_dict.get("GPSImgDirection")
            heading = None
            if dir_raw is not None:
                try:
                    heading = PhotoOSINTPanel._to_float(dir_raw)
                except Exception:
                    pass

            atomic_utc = None
            gps_date = gps_dict.get("GPSDateStamp")
            gps_time = gps_dict.get("GPSTimeStamp")
            if gps_date and gps_time:
                try:
                    if hasattr(gps_time, "values"):
                        gps_time = gps_time.values
                    if isinstance(gps_time, (list, tuple)) and len(gps_time) >= 3:
                        h = int(PhotoOSINTPanel._to_float(gps_time[0]))
                        m = int(PhotoOSINTPanel._to_float(gps_time[1]))
                        s = int(PhotoOSINTPanel._to_float(gps_time[2]))
                        d_str = str(gps_date).replace(":", "-").strip()
                        atomic_utc = f"{d_str} {h:02d}:{m:02d}:{s:02d} UTC"
                        report.table_rows.append(("GPS", "0x001D", "Atomic Clock UTC Time", atomic_utc))
                except Exception:
                    pass

            is_null_island = False
            if lat is not None and lon is not None:
                if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                    report.table_rows.append(("GPS", "GEO", "Validation Warning", f"Geçersiz GPS koordinat aralığı: {lat}, {lon}"))
                    lat, lon, lat_dms, lon_dms = None, None, None, None
                elif abs(lat) < 0.0001 and abs(lon) < 0.0001:
                    is_null_island = True
                    lat = None
                    lon = None
                    lat_dms = None
                    lon_dms = None

            if is_null_island:
                geo_intel = build_geo_intel(None, None)
                geo_intel["null_island"] = True
                report.gps_data = geo_intel
            else:
                geo_intel = build_geo_intel(lat, lon, alt_val, alt_ref, heading, atomic_utc)
                geo_intel["lat_dms"] = lat_dms
                geo_intel["lon_dms"] = lon_dms
                report.gps_data = geo_intel

            # 9. Build Forensic Narrative
            narrative = list(report.forensic_narrative)
            if social_intel.get("platform"):
                narrative.append(f"📱 Social Media / Platform Origin: {social_intel['platform']}")
                for det in social_intel.get("details", []):
                    narrative.append(f"   • {det}")

            if report.structural_jpeg.get("is_jpeg"):
                sj = report.structural_jpeg
                if sj.get("app0_jfif"):
                    narrative.append(f"🔍 JFIF Segment: Version {sj['app0_jfif']['version']} | Density: {sj['app0_jfif']['density']}")
                if sj.get("estimated_quality"):
                    narrative.append(f"🎛️ Compression Analysis: Estimated IJG Quality {sj['estimated_quality']}%")
                if sj.get("sof"):
                    narrative.append(f"📐 SOF Frame: {sj['sof']['dct_type']} | {sj['sof']['subsampling']} | {sj['sof']['precision']}-bit")
                if sj.get("dqt_tables"):
                    dqt_lines = [f"Table {tid} ({t['name']}): MD5 {t['md5']}" for tid, t in sj["dqt_tables"].items()]
                    narrative.append("🔑 Quantization Fingerprints (DQT):\n   • " + "\n   • ".join(dqt_lines))
                if sj.get("app2_icc") and sj["app2_icc"].get("description"):
                    narrative.append(f"🎨 ICC Color Profile: {sj['app2_icc']['description']} ({sj['app2_icc'].get('color_space', 'RGB')})")
                if sj.get("app14_adobe"):
                    narrative.append(f"🏢 Adobe DCT: {sj['app14_adobe'].get('transform')}")
                if sj.get("comments"):
                    narrative.append(f"💬 JPEG Comments: {'; '.join(sj['comments'])}")
                if sj.get("trailing_data"):
                    td = sj["trailing_data"]
                    narrative.append(f"⚠️ Trailing Overlay Detected: {td['bytes_count']} bytes after EOI ({td['signature']})")

            elif report.structural_png.get("is_png"):
                sp = report.structural_png
                if sp.get("phys_dpi"):
                    narrative.append(f"📏 Physical DPI: {sp['phys_dpi'][0]} x {sp['phys_dpi'][1]} DPI")
                if sp.get("text_metadata"):
                    t_lines = [f"{k} = {v}" for k, v in list(sp["text_metadata"].items())[:8]]
                    narrative.append("📝 Text Metadata Chunks:\n   • " + "\n   • ".join(t_lines))
                if sp.get("time"):
                    narrative.append(f"⏱️ Modification Time (tIME): {sp['time']}")
                if sp.get("icc_profile"):
                    narrative.append(f"🎨 Color Profile (iCCP): {sp['icc_profile']}")
                if sp.get("trailing_data"):
                    td = sp["trailing_data"]
                    narrative.append(f"⚠️ Trailing Overlay Detected: {td['bytes_count']} bytes after IEND ({td['signature']})")

            elif report.structural_webp.get("is_webp"):
                sw = report.structural_webp
                narrative.append(f"🌐 WebP Container: Canvas {sw.get('canvas_size')} | Features: {', '.join(sw.get('features', []))}")
                if sw.get("trailing_data"):
                    narrative.append(f"⚠️ Trailing Overlay Detected: {sw['trailing_data']['bytes_count']} bytes")

            if thumb_info.get("present"):
                narrative.append(f"🖼️ Embedded Thumbnail: {thumb_info['size']} bytes ({thumb_info['width']}x{thumb_info['height']} px) preserved.")

            if is_null_island:
                narrative.append("⚠️ GPS Uyarısı: Koordinatlar (0.0, 0.0) 'Null Island' noktasını gösteriyor (Geçersiz/Sıfır Konum - Harita ve konum analizi devre dışı bırakıldı).")
            elif lat is not None and lon is not None:
                narrative.append(f"📍 Geolocation: {lat:.6f}, {lon:.6f} ({lat_dms} | {lon_dms}) - Tüketici GPS doğruluğu yaklaşıktır (~5-15m)")
                if atomic_utc:
                    narrative.append(f"⏰ Atomic UTC Timestamp: {atomic_utc}")
                if geo_intel.get("map_links"):
                    narrative.append("🗺️ Multi-Service Map Links:")
                    for s_name, s_url in geo_intel["map_links"].items():
                        narrative.append(f"   • {s_name.replace('_', ' ').title()}: {s_url}")

            # AI / C2PA detection across raw bytes and metadata (Heuristic / Unverified Indicator)
            ai_reasons = []
            if raw_bytes:
                raw_lower = raw_bytes.lower()
                if b"c2pa" in raw_lower or b"jumb" in raw_lower or b"trainedalgorithmicmedia" in raw_lower:
                    ai_reasons.append("C2PA / Content Credentials metin/manifest izi (Kriptografik sertifika doğrulaması yapılmamıştır; tam C2PA manifest doğrulaması gerektirir)")
                for ai_kw in (b"midjourney", b"stable diffusion", b"dall-e", b"adobe firefly"):
                    if ai_kw in raw_lower:
                        ai_reasons.append(f"AI üretim modeli dizgisi ({ai_kw.decode('ascii')})")

            if report.structural_png and report.structural_png.get("text_metadata"):
                for k, v in report.structural_png["text_metadata"].items():
                    k_l = k.lower()
                    v_l = str(v).lower()
                    if any(term in k_l for term in ("parameters", "prompt", "workflow", "comfyui")):
                        ai_reasons.append(f"PNG AI parametre/komut istemi etiketi ({k})")
                    elif any(ai in v_l for ai in ("midjourney", "stable diffusion", "dall-e", "adobe firefly")):
                        ai_reasons.append(f"PNG AI model bilgisi ({k})")

            if ai_reasons:
                narrative.insert(0, "🤖 AI / C2PA İzi Tespit Edildi (Heuristik / Doğrulanmamış Ön İşaret): " + ", ".join(ai_reasons))

            # Hardware Identity & Ownership Traces (MakerNotes / Serial / Owner / Copyright)
            hardware_traces = []
            hw_keys = ("serial", "owner", "artist", "copyright", "uniqueid", "shuttercount")
            seen_hw_tags = set()
            for row in report.table_rows:
                if len(row) >= 4:
                    tag_name_lower = str(row[2]).lower()
                    if any(k in tag_name_lower for k in hw_keys):
                        tag_val_str = str(row[3]).strip()
                        tag_key = (tag_name_lower, tag_val_str)
                        if tag_key not in seen_hw_tags and tag_val_str not in ("", "—", "None"):
                            seen_hw_tags.add(tag_key)
                            hardware_traces.append(f"   • {row[2]}: {tag_val_str}")

            if hardware_traces:
                hw_narrative = "🔑 Donanım Kimliği & Sahiplik İzleri:\n" + "\n".join(hardware_traces)
                insert_idx = 0
                for idx, item in enumerate(narrative):
                    if "🚨" in item or "🤖" in item:
                        insert_idx = idx + 1
                narrative.insert(insert_idx, hw_narrative)

            if not narrative:
                narrative.append("Standard file analysis completed. No abnormal markers or stripped indicators detected.")

            report.forensic_narrative = narrative
        except Exception as e:
            report.error_status = f"Analysis error: {str(e)}"
            report.forensic_narrative.append(f"Partial analysis error: {str(e)}")

        return report


# ══════════════════════════════════════════════════════════════════════════════
# ── Modern UI Kit (pure Tkinter + optional Pillow anti-aliasing) ──────────────
# ══════════════════════════════════════════════════════════════════════════════
import weakref

try:
    from PIL import ImageDraw
    _AA_SUPPORT = PILLOW_SUPPORT
except Exception:
    _AA_SUPPORT = False


def _hex_to_rgb(color: str) -> tuple:
    c = color.lstrip("#")
    if len(c) == 3:
        c = "".join(ch * 2 for ch in c)
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def mix_color(a: str, b: str, t: float) -> str:
    """İki hex rengi t oranında karıştırır (0 = a, 1 = b)."""
    ra, rb = _hex_to_rgb(a), _hex_to_rgb(b)
    return "#%02x%02x%02x" % tuple(
        max(0, min(255, int(round(x + (y - x) * t)))) for x, y in zip(ra, rb)
    )


def derive_palette(base: dict) -> dict:
    """Temel temadan hover / vurgu / zebra gibi türetilmiş renkleri üretir."""
    p = dict(base)
    dark = p["is_dark"]
    p["raised"] = mix_color(p["card"], "#ffffff", 0.045) if dark else "#ffffff"
    p["accent_soft"] = mix_color(p["card"], p["accent"], 0.20 if dark else 0.12)
    p["accent_text"] = mix_color(p["accent"], "#ffffff", 0.30) if dark else p["accent"]
    p["row_alt"] = mix_color(p["card"], p["fg"], 0.022 if dark else 0.025)
    p["border_strong"] = mix_color(p["border"], p["fg"], 0.22)
    p["track"] = mix_color(p["card"], p["border"], 0.75)
    p["sel_fg"] = p["accent_text"]
    return p


def strip_icon_prefix(text) -> str:
    """Çeviri metinlerinin başındaki emoji/simgeyi temizler (ikon ayrı çizildiğinde)."""
    s = str(text or "")
    i = 0
    while i < len(s):
        ch = s[i]
        if ch in "️‍" or ch.isspace() or unicodedata.category(ch) in ("So", "Sk", "Sm", "Mn", "Me", "Cf", "Co", "Cs"):
            i += 1
            continue
        break
    return s[i:].strip()


ICONS = {
    "search": "", "settings": "", "history": "", "camera": "",
    "people": "", "contact": "", "play": "", "refresh": "",
    "cancel": "", "stop": "", "delete": "", "save": "",
    "download": "", "share": "", "pin": "", "globe": "",
    "sun": "", "moon": "", "link": "", "copy": "",
    "photo": "", "picture": "", "filter": "", "check": "",
    "eye": "", "doc": "", "folder": "", "world": "",
    "info": "", "warning": "", "shield": "", "add": "",
    "tag": "", "open": "", "plug": "", "clock": "",
    "chart": "", "target": "", "error": "", "accept": "",
}


class UIKit:
    """Paylaşılan tema durumu, DPI ölçeği, font ve ikon yardımcıları."""
    palette: dict = {}
    scale: float = 1.0
    icon_family: Optional[str] = None
    semibold_family: Optional[str] = None
    _widgets = weakref.WeakSet()
    _fonts: dict = {}
    _root = None

    @classmethod
    def init(cls, root, palette: dict) -> None:
        cls._root = root
        cls.palette = palette
        try:
            cls.scale = max(1.0, float(root.winfo_fpixels("1i")) / 96.0)
        except tk.TclError:
            cls.scale = 1.0
        try:
            families = set(tkfont.families(root))
        except tk.TclError:
            families = set()
        cls.icon_family = next((f for f in ("Segoe Fluent Icons", "Segoe MDL2 Assets") if f in families), None)
        cls.semibold_family = "Segoe UI Semibold" if "Segoe UI Semibold" in families else None
        root.bind_all("<MouseWheel>", cls._wheel_dispatch, add="+")

    @classmethod
    def S(cls, value: float) -> int:
        return int(round(value * cls.scale))

    @classmethod
    def font(cls, size: int = 10, weight: str = "normal", family: Optional[str] = None) -> tuple:
        if weight == "semibold":
            if cls.semibold_family and not family:
                return (cls.semibold_family, size)
            weight = "bold"
        fam = family or "Segoe UI"
        return (fam, size, weight) if weight != "normal" else (fam, size)

    @classmethod
    def icon_font(cls, size: int = 11) -> Optional[tuple]:
        return (cls.icon_family, size) if cls.icon_family else None

    @classmethod
    def icon(cls, name: Optional[str]) -> str:
        if not name or not cls.icon_family:
            return ""
        return ICONS.get(name, "")

    @classmethod
    def fontobj(cls, spec: tuple) -> tkfont.Font:
        f = cls._fonts.get(spec)
        if f is None:
            f = tkfont.Font(root=cls._root, font=spec)
            cls._fonts[spec] = f
        return f

    @classmethod
    def color(cls, key: str) -> str:
        if not key:
            return cls.palette.get("bg", "#000000")
        if key.startswith("#"):
            return key
        return cls.palette.get(key, key)

    @classmethod
    def register(cls, widget) -> None:
        cls._widgets.add(widget)

    @classmethod
    def refresh_all(cls) -> None:
        for w in list(cls._widgets):
            try:
                if w.winfo_exists():
                    w.theme_refresh()
            except tk.TclError:
                pass

    @classmethod
    def _wheel_dispatch(cls, event) -> None:
        """Fare tekerleğini imlecin altındaki ScrollableFrame'e yönlendirir."""
        try:
            w = cls._root.winfo_containing(event.x_root, event.y_root)
        except (tk.TclError, KeyError, AttributeError):
            return
        while w is not None:
            if isinstance(w, (tk.Text, tk.Listbox, ttk.Treeview)):
                return  # kendi kaydırması olan widget
            if isinstance(w, ScrollableFrame):
                w.scroll_wheel(event.delta)
                return
            w = getattr(w, "master", None)


class _AARender:
    """Pillow ile kenar yumuşatmalı yuvarlak dikdörtgen görselleri (sınırlı önbellek)."""
    cache: dict = {}

    @classmethod
    def rounded(cls, w: int, h: int, r: int, fill: Optional[str], outline: Optional[str] = None, width: int = 1):
        w, h = max(2, int(w)), max(2, int(h))
        key = (w, h, r, fill, outline, width)
        img = cls.cache.get(key)
        if img is not None:
            return img
        if len(cls.cache) > 700:
            cls.cache.clear()  # widget'lar kendi referanslarını tuttuğu için güvenli
        ss = 3
        big = Image.new("RGBA", (w * ss, h * ss), (0, 0, 0, 0))
        draw = ImageDraw.Draw(big)
        rr = max(0, min(r, h // 2, w // 2)) * ss
        box = (0, 0, w * ss - 1, h * ss - 1)
        inner_fill = fill if fill else (0, 0, 0, 0)
        if outline and width > 0:
            bw = width * ss
            draw.rounded_rectangle(box, radius=rr, fill=outline)
            if w * ss - 1 - bw > bw and h * ss - 1 - bw > bw:  # çok küçük boyutta iç alan yok
                draw.rounded_rectangle((bw, bw, w * ss - 1 - bw, h * ss - 1 - bw), radius=max(0, rr - bw), fill=inner_fill)
        else:
            draw.rounded_rectangle(box, radius=rr, fill=inner_fill)
        img = ImageTk.PhotoImage(big.resize((w, h), Image.Resampling.LANCZOS))
        cls.cache[key] = img
        return img


class _KitCanvas(tk.Canvas):
    """Tema değişiminde kendini yeniden çizen tüm özel widget'ların tabanı."""

    def __init__(self, parent, surface: str = "bg", **kw):
        self._surface = surface
        self._imgs = []
        super().__init__(parent, highlightthickness=0, bd=0, bg=UIKit.color(surface), **kw)
        UIKit.register(self)

    def theme_refresh(self) -> None:
        tk.Canvas.configure(self, bg=UIKit.color(self._surface))
        self.redraw()

    def set_surface(self, surface: str) -> None:
        self._surface = surface
        self.theme_refresh()

    def redraw(self) -> None:  # pragma: no cover - overridden
        pass

    def _rrect(self, x, y, w, h, r, fill, outline=None, width=1, tags=()):
        if w < 2 or h < 2:
            return None
        if _AA_SUPPORT:
            img = _AARender.rounded(w, h, r, fill, outline, width)
            self._imgs.append(img)
            return self.create_image(x, y, image=img, anchor="nw", tags=tags)
        x2, y2 = x + w - 1, y + h - 1
        r = max(1, min(r, h // 2, w // 2))
        pts = [x + r, y, x2 - r, y, x2, y, x2, y + r, x2, y2 - r, x2, y2, x2 - r, y2,
               x + r, y2, x, y2, x, y2 - r, x, y + r, x, y]
        return self.create_polygon(pts, smooth=True, fill=fill or "", outline=outline or "",
                                   width=width if outline else 0, tags=tags)


class ModernButton(_KitCanvas):
    """Yuvarlak köşeli, hover/press/disabled durumlu, ikonlu buton (tk.Button uyumlu config)."""
    _SOLID = {"primary": "accent", "success": "green", "danger": "red", "purple": "purple", "warning": "amber", "cyan": "cyan"}
    _SIZES = {"sm": (9, 10, 6), "md": (9, 14, 8), "lg": (10, 18, 10), "xl": (11, 22, 10)}
    _HPAD = {"sm": 10, "md": 14, "lg": 18, "xl": 24}

    def __init__(self, parent, text="", command=None, variant="primary", icon=None, surface="bg",
                 size="md", strip_emoji=True, tooltip=None, icon_color=None):
        self._icon_color = icon_color
        self._text = ""
        self._icon = icon
        self._command = command
        self._variant = variant
        self._size = size
        self._strip = strip_emoji
        self._state = "normal"
        self._hover = self._pressed = self._active = self._focus = False
        self._bw = self._h = 10
        super().__init__(parent, surface=surface, takefocus=1, cursor="hand2")
        self._set_text(text)
        for seq, fn in (("<Enter>", self._on_enter), ("<Leave>", self._on_leave),
                        ("<ButtonPress-1>", self._on_press), ("<ButtonRelease-1>", self._on_release),
                        ("<FocusIn>", self._on_focus), ("<FocusOut>", self._on_blur),
                        ("<Key-space>", lambda e: self.invoke()), ("<Return>", lambda e: self.invoke())):
            self.bind(seq, fn)
        if tooltip:
            Tooltip(self, tooltip)
        self._resize()

    # ── metrics ──
    def _fonts(self):
        fsize = self._SIZES.get(self._size, self._SIZES["md"])[0]
        return UIKit.font(fsize, "semibold"), UIKit.icon_font(fsize + 1)

    def _set_text(self, text) -> None:
        t = str(text or "")
        self._text = strip_icon_prefix(t) if (self._strip and self._icon) else t

    def _resize(self) -> None:
        S = UIKit.S
        fsize, padx, gap = self._SIZES.get(self._size, self._SIZES["md"])
        tfont, ifont = self._fonts()
        fo = UIKit.fontobj(tfont)
        line = fo.metrics("linespace")
        self._h = line + S(self._HPAD.get(self._size, 14))
        icon_char = UIKit.icon(self._icon)
        self._icon_w = UIKit.fontobj(ifont).measure(icon_char) if (icon_char and ifont) else 0
        self._text_w = fo.measure(self._text) if self._text else 0
        self._gap = S(gap) if (self._icon_w and self._text_w) else 0
        if self._text_w:
            self._bw = S(padx) * 2 + self._icon_w + self._gap + self._text_w
        else:
            self._bw = self._h
        tk.Canvas.configure(self, width=self._bw, height=self._h)
        self.redraw()

    @property
    def req_size(self):
        return self._bw, self._h

    # ── colours ──
    def _colors(self):
        p = UIKit.palette
        surf = UIKit.color(self._surface)
        v = self._variant
        if self._state == "disabled":
            if v in ("ghost", "nav"):
                return None, None, p["dim"]
            return mix_color(surf, p["border"], 0.55), None, p["dim"]
        if v in self._SOLID:
            base = p[self._SOLID[v]]
            fg = "#111827" if v == "warning" else "#ffffff"
            if self._pressed:
                bg = mix_color(base, "#000000", 0.18)
            elif self._hover:
                bg = mix_color(base, "#ffffff", 0.12) if p["is_dark"] else mix_color(base, "#000000", 0.08)
            else:
                bg = base
            return bg, (mix_color(bg, "#ffffff", 0.55) if self._focus else None), fg
        if v == "secondary":
            base = p["raised"]
            border = p["accent"] if self._focus else p["border"]
            if self._pressed:
                base = mix_color(base, p["fg"], 0.10)
            elif self._hover:
                base = mix_color(base, p["fg"], 0.06)
                border = p["accent"] if self._focus else p["border_strong"]
            return base, border, p["fg"]
        if v == "nav":
            if self._active:
                return p["accent"], None, "#ffffff"
            if self._hover or self._focus:
                return mix_color(surf, p["fg"], 0.08), None, p["fg"]
            return None, None, p["muted"]
        # ghost
        if self._pressed:
            return mix_color(surf, p["fg"], 0.13), None, p["fg"]
        if self._hover or self._focus:
            return mix_color(surf, p["fg"], 0.08), None, p["fg"]
        return None, None, p["muted"]

    def redraw(self) -> None:
        self.delete("all")
        self._imgs = []
        bg, border, fg = self._colors()
        if bg or border:
            self._rrect(0, 0, self._bw, self._h, UIKit.S(8), bg or UIKit.color(self._surface), border, 1)
        tfont, ifont = self._fonts()
        content = self._icon_w + self._gap + self._text_w
        x = (self._bw - content) / 2.0
        y = self._h / 2.0
        icon_char = UIKit.icon(self._icon)
        if icon_char and ifont:
            icon_fill = fg
            if self._icon_color and self._state == "normal" and self._variant in ("secondary", "ghost"):
                icon_fill = UIKit.color(self._icon_color)
            self.create_text(x, y + 1, text=icon_char, font=ifont, fill=icon_fill, anchor="w")
        if self._text:
            self.create_text(x + self._icon_w + self._gap, y, text=self._text, font=tfont, fill=fg, anchor="w")

    # ── events ──
    def _on_enter(self, _e):
        if self._state == "normal":
            self._hover = True
            self.redraw()

    def _on_leave(self, _e):
        self._hover = self._pressed = False
        self.redraw()

    def _on_press(self, _e):
        if self._state == "normal":
            self._pressed = True
            self.redraw()

    def _on_release(self, e):
        if not self._pressed:
            return
        self._pressed = False
        self.redraw()
        if 0 <= e.x < self._bw and 0 <= e.y < self._h:
            self.invoke()

    def _on_focus(self, _e):
        self._focus = True
        self.redraw()

    def _on_blur(self, _e):
        self._focus = False
        self.redraw()

    def invoke(self):
        if self._state == "normal" and callable(self._command):
            return self._command()
        return None

    def set_active(self, active: bool) -> None:
        if self._active != bool(active):
            self._active = bool(active)
            self.redraw()

    # ── tk.Button compatible configuration ──
    def configure(self, cnf=None, **kw):
        if cnf:
            kw.update(cnf)
        resize = redraw = False
        if "text" in kw:
            self._set_text(kw.pop("text"))
            resize = True
        if "icon" in kw:
            self._icon = kw.pop("icon")
            self._set_text(self._text)
            resize = True
        if "command" in kw:
            self._command = kw.pop("command")
        if "variant" in kw:
            self._variant = kw.pop("variant")
            redraw = True
        if "state" in kw:
            self._state = "disabled" if str(kw.pop("state")) == "disabled" else "normal"
            if self._state == "disabled":
                self._hover = self._pressed = False
            tk.Canvas.configure(self, cursor="hand2" if self._state == "normal" else "arrow")
            redraw = True
        for k in ("bg", "fg", "background", "foreground", "activebackground", "activeforeground", "relief",
                  "font", "padx", "pady", "highlightbackground", "highlightthickness", "borderwidth", "bd",
                  "width", "height", "cursor", "image", "compound", "anchor"):
            kw.pop(k, None)
        if kw:
            tk.Canvas.configure(self, **kw)
        if resize:
            self._resize()
        elif redraw:
            self.redraw()

    config = configure

    def cget(self, key):
        if key == "state":
            return self._state
        if key == "text":
            return self._text
        return tk.Canvas.cget(self, key)

    def __getitem__(self, key):
        return self.cget(key)

    def __setitem__(self, key, value):
        self.configure({key: value})


class ChipToggle(_KitCanvas):
    """BooleanVar'a bağlı hap (pill) şeklinde aç/kapa etiketi."""

    def __init__(self, parent, text, variable, command=None, surface="bg"):
        self._text = strip_icon_prefix(text)
        self._var = variable
        self._command = command
        self._state = "normal"
        self._hover = False
        self._bw = self._h = 10
        super().__init__(parent, surface=surface, takefocus=1, cursor="hand2")
        self._trace = variable.trace_add("write", lambda *_: self._safe_redraw())
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<ButtonRelease-1>", self._toggle)
        self.bind("<Key-space>", self._toggle)
        self.bind("<Destroy>", self._on_destroy, add="+")
        self._resize()

    def _on_destroy(self, e):
        if e.widget is self:
            try:
                self._var.trace_remove("write", self._trace)
            except (tk.TclError, ValueError):
                pass

    def _safe_redraw(self):
        try:
            if self.winfo_exists():
                self.redraw()
        except tk.TclError:
            pass

    def _set_hover(self, value):
        self._hover = value and self._state == "normal"
        self.redraw()

    def _toggle(self, _e=None):
        if self._state != "normal":
            return
        self._var.set(not self._var.get())
        if callable(self._command):
            self._command()

    def _resize(self):
        S = UIKit.S
        tfont = UIKit.font(9, "semibold")
        fo = UIKit.fontobj(tfont)
        self._h = fo.metrics("linespace") + S(10)
        ifont = UIKit.icon_font(8)
        self._icon_w = UIKit.fontobj(ifont).measure(ICONS["check"]) if ifont else 0
        self._bw = S(12) * 2 + self._icon_w + (S(6) if self._icon_w else 0) + fo.measure(self._text)
        tk.Canvas.configure(self, width=self._bw, height=self._h)
        self.redraw()

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        on = bool(self._var.get())
        surf = UIKit.color(self._surface)
        if self._state == "disabled":
            bg, border, fg = (mix_color(surf, p["border"], 0.35) if on else None), p["border"], p["dim"]
        elif on:
            bg, border, fg = p["accent_soft"], p["accent"], p["accent_text"]
        else:
            bg = mix_color(surf, p["fg"], 0.05) if self._hover else None
            border = p["border_strong"] if self._hover else p["border"]
            fg = p["fg"] if self._hover else p["muted"]
        self._rrect(0, 0, self._bw, self._h, self._h // 2, bg or surf, border, 1)
        x = UIKit.S(12)
        ifont = UIKit.icon_font(8)
        if ifont:
            self.create_text(x, self._h / 2 + 1, text=ICONS["check"] if on else ICONS["add"], font=ifont, fill=fg, anchor="w")
            x += self._icon_w + UIKit.S(6)
        self.create_text(x, self._h / 2, text=self._text, font=UIKit.font(9, "semibold"), fill=fg, anchor="w")

    def configure(self, cnf=None, **kw):
        if cnf:
            kw.update(cnf)
        resize = redraw = False
        if "text" in kw:
            self._text = strip_icon_prefix(kw.pop("text"))
            resize = True
        if "command" in kw:
            self._command = kw.pop("command")
        if "state" in kw:
            self._state = "disabled" if str(kw.pop("state")) == "disabled" else "normal"
            self._hover = False
            tk.Canvas.configure(self, cursor="hand2" if self._state == "normal" else "arrow")
            redraw = True
        for k in ("bg", "fg", "selectcolor", "activebackground", "activeforeground", "font", "cursor"):
            kw.pop(k, None)
        if kw:
            tk.Canvas.configure(self, **kw)
        if resize:
            self._resize()
        elif redraw:
            self.redraw()

    config = configure

    def cget(self, key):
        if key == "state":
            return self._state
        if key == "text":
            return self._text
        return tk.Canvas.cget(self, key)

    def __getitem__(self, key):
        return self.cget(key)


class ToggleSwitch(_KitCanvas):
    """iOS tarzı anahtar (BooleanVar'a bağlı)."""

    def __init__(self, parent, variable, command=None, surface="card"):
        self._var = variable
        self._command = command
        super().__init__(parent, surface=surface, takefocus=1, cursor="hand2",
                         width=UIKit.S(42), height=UIKit.S(24))
        self._trace = variable.trace_add("write", lambda *_: self._safe_redraw())
        self.bind("<ButtonRelease-1>", self._toggle)
        self.bind("<Key-space>", self._toggle)
        self.bind("<Destroy>", lambda e: self._untrace(e), add="+")
        self.redraw()

    def _untrace(self, e):
        if e.widget is self:
            try:
                self._var.trace_remove("write", self._trace)
            except (tk.TclError, ValueError):
                pass

    def _safe_redraw(self):
        try:
            if self.winfo_exists():
                self.redraw()
        except tk.TclError:
            pass

    def _toggle(self, _e=None):
        self._var.set(not self._var.get())
        if callable(self._command):
            self._command()

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        w, h = UIKit.S(42), UIKit.S(24)
        on = bool(self._var.get())
        self._rrect(0, 0, w, h, h // 2, p["accent"] if on else p["track"], None if on else p["border"], 1)
        d = h - UIKit.S(6)
        x = w - d - UIKit.S(3) if on else UIKit.S(3)
        self._rrect(x, UIKit.S(3), d, d, d // 2, "#ffffff" if (on or p["is_dark"]) else "#ffffff",
                    None if on else mix_color(p["border"], "#000000", 0.05), 1)


class _PHEntry(tk.Entry):
    """Placeholder destekli Entry: placeholder görünürken get() boş döner."""

    def __init__(self, master, placeholder: str = "", **kw):
        super().__init__(master, **kw)
        self._ph = placeholder
        self._ph_on = False
        self._fg = kw.get("fg", "#000000")
        self._ph_fg = "#888888"
        self.bind("<FocusIn>", lambda e: self._clear_ph(), add="+")
        self.bind("<FocusOut>", lambda e: self._show_ph(), add="+")
        self._show_ph()

    def _has_focus(self) -> bool:
        try:
            return self.focus_get() is self
        except (KeyError, tk.TclError):
            return False

    def _show_ph(self):
        if self._ph and not self._ph_on and not tk.Entry.get(self) and not self._has_focus():
            self._ph_on = True
            tk.Entry.insert(self, 0, self._ph)
            tk.Entry.configure(self, fg=self._ph_fg)

    def _clear_ph(self):
        if self._ph_on:
            self._ph_on = False
            tk.Entry.delete(self, 0, "end")
            tk.Entry.configure(self, fg=self._fg)

    def get(self):
        return "" if self._ph_on else tk.Entry.get(self)

    def insert(self, index, string):
        self._clear_ph()
        tk.Entry.insert(self, index, string)
        self._show_ph()  # boş değer eklendiyse placeholder geri gelsin

    def delete(self, first, last=None):
        if self._ph_on:
            return
        tk.Entry.delete(self, first, last)
        self._show_ph()

    def set_colors(self, fg: str, ph_fg: str) -> None:
        self._fg, self._ph_fg = fg, ph_fg
        tk.Entry.configure(self, fg=ph_fg if self._ph_on else fg)

    def set_placeholder(self, text: str) -> None:
        was_on = self._ph_on
        self._clear_ph() if was_on else None
        self._ph = text
        self._show_ph()


class RoundedField(_KitCanvas):
    """Yuvarlak çerçeveli, ikonlu, odakta vurgulanan metin alanı. Asıl Entry: .entry"""

    def __init__(self, parent, surface="panel", icon=None, width_chars=None, show=None,
                 font_size=10, placeholder="", textvariable=None, fill="input", pad_y=16, radius=8):
        self._icon = icon
        self._fill = fill
        self._focused = False
        super().__init__(parent, surface=surface)
        S = UIKit.S
        f = UIKit.font(font_size)
        line = UIKit.fontobj(f).metrics("linespace")
        self._h = line + S(pad_y)
        self._radius = S(radius)
        self._padl = S(12) + (UIKit.fontobj(UIKit.icon_font(10)).measure(ICONS.get(icon, "")) + S(8) if (icon and UIKit.icon_family) else 0)
        self._padr = S(10)
        entry_kw = dict(font=f, bd=0, relief="flat", highlightthickness=0)
        if show:
            entry_kw["show"] = show
        if textvariable is not None:
            self.entry = tk.Entry(self, textvariable=textvariable, **entry_kw)
        else:
            self.entry = _PHEntry(self, placeholder=placeholder, **entry_kw)
        if width_chars:
            self.entry.configure(width=width_chars)
        req_w = self.entry.winfo_reqwidth() + self._padl + self._padr
        tk.Canvas.configure(self, height=self._h, width=req_w)
        self._win = self.create_window(self._padl, self._h // 2, window=self.entry, anchor="w")
        self.bind("<Configure>", self._on_configure)
        self.bind("<Button-1>", lambda e: self.entry.focus_set())
        self.entry.bind("<FocusIn>", lambda e: self._set_focus(True), add="+")
        self.entry.bind("<FocusOut>", lambda e: self._set_focus(False), add="+")
        self._apply_entry_colors()
        self.redraw()

    def _set_focus(self, value):
        self._focused = value
        self.redraw()

    def _on_configure(self, e):
        self.itemconfigure(self._win, width=max(10, e.width - self._padl - self._padr))
        self.redraw()

    def _apply_entry_colors(self):
        p = UIKit.palette
        fill = UIKit.color(self._fill)
        self.entry.configure(bg=fill, insertbackground=p["accent"], disabledbackground=fill,
                             disabledforeground=p["dim"], selectbackground=p["accent"],
                             selectforeground="#ffffff", readonlybackground=fill)
        if isinstance(self.entry, _PHEntry):
            self.entry.set_colors(p["fg"], p["dim"])
        else:
            self.entry.configure(fg=p["fg"])

    def theme_refresh(self):
        tk.Canvas.configure(self, bg=UIKit.color(self._surface))
        self._apply_entry_colors()
        self.redraw()

    def redraw(self):
        self.delete("bg")
        self._imgs = []
        p = UIKit.palette
        w = max(self.winfo_width(), int(tk.Canvas.cget(self, "width")))
        if w <= 1:
            w = int(tk.Canvas.cget(self, "width"))
        border = p["accent"] if self._focused else p["border"]
        self._rrect(0, 0, w, self._h, self._radius, UIKit.color(self._fill), border, 1, tags=("bg",))
        icon_char = UIKit.icon(self._icon)
        if icon_char:
            self.create_text(UIKit.S(12), self._h / 2 + 1, text=icon_char, font=UIKit.icon_font(10),
                             fill=p["accent"] if self._focused else p["dim"], anchor="w", tags=("bg",))
        self.tag_lower("bg")


class ProgressLine(_KitCanvas):
    """İnce, yuvarlak uçlu ilerleme çubuğu. progress['value'] = 0..100 ile uyumlu."""

    def __init__(self, parent, surface="card", color="accent", thickness=4):
        self._value = 0.0
        self._color = color
        self._th = UIKit.S(thickness)
        super().__init__(parent, surface=surface, height=self._th)
        self.bind("<Configure>", lambda e: self.redraw())

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        w = self.winfo_width()
        if w <= 2:
            return
        self._rrect(0, 0, w, self._th, self._th // 2, p["track"])
        fill_w = int(w * max(0.0, min(100.0, self._value)) / 100.0)
        if fill_w >= self._th:
            self._rrect(0, 0, fill_w, self._th, self._th // 2, UIKit.color(self._color))

    def __setitem__(self, key, value):
        if key == "value":
            try:
                self._value = float(value)
            except (TypeError, ValueError):
                self._value = 0.0
            self.redraw()
        else:
            tk.Canvas.__setitem__(self, key, value)

    def __getitem__(self, key):
        if key == "value":
            return self._value
        return tk.Canvas.cget(self, key)

    def set_color(self, color_key: str) -> None:
        self._color = color_key
        self.redraw()


class DropZone(_KitCanvas):
    """Tıklanarak dosya seçilen önizleme alanı (tk.Label config uyumlu: image/text)."""

    def __init__(self, parent, command=None, surface="card", height=200, text=""):
        self._command = command
        self._text = text
        self._image = None
        self._hover = False
        super().__init__(parent, surface=surface, height=UIKit.S(height), cursor="hand2")
        self.bind("<Configure>", lambda e: self.redraw())
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<ButtonRelease-1>", lambda e: self._command() if callable(self._command) else None)

    def _set_hover(self, v):
        self._hover = v
        self.redraw()

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        w, h = self.winfo_width(), self.winfo_height()
        if w <= 2 or h <= 2:
            return
        fill = mix_color(p["input"], p["accent"], 0.06) if self._hover else p["input"]
        self._rrect(0, 0, w, h, UIKit.S(10), fill, p["accent"] if self._hover else p["border"], 1)
        if self._image is not None:
            self.create_image(w / 2, h / 2, image=self._image, anchor="center")
            return
        ifont = UIKit.icon_font(22)
        cy = h / 2
        if ifont:
            self.create_text(w / 2, cy - UIKit.S(16), text=ICONS["photo"], font=ifont,
                             fill=p["accent"] if self._hover else p["dim"])
            cy += UIKit.S(14)
        self.create_text(w / 2, cy, text=self._text.replace("\n", " "), font=UIKit.font(9, "semibold"),
                         fill=p["fg"] if self._hover else p["muted"], justify="center", width=max(40, w - UIKit.S(30)))

    def configure(self, cnf=None, **kw):
        if cnf:
            kw.update(cnf)
        changed = False
        if "image" in kw:
            img = kw.pop("image")
            self._image = img if img not in ("", None) else None
            changed = True
        if "text" in kw:
            self._text = str(kw.pop("text") or "")
            changed = True
        for k in ("width", "height", "bg", "fg", "font", "relief", "bd"):
            kw.pop(k, None)
        if kw:
            tk.Canvas.configure(self, **kw)
        if changed:
            self.redraw()

    config = configure


class FlowFrame(tk.Frame):
    """Çocuklarını genişliğe göre satır satır dizen (wrap) çerçeve."""

    def __init__(self, parent, hgap=6, vgap=6, **kw):
        super().__init__(parent, **kw)
        self._items = []
        self._hgap, self._vgap = UIKit.S(hgap), UIKit.S(vgap)
        self._last_w = None
        self._pending = False
        self.bind("<Configure>", self._on_conf)

    def add(self, widget, gap_before: int = 0, group_start: bool = False):
        widget._flow_gap = UIKit.S(gap_before)
        widget._flow_group = bool(group_start)
        self._items.append(widget)
        self.refresh()
        return widget

    def _on_conf(self, e):
        if e.width != self._last_w:
            self._last_w = e.width
            self.refresh()

    def refresh(self):
        if not self._pending:
            self._pending = True
            self.after_idle(self._relayout)

    def set_hidden(self, widget, hidden: bool) -> None:
        widget._flow_hidden = bool(hidden)
        self.refresh()

    def _relayout(self):
        self._pending = False
        try:
            width = self.winfo_width()
        except tk.TclError:
            return
        if width <= 1:
            width = 10 ** 6
        visible = []
        for w in self._items:
            try:
                if not w.winfo_exists():
                    continue
            except tk.TclError:
                continue
            if getattr(w, "_flow_hidden", False):
                w.place_forget()
                continue
            visible.append(w)
        rows, cur, x = [], [], 0
        for idx, w in enumerate(visible):
            rw, rh = w.winfo_reqwidth(), w.winfo_reqheight()
            gap = getattr(w, "_flow_gap", 0)
            if cur and getattr(w, "_flow_group", False):
                # grup (ör. "Platformlar" + çipler) bu satıra sığmıyorsa bütün halde alta geçsin
                group_w = gap
                for nxt in visible[idx:]:
                    if nxt is not w and getattr(nxt, "_flow_group", False):
                        break
                    group_w += nxt.winfo_reqwidth() + self._hgap
                if x + group_w - self._hgap > width and group_w - gap <= width:
                    rows.append(cur)
                    cur, x, gap = [], 0, 0
            if cur and x + gap + rw > width:
                rows.append(cur)
                cur, x, gap = [], 0, 0
            x += gap
            cur.append((w, x, rw, rh))
            x += rw + self._hgap
        if cur:
            rows.append(cur)
        y = 0
        for row in rows:
            row_h = max(rh for _, _, _, rh in row)
            for w, wx, _rw, rh in row:
                w.place(x=wx, y=y + (row_h - rh) // 2)  # satır içinde dikey ortala
            y += row_h + self._vgap
        total_h = max(1, y - self._vgap if rows else 1)
        try:
            if int(self.cget("height")) != total_h:
                self.configure(height=total_h)
        except tk.TclError:
            pass


class ScrollableFrame(tk.Frame):
    """Dikey kaydırılabilir içerik alanı; içerik sığarsa kaydırma çubuğu gizlenir."""

    def __init__(self, parent, surface="bg"):
        super().__init__(parent, bd=0, highlightthickness=0, bg=UIKit.color(surface))
        self._surface = surface
        self.canvas = tk.Canvas(self, bd=0, highlightthickness=0, bg=UIKit.color(surface))
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview, style="Page.Vertical.TScrollbar")
        self.body = tk.Frame(self.canvas, bd=0, highlightthickness=0, bg=UIKit.color(surface))
        self._win = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self._vsb_shown = False
        self.body.bind("<Configure>", lambda e: self._update_region())
        self.canvas.bind("<Configure>", self._on_canvas_conf)
        UIKit.register(self)

    def _on_canvas_conf(self, e):
        self.canvas.itemconfigure(self._win, width=e.width)
        self._update_region()

    def _update_region(self):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        need = self.body.winfo_reqheight() > self.canvas.winfo_height() + 1
        if need and not self._vsb_shown:
            self.vsb.pack(side="right", fill="y")
            self._vsb_shown = True
        elif not need and self._vsb_shown:
            self.vsb.pack_forget()
            self._vsb_shown = False
            self.canvas.yview_moveto(0)

    def scroll_wheel(self, delta):
        if self._vsb_shown:
            self.canvas.yview_scroll(int(-delta / 120) or (-1 if delta > 0 else 1), "units")

    def theme_refresh(self):
        c = UIKit.color(self._surface)
        self.configure(bg=c)
        self.canvas.configure(bg=c)
        self.body.configure(bg=c)


class Tooltip:
    """Fare üzerinde beklerken küçük ipucu balonu."""

    def __init__(self, widget, text, delay=550):
        self.widget, self.text, self.delay = widget, text, delay
        self._job = None
        self._tip = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _e=None):
        self._cancel()
        self._job = self.widget.after(self.delay, self._show)

    def _cancel(self):
        if self._job:
            try:
                self.widget.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None

    def _show(self):
        self._job = None
        text = self.text() if callable(self.text) else self.text
        if not text:
            return
        p = UIKit.palette
        try:
            x = self.widget.winfo_rootx() + self.widget.winfo_width() // 2
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + UIKit.S(6)
            self._tip = tk.Toplevel(self.widget)
            self._tip.wm_overrideredirect(True)
            self._tip.attributes("-topmost", True)
            frame = tk.Frame(self._tip, bg=p["raised"], highlightthickness=1, highlightbackground=p["border"])
            frame.pack()
            tk.Label(frame, text=text, bg=p["raised"], fg=p["fg"], font=UIKit.font(9),
                     padx=UIKit.S(9), pady=UIKit.S(5)).pack()
            self._tip.update_idletasks()
            self._tip.geometry(f"+{x - self._tip.winfo_width() // 2}+{y}")
        except tk.TclError:
            self._tip = None

    def _hide(self, _e=None):
        self._cancel()
        if self._tip is not None:
            try:
                self._tip.destroy()
            except tk.TclError:
                pass
            self._tip = None



# ── v12 design tokens (navy / blue identity kept, refined surfaces) ───────────
THEMES["dark"].update({
    "bg": "#0a0c12", "panel": "#0e1119", "card": "#141824", "input": "#0f121b",
    "border": "#232a3b", "fg": "#e9eef6", "muted": "#97a3b8", "dim": "#5f6b80",
    "accent": "#3b82f6", "cyan": "#22b8d8", "green": "#10b981", "red": "#ef4444",
    "amber": "#f59e0b", "purple": "#8b5cf6", "tree_sel": "#1c2840",
})
THEMES["light"].update({
    "bg": "#f3f5f9", "panel": "#ffffff", "card": "#ffffff", "input": "#f5f7fb",
    "border": "#e1e6ef", "fg": "#0f172a", "muted": "#526079", "dim": "#8a95a8",
    "accent": "#2563eb", "cyan": "#0891b2", "green": "#059669", "red": "#dc2626",
    "amber": "#d97706", "purple": "#7c3aed", "tree_sel": "#e3ecff",
})
APP_VERSION = "v13.1"
import importlib.util  # noqa: E402  (PySocks varlık kontrolü)


class RoundedCard(_KitCanvas):
    """Yuvarlak köşeli kart. İçerik .body çerçevesine eklenir.

    expand=False: kart yüksekliği içeriğe göre ayarlanır (pack fill=x için).
    expand=True : içerik kartın tamamını doldurur (pack fill=both için).
    """

    def __init__(self, parent, surface="bg", fill="card", radius=14, pad=16, expand=False, border=None, fit_width=False):
        S = UIKit.S
        self._fill = fill
        self._border = border
        self._radius = S(radius)
        if isinstance(pad, (tuple, list)):
            l, t, r, b = (pad + pad)[:4] if len(pad) == 2 else pad
        else:
            l = t = r = b = pad
        self._pl, self._pt, self._pr, self._pb = S(l), S(t), S(r), S(b)
        self._expand = expand
        self._fit_width = fit_width
        self._job = None
        # Başlangıç boyutu içeriğin en az 1px görünmesini sağlamalı; aksi halde Tk pencere
        # öğesini map etmez, <Configure> hiç gelmez ve kart yüksekliği çöker.
        super().__init__(parent, surface=surface, width=self._pl + self._pr + 4, height=self._pt + self._pb + 4)
        self.body = tk.Frame(self, bg=UIKit.color(fill), bd=0, highlightthickness=0)
        self._win = self.create_window(self._pl, self._pt, window=self.body, anchor="nw")
        self.bind("<Configure>", self._on_conf)
        self.body.bind("<Configure>", self._on_body_conf)

    def _on_conf(self, e):
        self.itemconfigure(self._win, width=max(1, e.width - self._pl - self._pr))
        if self._expand:
            self.itemconfigure(self._win, height=max(1, e.height - self._pt - self._pb))
        self._schedule()

    def _on_body_conf(self, _e):
        if self._expand and not self._fit_width:
            return
        want_h = self.body.winfo_reqheight() + self._pt + self._pb
        kw = {}
        if not self._expand and int(tk.Canvas.cget(self, "height")) != want_h:
            kw["height"] = want_h
        if self._fit_width:
            want_w = self.body.winfo_reqwidth() + self._pl + self._pr
            if int(tk.Canvas.cget(self, "width")) != want_w:
                kw["width"] = want_w
        if kw:
            tk.Canvas.configure(self, **kw)

    def _schedule(self):
        if self._job is None:
            self._job = self.after_idle(self._do_redraw)

    def _do_redraw(self):
        self._job = None
        try:
            if self.winfo_exists():
                self.redraw()
        except tk.TclError:
            pass

    def redraw(self):
        self.delete("bg")
        self._imgs = []
        w, h = self.winfo_width(), self.winfo_height()
        if w < 4 or h < 4:
            return
        border = UIKit.color(self._border) if self._border else None
        self._rrect(0, 0, w, h, self._radius, UIKit.color(self._fill), border, 1, tags=("bg",))
        self.tag_lower("bg")

    def theme_refresh(self):
        tk.Canvas.configure(self, bg=UIKit.color(self._surface))
        self.body.configure(bg=UIKit.color(self._fill))
        self.redraw()


class IconBadge(_KitCanvas):
    """Renkli yuvarlak zemin üzerinde ikon (stat kartları, başlıklar)."""

    def __init__(self, parent, icon, color="accent", surface="card", size=38, icon_size=13, shape="round"):
        self._icon, self._color, self._shape = icon, color, shape
        self._size = UIKit.S(size)
        self._icon_size = icon_size
        super().__init__(parent, surface=surface, width=self._size, height=self._size)
        self.redraw()

    def set_color(self, color):
        self._color = color
        self.redraw()

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        col = UIKit.color(self._color)
        surf = UIKit.color(self._surface)
        r = self._size // 2 if self._shape == "round" else UIKit.S(10)
        self._rrect(0, 0, self._size, self._size, r, mix_color(surf, col, 0.16 if p["is_dark"] else 0.12))
        ch = UIKit.icon(self._icon)
        if ch:
            self.create_text(self._size / 2, self._size / 2 + 1, text=ch, font=UIKit.icon_font(self._icon_size), fill=col)


# ── Signature XR logo (XyronCenter tarzı: siyah zemin, beyaz fırça yazı) ─────
import math  # noqa: E402
try:
    from PIL import ImageFont  # noqa: E402
except Exception:  # Pillow yoksa logo düz metin olarak çizilir
    ImageFont = None
_XR_FONTS_DIR = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")


def _xr_logo_font(px: int) -> object:
    for name in ("segoescb.ttf", "segoesc.ttf", "segoeprb.ttf", "segoeuib.ttf"):
        path = os.path.join(_XR_FONTS_DIR, name)
        if os.path.exists(path):
            return ImageFont.truetype(path, px)
    return ImageFont.load_default()


def _xr_swoosh(draw, n, y_base, x0, x1, thick, color):
    """Tapered brush underline: a quadratic curve whose width shrinks to a point."""
    pts_top, pts_bot = [], []
    cx, cy = (x0 + x1) / 2, y_base + n * 0.035
    steps = 80
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * x0 + 2 * (1 - t) * t * cx + t ** 2 * x1
        y = (1 - t) ** 2 * (y_base + n * 0.02) + 2 * (1 - t) * t * cy + t ** 2 * (y_base - n * 0.055)
        dx = 2 * (1 - t) * (cx - x0) + 2 * t * (x1 - cx)
        dy = 2 * (1 - t) * (cy - (y_base + n * 0.02)) + 2 * t * ((y_base - n * 0.055) - cy)
        length = math.hypot(dx, dy) or 1.0
        nx, ny = -dy / length, dx / length
        w = thick * (math.sin(math.pi * min(1.0, t * 1.15)) ** 0.8) * (1 - 0.65 * t) + n * 0.002
        pts_top.append((x + nx * w / 2, y + ny * w / 2))
        pts_bot.append((x - nx * w / 2, y - ny * w / 2))
    draw.polygon(pts_top + pts_bot[::-1], fill=color)


def render_xr_logo(size: int, swoosh: bool = True, radius_ratio: float = 0.0, slant: float = -6.0,
                   bg=(0, 0, 0, 255), fg=(255, 255, 255, 255), small: bool = False) -> Image.Image:
    """Return an RGBA logo image of `size` px. Rendered at 4x and downsampled for clean edges."""
    ss = 4
    n = size * ss
    # letters on their own layer so they can be slanted like a handwritten signature
    layer = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    font = _xr_logo_font(int(n * (0.72 if small else (0.56 if swoosh else 0.60))))
    stroke = int(n * 0.022) if small else 0  # küçük boyutta okunabilirlik için kalınlaştır
    kern = -int(n * (0.07 if small else 0.045))  # letters slightly overlap -> written in one go
    bx = d.textbbox((0, 0), "X", font=font)
    br = d.textbbox((0, 0), "R", font=font)
    w_x, w_r = bx[2] - bx[0], br[2] - br[0]
    total = w_x + w_r + kern
    top = min(bx[1], br[1])
    height = max(bx[3], br[3]) - top
    x0 = (n - total) / 2
    y0 = (n - height) / 2 - (n * 0.05 if swoosh else 0) - top
    d.text((x0 - bx[0], y0), "X", font=font, fill=fg, stroke_width=stroke, stroke_fill=fg)
    d.text((x0 + w_x + kern - br[0], y0), "R", font=font, fill=fg, stroke_width=stroke, stroke_fill=fg)
    if swoosh:
        base = y0 + top + height + n * 0.035
        _xr_swoosh(d, n, base, n * 0.12, n * 0.89, n * 0.065, fg)
    if slant:
        layer = layer.rotate(-slant, resample=Image.Resampling.BICUBIC, center=(n / 2, n / 2))

    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    bg_layer = Image.new("RGBA", (n, n), bg)
    if radius_ratio > 0:
        mask = Image.new("L", (n, n), 0)
        ImageDraw.Draw(mask).rounded_rectangle((0, 0, n - 1, n - 1), radius=int(n * radius_ratio), fill=255)
        img.paste(bg_layer, (0, 0), mask)
    else:
        img.paste(bg_layer, (0, 0))
    img = Image.alpha_composite(img, layer)
    if radius_ratio > 0:  # keep letters inside the rounded tile
        img.putalpha(Image.composite(img.getchannel("A"), Image.new("L", (n, n), 0), mask))
    return img.resize((size, size), Image.Resampling.LANCZOS)




class BrandMark(_KitCanvas):
    """İmza tarzı 'XR' logosu: siyah zemin üstüne beyaz fırça yazı."""

    def __init__(self, parent, surface="panel", size=40):
        self._size = UIKit.S(size)
        super().__init__(parent, surface=surface, width=self._size, height=self._size)
        self.redraw()

    def _logo(self):
        key = ("xr_logo", self._size)
        cached = _AARender.cache.get(key)
        if cached is None:
            img = render_xr_logo(self._size, swoosh=self._size >= 40, radius_ratio=0.22,
                                 slant=-6.0 if self._size >= 40 else 0.0, small=self._size < 40)
            cached = ImageTk.PhotoImage(img)
            _AARender.cache[key] = cached
        return cached

    def redraw(self):
        self.delete("all")
        self._imgs = []
        s = self._size
        if _AA_SUPPORT and ImageFont is not None:
            try:
                img = self._logo()
                self._imgs.append(img)
                self.create_image(0, 0, image=img, anchor="nw")
                return
            except Exception:
                pass
        self._rrect(0, 0, s, s, UIKit.S(10), "#000000")
        self.create_text(s / 2, s / 2, text="XR", font=("Segoe Script", 12, "bold"), fill="#ffffff")


class SidebarItem(_KitCanvas):
    """Kenar çubuğu menü öğesi: ikon + metin + isteğe bağlı rozet."""

    def __init__(self, parent, text, icon, command=None, surface="panel"):
        self._text, self._icon, self._command = text, icon, command
        self._active = self._hover = False
        self._badge = ""
        self._h = UIKit.S(42)
        super().__init__(parent, surface=surface, height=self._h, cursor="hand2", takefocus=1)
        for seq, fn in (("<Enter>", lambda e: self._set_hover(True)), ("<Leave>", lambda e: self._set_hover(False)),
                        ("<ButtonRelease-1>", lambda e: self._invoke()), ("<Return>", lambda e: self._invoke()),
                        ("<Configure>", lambda e: self.redraw())):
            self.bind(seq, fn)

    def _set_hover(self, v):
        self._hover = v
        self.redraw()

    def _invoke(self):
        if callable(self._command):
            self._command()

    def set_active(self, v):
        if self._active != bool(v):
            self._active = bool(v)
            self.redraw()

    def set_text(self, text):
        self._text = text
        self.redraw()

    def set_icon(self, icon):
        self._icon = icon
        self.redraw()

    def set_badge(self, text):
        self._badge = str(text or "")
        self.redraw()

    def redraw(self):
        self.delete("all")
        self._imgs = []
        S = UIKit.S
        p = UIKit.palette
        w = self.winfo_width()
        if w < 20:
            return
        surf = UIKit.color(self._surface)
        mx = S(12)
        if self._active:
            self._rrect(mx, S(2), w - 2 * mx, self._h - S(4), S(10), p["accent_soft"])
            self._rrect(0, S(11), S(4), self._h - S(22), S(2), p["accent"])
            fg, icon_fg = p["accent_text"], p["accent_text"]
        elif self._hover:
            self._rrect(mx, S(2), w - 2 * mx, self._h - S(4), S(10), mix_color(surf, p["fg"], 0.06))
            fg, icon_fg = p["fg"], p["fg"]
        else:
            fg, icon_fg = p["muted"], p["dim"]
        ch = UIKit.icon(self._icon)
        x = mx + S(16)
        if ch:
            self.create_text(x, self._h / 2 + 1, text=ch, font=UIKit.icon_font(12), fill=icon_fg, anchor="w")
            x += S(30)
        self.create_text(x, self._h / 2, text=self._text, font=UIKit.font(10, "semibold"), fill=fg, anchor="w")
        if self._badge:
            f = UIKit.font(8, "semibold")
            tw = UIKit.fontobj(f).measure(self._badge) + S(14)
            bh = S(20)
            bx = w - mx - S(10) - tw
            self._rrect(bx, (self._h - bh) // 2, tw, bh, bh // 2,
                        p["accent"] if self._active else mix_color(surf, p["fg"], 0.10))
            self.create_text(bx + tw / 2, self._h / 2, text=self._badge, font=f,
                             fill="#ffffff" if self._active else p["muted"])


class Dropdown(_KitCanvas):
    """Yuvarlak, temalı açılır seçim kutusu (ttk.Combobox API'si ile uyumlu)."""

    def __init__(self, parent, values, width_chars=20, surface="card", fill="input", font_size=10, command=None):
        self._values = [str(v) for v in values]
        self._index = -1
        self._text = ""
        self._state = "normal"
        self._hover = self._focus = False
        self._command = command
        self._popup = None
        self._closed_at = 0.0
        self._fill = fill
        self._font = UIKit.font(font_size)
        fo = UIKit.fontobj(self._font)
        self._h = fo.metrics("linespace") + UIKit.S(16)
        super().__init__(parent, surface=surface, cursor="hand2", takefocus=1,
                         width=fo.measure("0") * width_chars + UIKit.S(46), height=self._h)
        for seq, fn in (("<Configure>", lambda e: self.redraw()), ("<Enter>", lambda e: self._set_hover(True)),
                        ("<Leave>", lambda e: self._set_hover(False)), ("<ButtonRelease-1>", lambda e: self._toggle()),
                        ("<Key-space>", lambda e: self._toggle()), ("<Return>", lambda e: self._toggle()),
                        ("<Down>", lambda e: self._step(1)), ("<Up>", lambda e: self._step(-1)),
                        ("<FocusIn>", lambda e: self._set_focus(True)), ("<FocusOut>", lambda e: self._set_focus(False))):
            self.bind(seq, fn)
        self.bind("<Destroy>", lambda e: self._close() if e.widget is self else None, add="+")

    # ── combobox-compatible API ──
    def get(self):
        return self._text

    def set(self, text):
        text = str(text)
        self._text = text
        self._index = self._values.index(text) if text in self._values else -1
        self.redraw()

    def current(self, index=None):
        if index is None:
            return self._index
        if 0 <= index < len(self._values):
            self._index = index
            self._text = self._values[index]
            self.redraw()
        return self._index

    def configure(self, cnf=None, **kw):
        if cnf is None and not kw:
            return tk.Canvas.configure(self)
        if cnf:
            kw.update(cnf)
        if "values" in kw:
            self._values = [str(v) for v in kw.pop("values")]
            self._index = self._values.index(self._text) if self._text in self._values else -1
        if "state" in kw:
            st = str(kw.pop("state"))
            self._state = "disabled" if st == "disabled" else "normal"
            tk.Canvas.configure(self, cursor="hand2" if self._state == "normal" else "arrow")
        for k in ("font", "width", "style"):
            kw.pop(k, None)
        if kw:
            tk.Canvas.configure(self, **kw)
        self.redraw()

    config = configure

    def __setitem__(self, key, value):
        self.configure({key: value})

    def __getitem__(self, key):
        return self.cget(key)

    def cget(self, key):
        if key == "values":
            return tuple(self._values)
        if key == "state":
            return self._state
        return tk.Canvas.cget(self, key)

    # ── behaviour ──
    def _set_hover(self, v):
        self._hover = v and self._state == "normal"
        self.redraw()

    def _set_focus(self, v):
        self._focus = v
        self.redraw()

    def _step(self, delta):
        if self._state != "normal" or not self._values:
            return
        idx = max(0, min(len(self._values) - 1, (self._index if self._index >= 0 else -1) + delta))
        if idx != self._index:
            self._select(idx)

    def _select(self, idx):
        self.current(idx)
        self.event_generate("<<ComboboxSelected>>")
        if callable(self._command):
            self._command(idx)

    def _toggle(self):
        if self._popup is not None:
            self._close()
            return
        if time.time() - self._closed_at < 0.25:
            return
        self._open()

    def _open(self):
        if self._state != "normal" or not self._values:
            return
        p = UIKit.palette
        S = UIKit.S
        top = tk.Toplevel(self)
        top.withdraw()  # konumlanana kadar gizli: sol üstte titreme olmasın
        top.wm_overrideredirect(True)
        top.attributes("-topmost", True)
        top.configure(bg=p["border"])
        inner = tk.Frame(top, bg=p["raised"], padx=S(4), pady=S(4))
        inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self._rows = []
        for i, v in enumerate(self._values):
            row = tk.Label(inner, text=("✓  " if i == self._index else "     ") + v, anchor="w", padx=S(10), pady=S(7),
                           font=self._font, cursor="hand2")
            row.pack(fill=tk.X)
            row.bind("<Enter>", lambda e, idx=i: self._highlight(idx))
            row.bind("<ButtonRelease-1>", lambda e, idx=i: self._choose(idx))
            self._rows.append(row)
        self._hl = self._index if self._index >= 0 else 0
        self._paint_rows()
        top.update_idletasks()
        w = max(self.winfo_width(), inner.winfo_reqwidth() + 2)
        h = inner.winfo_reqheight() + 2
        x = self.winfo_rootx()
        y = self.winfo_rooty() + self.winfo_height() + S(4)
        if y + h > self.winfo_screenheight() - S(40):
            y = self.winfo_rooty() - h - S(4)
        top.geometry(f"{w}x{h}+{x}+{y}")
        top.deiconify()
        top.bind("<Escape>", lambda e: self._close())
        top.bind("<Up>", lambda e: self._highlight(max(0, self._hl - 1)))
        top.bind("<Down>", lambda e: self._highlight(min(len(self._rows) - 1, self._hl + 1)))
        top.bind("<Return>", lambda e: self._choose(self._hl))
        top.bind("<space>", lambda e: self._choose(self._hl))
        top.bind("<FocusOut>", lambda e: self.after(80, self._close_if_unfocused))
        self._click_bind = self.winfo_toplevel().bind("<Button-1>", self._on_root_click, add="+")
        self._popup = top
        top.focus_force()
        self._poll_job = self.after(250, self._poll_foreground)

    def _paint_rows(self):
        p = UIKit.palette
        for i, row in enumerate(self._rows):
            sel = i == self._index
            hot = i == self._hl
            bg = p["accent_soft"] if sel else (mix_color(p["raised"], p["fg"], 0.07) if hot else p["raised"])
            row.configure(bg=bg, fg=p["accent_text"] if sel else p["fg"])

    def _highlight(self, idx):
        if self._popup is not None:
            self._hl = idx
            self._paint_rows()

    def _choose(self, idx):
        self._close()
        self._select(idx)

    def _on_root_click(self, e):
        """Uygulama içinde popup dışına (odak almayan alanlar dahil) tıklanınca kapat."""
        if self._popup is None:
            return
        w = str(e.widget)
        if w.startswith(str(self._popup)) or w == str(self):
            return
        self._close()

    def _app_is_foreground(self) -> bool:
        try:
            fg = ctypes.windll.user32.GetForegroundWindow()
            pid = ctypes.c_ulong()
            ctypes.windll.user32.GetWindowThreadProcessId(fg, ctypes.byref(pid))
            return pid.value == os.getpid()
        except Exception:
            return True

    def _poll_foreground(self):
        """Kullanıcı başka uygulamaya geçerse topmost popup ekranda asılı kalmasın."""
        self._poll_job = None
        if self._popup is None:
            return
        if not self._app_is_foreground():
            self._close()
            return
        self._poll_job = self.after(250, self._poll_foreground)

    def _close_if_unfocused(self):
        if self._popup is None:
            return
        try:
            f = self._popup.focus_get()
        except (KeyError, tk.TclError):
            f = None
        if f is None or not str(f).startswith(str(self._popup)) or not self._app_is_foreground():
            self._close()

    def _close(self):
        if self._popup is None:
            return
        try:
            self._popup.destroy()
        except tk.TclError:
            pass
        self._popup = None
        self._rows = []
        self._closed_at = time.time()
        if getattr(self, "_poll_job", None):
            try:
                self.after_cancel(self._poll_job)
            except tk.TclError:
                pass
            self._poll_job = None
        bind_id = getattr(self, "_click_bind", None)
        if bind_id:
            try:
                self.winfo_toplevel().unbind("<Button-1>", bind_id)
            except tk.TclError:
                pass
            self._click_bind = None
        try:
            self.redraw()
        except tk.TclError:
            pass

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        S = UIKit.S
        w = max(self.winfo_width(), int(tk.Canvas.cget(self, "width")))
        if self.winfo_width() > 1:
            w = self.winfo_width()
        dis = self._state == "disabled"
        fill = UIKit.color(self._fill)
        if dis:
            fill = mix_color(fill, UIKit.color(self._surface), 0.5)
        border = p["accent"] if (self._focus or self._popup is not None) else (p["border_strong"] if self._hover else p["border"])
        self._rrect(0, 0, w, self._h, S(8), fill, border, 1)
        text = self._text
        fo = UIKit.fontobj(self._font)
        avail = w - S(44)
        if fo.measure(text) > avail:
            while text and fo.measure(text + "…") > avail:
                text = text[:-1]
            text += "…"
        self.create_text(S(12), self._h / 2, text=text, font=self._font, fill=p["dim"] if dis else p["fg"], anchor="w")
        chev = "\uE70D" if UIKit.icon_family else "▾"
        self.create_text(w - S(16), self._h / 2 + 1, text=chev, font=UIKit.icon_font(8) or self._font,
                         fill=p["dim"] if dis else p["muted"])


class Segmented(_KitCanvas):
    """Segment kontrol (sekme/filtre). Combobox API'sinin current/get/set kısmıyla uyumlu."""

    def __init__(self, parent, values, surface="card", command=None, font_size=9, fill="input"):
        self._values = [str(v) for v in values]
        self._index = 0
        self._state = "normal"
        self._hover = -1
        self._command = command
        self._fill = fill
        self._font = UIKit.font(font_size, "semibold")
        super().__init__(parent, surface=surface, cursor="hand2")
        self.bind("<Motion>", self._on_motion)
        self.bind("<Leave>", lambda e: self._set_hover(-1))
        self.bind("<ButtonRelease-1>", self._on_click)
        self._layout()

    def _layout(self):
        S = UIKit.S
        fo = UIKit.fontobj(self._font)
        self._pad = S(3)
        self._seg_w = [fo.measure(v) + S(26) for v in self._values]
        self._h = fo.metrics("linespace") + S(14)
        total = sum(self._seg_w) + self._pad * 2
        tk.Canvas.configure(self, width=total, height=self._h + self._pad * 2)
        self.redraw()

    def _index_at(self, x):
        cx = self._pad
        for i, w in enumerate(self._seg_w):
            if cx <= x < cx + w:
                return i
            cx += w
        return -1

    def _on_motion(self, e):
        self._set_hover(self._index_at(e.x))

    def _set_hover(self, i):
        if self._hover != i:
            self._hover = i
            self.redraw()

    def _on_click(self, e):
        if self._state != "normal":
            return
        i = self._index_at(e.x)
        if i >= 0 and i != self._index:
            self._index = i
            self.redraw()
            self.event_generate("<<ComboboxSelected>>")
            if callable(self._command):
                self._command(i)

    def current(self, index=None):
        if index is None:
            return self._index
        if 0 <= index < len(self._values):
            self._index = index
            self.redraw()
        return self._index

    def get(self):
        return self._values[self._index] if 0 <= self._index < len(self._values) else ""

    def set(self, text):
        if str(text) in self._values:
            self._index = self._values.index(str(text))
            self.redraw()

    def configure(self, cnf=None, **kw):
        if cnf is None and not kw:
            return tk.Canvas.configure(self)
        if cnf:
            kw.update(cnf)
        relayout = False
        if "values" in kw:
            self._values = [str(v) for v in kw.pop("values")]
            self._index = max(0, min(self._index, len(self._values) - 1)) if self._values else -1
            relayout = True
        if "state" in kw:
            self._state = "disabled" if str(kw.pop("state")) == "disabled" else "normal"
            tk.Canvas.configure(self, cursor="hand2" if self._state == "normal" else "arrow")
        for k in ("font", "width", "style"):
            kw.pop(k, None)
        if kw:
            tk.Canvas.configure(self, **kw)
        self._layout() if relayout else self.redraw()

    config = configure

    def __setitem__(self, key, value):
        self.configure({key: value})

    def cget(self, key):
        if key == "values":
            return tuple(self._values)
        if key == "state":
            return self._state
        return tk.Canvas.cget(self, key)

    def __getitem__(self, key):
        return self.cget(key)

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        S = UIKit.S
        total_w = sum(self._seg_w) + self._pad * 2
        total_h = self._h + self._pad * 2
        self._rrect(0, 0, total_w, total_h, S(10), UIKit.color(self._fill), p["border"], 1)
        x = self._pad
        dis = self._state == "disabled"
        for i, (v, w) in enumerate(zip(self._values, self._seg_w)):
            if i == self._index:
                self._rrect(x, self._pad, w, self._h, S(8), p["border"] if dis else p["accent"])
                fg = p["muted"] if dis else "#ffffff"
            elif i == self._hover and not dis:
                self._rrect(x, self._pad, w, self._h, S(8), mix_color(UIKit.color(self._fill), p["fg"], 0.07))
                fg = p["fg"]
            else:
                fg = p["dim"] if dis else p["muted"]
            self.create_text(x + w / 2, self._pad + self._h / 2, text=v, font=self._font, fill=fg)
            x += w


class ProgressRing(_KitCanvas):
    """Yüzde gösteren dairesel ilerleme halkası (progress['value'] uyumlu)."""

    def __init__(self, parent, surface="card", size=66, thickness=6, color="accent"):
        self._size = UIKit.S(size)
        self._th = UIKit.S(thickness)
        self._value = 0.0
        self._color = color
        super().__init__(parent, surface=surface, width=self._size, height=self._size)
        self.redraw()

    def set_color(self, color):
        self._color = color
        self.redraw()

    def __setitem__(self, key, value):
        if key == "value":
            try:
                self._value = max(0.0, min(100.0, float(value)))
            except (TypeError, ValueError):
                self._value = 0.0
            self.redraw()
        else:
            tk.Canvas.__setitem__(self, key, value)

    def __getitem__(self, key):
        if key == "value":
            return self._value
        return tk.Canvas.cget(self, key)

    def redraw(self):
        self.delete("all")
        self._imgs = []
        p = UIKit.palette
        s, t = self._size, self._th
        col = UIKit.color(self._color)
        if _AA_SUPPORT:
            ss = 4
            n = s * ss
            im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
            d = ImageDraw.Draw(im)
            box = (t * ss // 2, t * ss // 2, n - t * ss // 2 - 1, n - t * ss // 2 - 1)
            d.ellipse(box, outline=p["track"], width=t * ss)
            if self._value > 0:
                d.arc(box, start=-90, end=-90 + 360 * self._value / 100.0, fill=col, width=t * ss)
            img = ImageTk.PhotoImage(im.resize((s, s), Image.Resampling.LANCZOS))
            self._imgs.append(img)
            self.create_image(0, 0, image=img, anchor="nw")
        else:
            self.create_oval(t, t, s - t, s - t, outline=p["track"], width=t)
            if self._value > 0:
                self.create_arc(t, t, s - t, s - t, start=90, extent=-360 * self._value / 100.0 + 0.01,
                                style="arc", outline=col, width=t)
        self.create_text(s / 2, s / 2, text=f"{int(round(self._value))}%", font=UIKit.font(10, "semibold"), fill=p["fg"])


# ── Platform badges (generic lettered tiles — not logos) ─────────────────────
_PLATFORM_BADGES = {
    "Instagram": ("IG", "#d6336c"), "TikTok": ("TT", "#111827"), "Twitter (X)": ("X", "#1f2937"),
    "YouTube": ("YT", "#dc2626"), "Roblox": ("RB", "#475569"), "Steam": ("ST", "#1e3a5f"),
    "GitHub": ("GH", "#30363d"), "GitLab": ("GL", "#e2432a"), "Reddit": ("RD", "#ea580c"),
    "Telegram": ("TG", "#0284c7"), "Twitch": ("TW", "#7c3aed"), "Pinterest": ("PI", "#be123c"),
    "DockerHub": ("DH", "#1d63ed"), "Keybase": ("KB", "#2563eb"), "Bluesky": ("BS", "#0ea5e9"),
    "Mastodon": ("MA", "#6d28d9"), "SoundCloud": ("SC", "#f97316"), "Vimeo": ("VI", "#0891b2"),
    "Chess.com": ("CH", "#65a30d"), "Lichess": ("LI", "#57534e"), "Wikipedia": ("W", "#52525b"),
    "Spotify": ("SP", "#16a34a"), "Medium": ("ME", "#18181b"), "Linktree": ("LT", "#16a34a"),
}
_BADGE_FALLBACK = ["#2563eb", "#7c3aed", "#0891b2", "#059669", "#d97706", "#db2777", "#4f46e5", "#0d9488", "#b45309", "#9333ea"]
STATUS_TAG_COLORS = {
    "pinned_found": "green", "high_conf": "green", "med_conf": "amber", "low_conf": "accent",
    "not_found": "dim", "unverified_status": "amber", "rate_limited": "amber",
    "error_status": "red", "blocked_status": "red",
}


def _badge_spec(name: str) -> tuple:
    if name in _PLATFORM_BADGES:
        return _PLATFORM_BADGES[name]
    words = [w for w in re.split(r"[^A-Za-z0-9]+", name) if w]
    if len(words) >= 2:
        letters = (words[0][0] + words[1][0]).upper()
    else:
        letters = (name[:2] if name else "?").upper()
    color = _BADGE_FALLBACK[int(hashlib.md5(name.encode("utf-8")).hexdigest(), 16) % len(_BADGE_FALLBACK)]
    return letters, color


class Badges:
    """Treeview satırları için önbellekli küçük rozet görselleri."""
    cache: dict = {}
    _font_cache: dict = {}

    @classmethod
    def _font(cls, px):
        f = cls._font_cache.get(px)
        if f is None:
            try:
                from PIL import ImageFont
                for cand in ("segoeuib.ttf", "seguisb.ttf", "arialbd.ttf"):
                    path = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", cand)
                    if os.path.exists(path):
                        f = ImageFont.truetype(path, px)
                        break
                if f is None:
                    f = ImageFont.load_default()
            except Exception:
                f = None
            cls._font_cache[px] = f
        return f

    @classmethod
    def platform(cls, name: str, size: int, dot: Optional[str] = None, ring: Optional[str] = None):
        if not _AA_SUPPORT:
            return None
        key = ("p", name, size, dot, ring)
        img = cls.cache.get(key)
        if img is not None:
            return img
        letters, color = _badge_spec(name)
        ss = 4
        pad = max(2, size // 6)
        full = size + pad
        n, inner = full * ss, size * ss
        im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.rounded_rectangle((0, 0, inner - 1, inner - 1), radius=int(inner * 0.28), fill=color)
        font = cls._font(int(inner * (0.42 if len(letters) > 1 else 0.52)))
        if font is not None:
            bbox = d.textbbox((0, 0), letters, font=font)
            tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
            d.text(((inner - tw) / 2 - bbox[0], (inner - th) / 2 - bbox[1]), letters, font=font, fill="#ffffff")
        if dot:
            r = int(size * 0.27) * ss
            cx, cy = n - r - 1, n - r - 1
            ring_w = max(2, ss * 2)
            d.ellipse((cx - r - ring_w, cy - r - ring_w, cx + r + ring_w, cy + r + ring_w), fill=ring or "#000000")
            d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=dot)
        img = ImageTk.PhotoImage(im.resize((full, full), Image.Resampling.LANCZOS))
        cls.cache[key] = img
        return img

    @classmethod
    def dot(cls, color: str, size: int):
        if not _AA_SUPPORT:
            return None
        key = ("d", color, size)
        img = cls.cache.get(key)
        if img is not None:
            return img
        ss = 4
        n = size * ss
        im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
        r = int(n * 0.22)
        c = n // 2
        ImageDraw.Draw(im).ellipse((c - r, c - r, c + r, c + r), fill=color)
        img = ImageTk.PhotoImage(im.resize((size, size), Image.Resampling.LANCZOS))
        cls.cache[key] = img
        return img


def clean_status_text(text) -> str:
    """Durum metnindeki baştaki emoji/sembolleri ayıklar; korelasyon bilgisini sona ekler."""
    raw = str(text or "")
    linked = "🔗" in raw
    cleaned = strip_icon_prefix(raw.replace("📌", "").replace("🔗", ""))
    return cleaned + ("  ·  🔗" if linked else "")

UI_EXTRA_TRANSLATIONS = {
    "TR": {
        "nav_scan": "Kullanıcı Adı", "nav_photo": "Fotoğraf & EXIF", "nav_history": "Geçmiş", "nav_settings": "Ayarlar",
        "menu_label": "MENÜ", "prefs_label": "TERCİHLER", "app_tagline": "OSINT İstihbarat Paketi",
        "theme_to_light": "Açık Tema", "theme_to_dark": "Koyu Tema", "lang_name": "Türkçe",
        "page_scan_title": "Kullanıcı Adı Taraması", "page_scan_sub": "Hedef kullanıcı adını 6 temel platformda varyasyonlarıyla ya da 70+ global sitede tarayın.",
        "page_photo_title": "Fotoğraf & EXIF Analizi", "page_history_title": "Tarama Geçmişi",
        "page_history_sub": "Önceki taramaları inceleyin, filtreleyin veya yeniden taramaya gönderin.",
        "settings_title": "Ayarlar", "settings_footer_hint": "Değişiklikler kaydedildiğinde anında uygulanır.",
        "target_title": "Hedef kullanıcı adı", "ph_username": "örn. johndoe",
        "scope_label": "Kapsam", "depth_label": "Derinlik", "platforms_label": "Platformlar",
        "results_title": "Sonuçlar", "ph_search_table": "Sonuçlarda ara…", "ph_history_search": "Platform veya kullanıcı ara…",
        "stat_progress": "İLERLEME", "eta": "Kalan ~{} sn", "elapsed": "Geçen {} sn",
        "btn_copy_found": "Bulunanları Kopyala", "toast_copied_found": "{} profil bağlantısı panoya kopyalandı",
        "toast_no_found": "Kopyalanacak bulunan profil yok",
        "col_target": "Platform / Kullanıcı",
        "empty_scan_title": "Henüz sonuç yok", "empty_scan_hint": "Hedef kullanıcı adını yazıp Enter'a basın veya Taramayı Başlat'a tıklayın.",
        "empty_hist_title": "Bir tarama seçin", "empty_hist_hint": "Soldaki listeden bir taramayı seçerek sonuçlarını görüntüleyin.",
        "hist_col_target": "Hedef", "hist_col_date": "Tarih", "hist_col_found": "Bulunan",
        "hist_send": "Taramaya Gönder", "hist_meta": "{}  ·  {} sonuç  ·  {} bulundu",
        "detail_title": "Sonuç Detayı", "detail_url": "PROFİL BAĞLANTISI", "detail_display": "GÖRÜNEN AD",
        "detail_http": "HTTP DURUMU", "detail_score": "GÜVEN SKORU", "detail_rationale": "DOĞRULAMA GEREKÇESİ",
        "detail_reason": "ADAY TÜRETİMİ", "detail_open": "Aç", "detail_copy_url": "URL", "detail_copy_user": "Kullanıcı",
        "detail_dork": "Google Dork", "detail_roblox": "Roblox Detayı",
        "sec_appearance": "Görünüm & Dil", "sec_engine": "Tarama Motoru", "sec_network": "Ağ & Gizlilik", "sec_api": "API & Veri",
        "sec_appearance_sub": "Arayüz dili ve tema tercihi", "sec_engine_sub": "Varsayılan kapsam ve otomatik turlar",
        "sec_network_sub": "Proxy / Tor yönlendirmesi ve HTTP kimliği", "sec_api_sub": "Resmi API anahtarları ve yerel veri",
        "data_folder": "Yerel Veri Klasörü", "btn_open_folder": "Klasörü Aç",
        "toast_copied_url": "Bağlantı panoya kopyalandı", "toast_copied_user": "Kullanıcı adı panoya kopyalandı",
        "toast_copied": "Panoya kopyalandı", "toast_settings_saved": "Ayarlar kaydedildi ve uygulandı",
        "toast_upload_failed": "Görsel yüklenemedi, arama sayfası boş açıldı", "toast_uploading": "Görsel temizlenip yükleniyor…",
        "toast_report_saved": "Rapor kaydedildi", "toast_save_failed": "Kaydedilemedi: {}",
        "toast_scan_done": "Tarama tamamlandı: {} profil bulundu",
        "corr_status": "🔗 Olası Bağlantı (Heuristik): '{}' görünen adı {} platformda örtüşüyor (kesin kimlik kanıtı değildir) | ",
        "shortcut_hint": "F5 Tara  ·  Esc Durdur  ·  Ctrl+F Ara  ·  Ctrl+1-4 Sayfalar",
        "ph_actions": "Hızlı Aksiyonlar", "ph_analyzing": "Analiz ediliyor…", "ph_error": "Hata: {}", "ph_missing": "Dosya bulunamadı",
        "ph_preview": "Önizleme", "ph_file_card": "Dosya Bütünlüğü",
    },
    "EN": {
        "nav_scan": "Username", "nav_photo": "Photo & EXIF", "nav_history": "History", "nav_settings": "Settings",
        "menu_label": "MENU", "prefs_label": "PREFERENCES", "app_tagline": "OSINT Intelligence Suite",
        "theme_to_light": "Light Theme", "theme_to_dark": "Dark Theme", "lang_name": "English",
        "page_scan_title": "Username Scan", "page_scan_sub": "Scan a target username with variations on 6 core platforms or across 70+ global sites.",
        "page_photo_title": "Photo & EXIF Analysis", "page_history_title": "Scan History",
        "page_history_sub": "Review, filter or re-run your previous scans.",
        "settings_title": "Settings", "settings_footer_hint": "Changes are applied immediately after saving.",
        "target_title": "Target username", "ph_username": "e.g. johndoe",
        "scope_label": "Scope", "depth_label": "Depth", "platforms_label": "Platforms",
        "results_title": "Results", "ph_search_table": "Search results…", "ph_history_search": "Search platform or user…",
        "stat_progress": "PROGRESS", "eta": "~{} s left", "elapsed": "{} s elapsed",
        "btn_copy_found": "Copy Found", "toast_copied_found": "{} profile links copied to clipboard",
        "toast_no_found": "No found profiles to copy",
        "col_target": "Platform / User",
        "empty_scan_title": "No results yet", "empty_scan_hint": "Type a target username and press Enter or click Start Scan.",
        "empty_hist_title": "Select a scan", "empty_hist_hint": "Pick a scan from the list on the left to view its results.",
        "hist_col_target": "Target", "hist_col_date": "Date", "hist_col_found": "Found",
        "hist_send": "Send to Scan", "hist_meta": "{}  ·  {} results  ·  {} found",
        "detail_title": "Result Details", "detail_url": "PROFILE LINK", "detail_display": "DISPLAY NAME",
        "detail_http": "HTTP STATUS", "detail_score": "CONFIDENCE SCORE", "detail_rationale": "VERIFICATION RATIONALE",
        "detail_reason": "CANDIDATE DERIVATION", "detail_open": "Open", "detail_copy_url": "URL", "detail_copy_user": "User",
        "detail_dork": "Google Dork", "detail_roblox": "Roblox Details",
        "sec_appearance": "Appearance & Language", "sec_engine": "Scan Engine", "sec_network": "Network & Privacy", "sec_api": "API & Data",
        "sec_appearance_sub": "Interface language and theme", "sec_engine_sub": "Default scope and automatic cycles",
        "sec_network_sub": "Proxy / Tor routing and HTTP identity", "sec_api_sub": "Official API keys and local data",
        "data_folder": "Local Data Folder", "btn_open_folder": "Open Folder",
        "toast_copied_url": "Link copied to clipboard", "toast_copied_user": "Username copied to clipboard",
        "toast_copied": "Copied to clipboard", "toast_settings_saved": "Settings saved and applied",
        "toast_upload_failed": "Upload failed, search page opened empty", "toast_uploading": "Sanitizing and uploading image…",
        "toast_report_saved": "Report saved", "toast_save_failed": "Could not save: {}",
        "toast_scan_done": "Scan finished: {} profiles found",
        "corr_status": "🔗 Possible Link (Heuristic): display name '{}' overlaps on {} platforms (not proof of identity) | ",
        "shortcut_hint": "F5 Scan  ·  Esc Stop  ·  Ctrl+F Search  ·  Ctrl+1-4 Pages",
        "ph_actions": "Quick Actions", "ph_analyzing": "Analyzing…", "ph_error": "Error: {}", "ph_missing": "File does not exist",
        "ph_preview": "Preview", "ph_file_card": "File Integrity",
    },
    "RU": {
        "nav_scan": "Никнейм", "nav_photo": "Фото и EXIF", "nav_history": "История", "nav_settings": "Настройки",
        "menu_label": "МЕНЮ", "prefs_label": "ПАРАМЕТРЫ", "app_tagline": "Пакет OSINT-разведки",
        "theme_to_light": "Светлая тема", "theme_to_dark": "Тёмная тема", "lang_name": "Русский",
        "page_scan_title": "Поиск по никнейму", "page_scan_sub": "Поиск имени с вариациями на 6 основных платформах или на 70+ глобальных сайтах.",
        "page_photo_title": "Анализ фото и EXIF", "page_history_title": "История сканирований",
        "page_history_sub": "Просматривайте, фильтруйте или повторяйте прошлые сканирования.",
        "settings_title": "Настройки", "settings_footer_hint": "Изменения применяются сразу после сохранения.",
        "target_title": "Целевое имя пользователя", "ph_username": "напр. johndoe",
        "scope_label": "Охват", "depth_label": "Глубина", "platforms_label": "Платформы",
        "results_title": "Результаты", "ph_search_table": "Поиск в результатах…", "ph_history_search": "Поиск платформы или имени…",
        "stat_progress": "ПРОГРЕСС", "eta": "Осталось ~{} с", "elapsed": "Прошло {} с",
        "btn_copy_found": "Копировать найденные", "toast_copied_found": "Скопировано ссылок: {}",
        "toast_no_found": "Нет найденных профилей",
        "col_target": "Платформа / Имя",
        "empty_scan_title": "Пока нет результатов", "empty_scan_hint": "Введите имя и нажмите Enter или «Начать поиск».",
        "empty_hist_title": "Выберите сканирование", "empty_hist_hint": "Выберите сканирование слева, чтобы увидеть результаты.",
        "hist_col_target": "Цель", "hist_col_date": "Дата", "hist_col_found": "Найдено",
        "hist_send": "В поиск", "hist_meta": "{}  ·  результатов: {}  ·  найдено: {}",
        "detail_title": "Детали результата", "detail_url": "ССЫЛКА НА ПРОФИЛЬ", "detail_display": "ОТОБРАЖАЕМОЕ ИМЯ",
        "detail_http": "HTTP-СТАТУС", "detail_score": "ОЦЕНКА ДОСТОВЕРНОСТИ", "detail_rationale": "ОСНОВАНИЕ ПРОВЕРКИ",
        "detail_reason": "ПРОИСХОЖДЕНИЕ КАНДИДАТА", "detail_open": "Открыть", "detail_copy_url": "URL", "detail_copy_user": "Имя",
        "detail_dork": "Google Dork", "detail_roblox": "Детали Roblox",
        "sec_appearance": "Вид и язык", "sec_engine": "Движок сканирования", "sec_network": "Сеть и приватность", "sec_api": "API и данные",
        "sec_appearance_sub": "Язык интерфейса и тема", "sec_engine_sub": "Охват по умолчанию и автоциклы",
        "sec_network_sub": "Прокси / Tor и HTTP-идентификация", "sec_api_sub": "Официальные API-ключи и локальные данные",
        "data_folder": "Папка данных", "btn_open_folder": "Открыть папку",
        "toast_copied_url": "Ссылка скопирована", "toast_copied_user": "Имя пользователя скопировано",
        "toast_copied": "Скопировано", "toast_settings_saved": "Настройки сохранены и применены",
        "toast_upload_failed": "Загрузка не удалась, открыта пустая страница поиска", "toast_uploading": "Очистка и загрузка изображения…",
        "toast_report_saved": "Отчёт сохранён", "toast_save_failed": "Не удалось сохранить: {}",
        "toast_scan_done": "Сканирование завершено: найдено {}",
        "corr_status": "🔗 Возможная связь (эвристика): имя '{}' совпадает на {} платформах (не доказательство личности) | ",
        "shortcut_hint": "F5 Скан  ·  Esc Стоп  ·  Ctrl+F Поиск  ·  Ctrl+1-4 Страницы",
        "ph_actions": "Быстрые действия", "ph_analyzing": "Анализ…", "ph_error": "Ошибка: {}", "ph_missing": "Файл не найден",
        "ph_preview": "Предпросмотр", "ph_file_card": "Целостность файла",
    },
}
for _lang_code, _extra in UI_EXTRA_TRANSLATIONS.items():
    TRANSLATIONS.setdefault(_lang_code, {}).update(_extra)

LANG_LABELS = {"TR": "Türkçe (TR)", "EN": "English (EN)", "RU": "Русский (RU)"}

class PhotoOSINTPanel:
    def __init__(self, parent_frame: tk.Frame, app):
        self.parent = parent_frame
        self.app = app
        self.root = app.root

        self.current_file_path = None
        self.current_gps_coords = None
        self.current_gps_heading = None
        self.current_report_text = ""
        self.current_report = None
        self.current_thumb_bytes = None
        self.all_table_rows = []
        self.cached_uploaded_url = None
        self.cached_uploaded_file = None
        self.tk_thumb = None
        self.vars = {}
        self.field_title_labels = {}
        self.field_val_labels = {}
        self.card_titles = {}
        self.action_buttons = []

        self._build_ui()
        self.tree_exif = getattr(self, "tree", None)
        self.info_text = getattr(self, "forensic_text", None)

    def tr(self, key):
        return self.app.tr(key)

    def _build_ui(self):
        app = self.app
        S = UIKit.S
        if not PILLOW_SUPPORT:
            self.warn_box = app._card(self.parent, pad=(24, 22, 24, 22))
            self.warn_box.pack(fill=tk.X, pady=S(20))
            app._label(self.warn_box.body, "Pillow library is required for the Photo OSINT module.",
                       bg="card", fg="red", size=12, weight="semibold").pack(anchor="w")
            app._label(self.warn_box.body, "python -m pip install --upgrade Pillow pillow-heif exifread",
                       bg="card", fg="muted", font=("Consolas", 10)).pack(anchor="w", pady=(S(6), 0))
            return

        self.lbl_ph_title, self.lbl_ph_sub, actions = app._page_header(
            self.parent, self.tr("page_photo_title"), self.tr("ph_sub"))
        self.btn_load = ModernButton(actions, text=self.tr("ph_btn_load"), icon="folder", variant="primary",
                                     size="lg", surface="bg", command=self.select_image, tooltip="Ctrl+O")
        self.btn_load.pack(side=tk.RIGHT)
        self.top_bar = actions
        self.btn_bar = actions

        self.status_bar = app._frame(self.parent, "bg")
        self.status_bar.pack(fill=tk.X, side=tk.BOTTOM, pady=(S(10), 0))
        self.vars["status"] = tk.StringVar(value=self.tr("ph_status_ready"))
        self.lbl_status = app._label(self.status_bar, "", bg="bg", fg="muted", size=9, anchor="w")
        self.lbl_status.configure(textvariable=self.vars["status"])
        self.lbl_status.pack(fill=tk.X)

        self.main_body = app._frame(self.parent, "bg")
        self.main_body.pack(fill=tk.BOTH, expand=True)

        # ── left column (scrollable cards) ──
        self.left_col = app._frame(self.main_body, "bg", width=S(400))
        self.left_col.pack(side=tk.LEFT, fill=tk.Y, padx=(0, S(14)))
        self.left_col.pack_propagate(False)
        self.left_scroll = ScrollableFrame(self.left_col, surface="bg")
        self.left_scroll.pack(fill=tk.BOTH, expand=True)
        L = self.left_scroll.body
        wrap = S(330)

        self.card_top = app._card(L, pad=(18, 18, 18, 14))
        self.card_top.pack(fill=tk.X, pady=(0, S(12)), padx=(0, S(6)))
        tb = self.card_top.body
        self._card_header(tb, "picture", "ph_card_top", "accent")
        self.thumb_label = DropZone(tb, command=self.select_image, surface="card", height=200, text=self.tr("ph_wait"))
        self.thumb_label.pack(fill=tk.X, pady=(0, S(6)))
        self.top_inner = tb
        self.file_info_box = tb
        self._add_card_field(tb, "file_info", "ph_f_file", wrap=wrap)
        self._add_card_field(tb, "sha256", "ph_f_hash", wrap=wrap)
        self._add_card_field(tb, "strip_status", "ph_f_status", wrap=wrap, highlight=True)

        self.card_gps = app._card(L, pad=(18, 18, 18, 14))
        self.card_gps.pack(fill=tk.X, pady=(0, S(12)), padx=(0, S(6)))
        gb = self.card_gps.body
        self._card_header(gb, "pin", "ph_card_gps", "green")
        self._add_card_field(gb, "gps_decimal", "ph_f_coord", wrap=wrap, highlight=True)
        self._add_card_field(gb, "gps_dms", "ph_f_dms", wrap=wrap)
        self._add_card_field(gb, "gps_address", "ph_f_addr", wrap=wrap)
        self._add_card_field(gb, "gps_details", "ph_f_gps_ext", wrap=wrap)

        self.card_dev = app._card(L, pad=(18, 18, 18, 14))
        self.card_dev.pack(fill=tk.X, pady=(0, S(4)), padx=(0, S(6)))
        db = self.card_dev.body
        self._card_header(db, "camera", "ph_card_dev", "purple")
        self._add_card_field(db, "device_model", "ph_f_dev", wrap=wrap, highlight=True)
        self._add_card_field(db, "lens_software", "ph_f_sw", wrap=wrap)
        self._add_card_field(db, "datetime_orig", "ph_f_dt", wrap=wrap)
        self._add_card_field(db, "camera_settings", "ph_f_cam", wrap=wrap)
        self._add_card_field(db, "deep_trace", "ph_f_trace", wrap=wrap)

        # ── right column ──
        self.right_col = app._frame(self.main_body, "bg")
        self.right_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.action_card = app._card(self.right_col, pad=(20, 16, 20, 16))
        self.action_card.pack(fill=tk.X, pady=(0, S(12)))
        ab = self.action_card.body
        self.lbl_actions = app._section_label(ab, self.tr("ph_actions"))
        self.lbl_actions.pack(anchor="w", pady=(0, S(10)))
        self.action_flow = app._paint(FlowFrame(ab, hgap=8, vgap=8), bg="card")
        self.action_flow.pack(fill=tk.X)

        def _act(tr_key, icon, color, command):
            b = ModernButton(self.action_flow, text=self.tr(tr_key), icon=icon, variant="secondary",
                             surface="card", icon_color=color, command=command)
            b.configure(state=tk.DISABLED)
            b._tr_key = tr_key
            self.action_flow.add(b)
            self.action_buttons.append(b)
            return b

        self.btn_map = _act("ph_btn_map", "pin", "green", self.open_in_map)
        self.btn_map.bind("<Button-3>", self._show_map_menu)
        self.btn_street = _act("ph_btn_street", "world", "cyan", self.open_street_view)
        self.btn_lens = _act("ph_btn_lens", "search", "accent", lambda: self.visual_search("lens"))
        self.btn_yandex = _act("ph_btn_yandex", "search", "red", lambda: self.visual_search("yandex"))
        self.btn_thumb = _act("ph_btn_thumb", "picture", "amber", self.view_embedded_thumbnail)
        self.btn_export = _act("ph_btn_export", "save", "purple", self.export_report_txt)

        self.sub_card = app._card(self.right_col, pad=(0, 0, 0, 0), expand=True)
        self.sub_card.pack(fill=tk.BOTH, expand=True)
        sb = self.sub_card.body

        bar = app._frame(sb, "card")
        bar.pack(fill=tk.X, padx=S(18), pady=(S(14), S(12)))
        self.search_frame = bar
        self.tab_switch = Segmented(bar, self._tab_labels(), surface="card",
                                    command=lambda i: self.sub_notebook.select(i))
        self.tab_switch.pack(side=tk.LEFT)
        self.lbl_tag_count = app._label(bar, "0 / 0", bg="accent_soft", fg="accent_text", size=9, weight="semibold",
                                        padx=S(10), pady=S(3))
        self.lbl_tag_count.pack(side=tk.RIGHT)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self._filter_table())
        self.search_field = RoundedField(bar, surface="card", icon="search", textvariable=self.search_var,
                                         font_size=9, width_chars=24)
        self.search_field.pack(side=tk.RIGHT, padx=(0, S(10)))
        self.search_entry = self.search_field.entry
        self.lbl_ph_search = self.lbl_tag_count
        app._separator(sb, "border")

        self.sub_notebook = ttk.Notebook(sb, style="Clean.TNotebook")
        self.sub_notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_table = app._frame(self.sub_notebook, "card")
        self.sub_notebook.add(self.tab_table, text="tags")
        self.tree_container = app._frame(self.tab_table, "card")
        self.tree_container.pack(fill=tk.BOTH, expand=True, padx=(S(12), S(4)), pady=(S(4), S(6)))
        cols = ("layer", "tag_id", "tag_name", "value")
        self.tree = ttk.Treeview(self.tree_container, columns=cols, show="headings", selectmode="browse")
        self.update_headings()
        self.tree.column("layer", width=S(96), anchor="w", stretch=False)
        self.tree.column("tag_id", width=S(96), anchor="w", stretch=False)
        self.tree.column("tag_name", width=S(220), anchor="w", stretch=False)
        self.tree.column("value", width=S(420), anchor="w", stretch=True)
        app.configure_tree_tags(self.tree)
        sy = ttk.Scrollbar(self.tree_container, orient=tk.VERTICAL, command=self.tree.yview)
        sx = ttk.Scrollbar(self.tree_container, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        self.tree_container.rowconfigure(0, weight=1)
        self.tree_container.columnconfigure(0, weight=1)
        self.tree.bind("<Control-c>", self._copy_selected_tag)

        self.tab_forensic = app._frame(self.sub_notebook, "card")
        self.sub_notebook.add(self.tab_forensic, text="forensic")
        self.forensic_text = self._make_text(self.tab_forensic, fg="fg", font=("Consolas", 10), wrap=tk.WORD)

        self.tab_report = app._frame(self.sub_notebook, "card")
        self.sub_notebook.add(self.tab_report, text="report")
        self.report_text_widget = self._make_text(self.tab_report, fg="green", font=("Consolas", 9), wrap=tk.NONE)

    def _add_card_field(self, parent, key: str, tr_key: str, wrap: int = 330, highlight: bool = False):
        app = self.app
        S = UIKit.S
        lbl_t = app._label(parent, self.tr(tr_key).rstrip(":").upper(), bg="card", fg="dim", size=8, weight="semibold")
        lbl_t.pack(anchor="w", pady=(S(8), 0))
        self.field_title_labels[tr_key] = lbl_t
        var = tk.StringVar(value="—")
        self.vars[key] = var
        font_spec = ("Consolas", 9, "bold") if highlight else ("Consolas", 9)
        lbl_v = app._label(parent, "", bg="card", fg="green" if highlight else "fg", font=font_spec,
                           wraplength=wrap, justify=tk.LEFT, anchor="w")
        lbl_v.configure(textvariable=var)
        lbl_v.pack(anchor="w", fill=tk.X, pady=(S(2), 0))
        self.field_val_labels[key] = (lbl_v, highlight)

    def update_headings(self):
        if hasattr(self, "tree"):
            self.tree.heading("layer", text=self.tr("ph_col_layer").upper(), anchor="w")
            self.tree.heading("tag_id", text=self.tr("ph_col_id").upper(), anchor="w")
            self.tree.heading("tag_name", text=self.tr("ph_col_name").upper(), anchor="w")
            self.tree.heading("value", text=self.tr("ph_col_val").upper(), anchor="w")

    def apply_language(self):
        if not PILLOW_SUPPORT:
            return
        self.lbl_ph_title.config(text=self.tr("page_photo_title"))
        self.lbl_ph_sub.config(text=self.tr("ph_sub"))
        self.btn_load.config(text=self.tr("ph_btn_load"))
        for b in self.action_buttons:
            b.config(text=self.tr(b._tr_key))
        self.action_flow.refresh()
        self.lbl_actions.config(text=self.tr("ph_actions").upper())
        for tr_key, lbl in self.card_titles.items():
            lbl.config(text=strip_icon_prefix(self.tr(tr_key)))
        if not self.current_file_path:
            self.thumb_label.config(text=self.tr("ph_wait"))
            self.set_var("status", self.tr("ph_status_ready"))
        for tr_key, lbl in self.field_title_labels.items():
            lbl.config(text=self.tr(tr_key).rstrip(":").upper())
        cur = self.tab_switch.current()
        self.tab_switch["values"] = self._tab_labels()
        self.tab_switch.current(cur)
        self.update_headings()

    def apply_theme(self):
        """Renkler app tema kaydı ve UIKit tarafından yenilenir; burada sadece tablo etiketleri."""
        if not PILLOW_SUPPORT:
            return
        self.app.configure_tree_tags(self.tree)

    def set_var(self, key: str, value: str):
        if key in self.vars:
            self.vars[key].set(value)

    @staticmethod
    def _calculate_hashes(filepath: str, raw_bytes: bytes = None):
        if raw_bytes is not None:
            return hashlib.sha256(raw_bytes).hexdigest(), hashlib.md5(raw_bytes).hexdigest()
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
                md5.update(chunk)
        return sha256.hexdigest(), md5.hexdigest()

    @staticmethod
    def _to_float(val) -> float:
        if val is None:
            raise ValueError()
        if isinstance(val, (int, float)):
            return float(val)
        if hasattr(val, "numerator") and hasattr(val, "denominator"):
            return float(val.numerator) / float(val.denominator)
        if hasattr(val, "num") and hasattr(val, "den"):
            return float(val.num) / float(val.den)
        if isinstance(val, (tuple, list)) and len(val) == 2:
            return float(val[0]) / float(val[1])
        s = str(val).strip()
        if "/" in s:
            parts = s.split("/")
            return float(parts[0]) / float(parts[1])
        return float(s)

    @classmethod
    def _parse_gps_coordinate(cls, dms_val, ref_val):
        if not dms_val:
            return None, None
        try:
            if hasattr(dms_val, "values"):
                dms_val = dms_val.values
            if isinstance(dms_val, (int, float)):
                dec = float(dms_val)
                ref_clean = str(ref_val).strip().upper() if ref_val else ""
                if ref_clean.startswith(("S", "W")) or (dec < 0 and not ref_clean.startswith(("N", "E"))):
                    decimal = -abs(dec)
                    hemisphere = "S" if "S" in ref_clean else ("W" if "W" in ref_clean else ("S" if dec < 0 else "W"))
                else:
                    decimal = abs(dec)
                    hemisphere = "N" if "N" in ref_clean else "E"
                deg = int(abs(decimal))
                rem_m = (abs(decimal) - deg) * 60.0
                minutes = int(rem_m)
                seconds = (rem_m - minutes) * 60.0
                dms_str = f"{deg}° {minutes}' {seconds:.2f}\" {hemisphere}"
                return round(decimal, 7), dms_str

            if not isinstance(dms_val, (tuple, list)) or len(dms_val) < 3:
                return None, None
            deg = cls._to_float(dms_val[0])
            minutes = cls._to_float(dms_val[1])
            seconds = cls._to_float(dms_val[2])
            decimal = deg + (minutes / 60.0) + (seconds / 3600.0)
            ref_clean = str(ref_val).strip().upper() if ref_val else "N"
            if ref_clean.startswith(("S", "W")):
                decimal = -abs(decimal)
                hemisphere = "S" if "S" in ref_clean else "W"
            else:
                hemisphere = "N" if "N" in ref_clean else "E"
            dms_str = f"{int(abs(deg))}° {int(abs(minutes))}' {abs(seconds):.2f}\" {hemisphere}"
            return round(decimal, 7), dms_str
        except Exception:
            return None, None

    @staticmethod
    def _compass_direction(degrees: float) -> str:
        dirs = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"]
        return f"{degrees:.1f}° ({dirs[round(degrees / 45.0) % 8]})"

    @staticmethod
    def _sanitize_val(val) -> str:
        if isinstance(val, bytes):
            try:
                decoded = val.decode("utf-8", errors="ignore").strip("\x00 ")
                if decoded and all(31 < ord(c) < 127 for c in decoded):
                    return decoded
            except Exception:
                pass
            return f"<Binary: {len(val)} B | Hex: {val[:20].hex().upper()}...>"
        return str(val).strip()

    @classmethod
    def _deep_binary_inspection(cls, filepath: str, img: "Image.Image", filename: str, raw_bytes: bytes = None):
        findings = []
        short_traces = []

        fname_lower = filename.lower()
        if "whatsapp" in fname_lower or re.match(r"^img-\d{8}-wa\d+", fname_lower):
            findings.append("⚠️ WhatsApp filename pattern detected (EXIF/GPS stripped by server).")
            short_traces.append("WhatsApp Trace")
        elif re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fname_lower):
            findings.append("⚠️ UUID filename pattern detected (Common in Telegram / iOS / CDN exports).")
            short_traces.append("UUID / CDN Trace")
        elif "screenshot" in fname_lower or "ekran" in fname_lower:
            findings.append("ℹ️ File name indicates a Screenshot capture.")
            short_traces.append("Screenshot")

        # Social origin heuristics
        raw_w = getattr(img, "width", 0)
        raw_h = getattr(img, "height", 0)
        width = int(raw_w) if isinstance(raw_w, (int, float)) and not isinstance(raw_w, bool) else 0
        height = int(raw_h) if isinstance(raw_h, (int, float)) and not isinstance(raw_h, bool) else 0
        social = identify_platform_origin(filename, width, height)
        if social.get("recovered_date") and not any(social["recovered_date"] in f for f in findings):
            dt_r = social["recovered_date"]
            if social.get("recovered_time"):
                dt_r += f" {social['recovered_time']}"
            findings.append(f"📅 Recovered Platform Timestamp: {dt_r}")

        # ICC profile detection
        icc_bytes = getattr(img, "info", {}).get("icc_profile") if hasattr(img, "info") else None
        if icc_bytes and isinstance(icc_bytes, bytes):
            icc_text = re.findall(rb"[A-Za-z0-9 \-\._\(\)]{4,}", icc_bytes)
            icc_decoded = [s.decode("ascii", errors="ignore").strip() for s in icc_text]
            meaningful_icc = []
            keywords = ("apple", "display p3", "samsung", "google", "srgb", "adobe", "canon", "nikon", "sony")
            for item in icc_decoded:
                if any(k in item.lower() for k in keywords) and item not in meaningful_icc:
                    meaningful_icc.append(item)
            if meaningful_icc:
                findings.append(f"🧬 ICC Color Profile: {', '.join(meaningful_icc[:5])}")
                if not any(t.startswith("ICC:") for t in short_traces):
                    short_traces.append(f"ICC: {meaningful_icc[0]}")

        try:
            target_bytes = raw_bytes
            if target_bytes is None and filepath and os.path.exists(filepath):
                with open(filepath, "rb") as f:
                    target_bytes = f.read(512 * 1024)
            if target_bytes:
                xmp_res = parse_xmp_data(target_bytes)
                if xmp_res["software"]:
                    findings.append(f"🛠️ XMP Software Agents: {', '.join(xmp_res['software'])}")
                if xmp_res["history"]:
                    hist_str = "\n".join([f"   • {h}" for h in xmp_res["history"][:8]])
                    findings.append(f"📜 XMP Edit History ({len(xmp_res['history'])} events):\n{hist_str}")
                if xmp_res["tags"]:
                    findings.append(f"📦 Embedded XMP Packet ({len(xmp_res['tags'])} tags):")
                    for k, v in list(xmp_res["tags"].items())[:12]:
                        findings.append(f"   • {k} = {v}")
                    short_traces.append(f"XMP ({len(xmp_res['tags'])} tags)")
        except Exception:
            pass

        try:
            if filepath and os.path.exists(filepath):
                stat = os.stat(filepath)
                mtime = datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                ctime = datetime.datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S")
                findings.append(f"💻 File System Timestamps:\n   • Modified: {mtime}\n   • Created: {ctime}")
        except Exception:
            pass

        # AI & C2PA Inspection
        ai_c2pa_detected = False
        ai_c2pa_reasons = []

        if target_bytes:
            tb_lower = target_bytes.lower()
            if b"c2pa" in tb_lower or b"jumb" in tb_lower or b"trainedalgorithmicmedia" in tb_lower:
                ai_c2pa_detected = True
                ai_c2pa_reasons.append("C2PA / Content Credentials standardı ikili imzası")

            for ai_engine in (b"midjourney", b"stable diffusion", b"dall-e", b"adobe firefly"):
                if ai_engine in tb_lower:
                    ai_c2pa_detected = True
                    ai_c2pa_reasons.append(f"Yapay zeka üretim imzası ({ai_engine.decode('ascii')})")

        img_info = getattr(img, "info", {}) or {}
        for k, v in img_info.items():
            k_lower = str(k).lower()
            v_lower = str(v).lower()
            if any(term in k_lower for term in ("parameters", "prompt", "workflow", "comfyui")):
                ai_c2pa_detected = True
                ai_c2pa_reasons.append(f"PNG üretim parametresi / komut istemi ('{k}')")
            elif any(ai in v_lower for ai in ("midjourney", "stable diffusion", "dall-e", "adobe firefly")):
                ai_c2pa_detected = True
                ai_c2pa_reasons.append(f"Metaveri içinde yapay zeka araç ismi ('{k}')")

        if ai_c2pa_detected:
            findings.append("🤖 AI / C2PA İzi Tespit Edildi:\n" + "\n".join([f"   • {r}" for r in ai_c2pa_reasons]))
            short_traces.append("🤖 AI / C2PA İzi Tespit Edildi")

        short_str = " | ".join(short_traces) if short_traces else "—"
        return findings, short_str

    def select_image(self):
        filetypes = [
            ("Images", "*.jpg *.jpeg *.png *.webp *.tiff *.tif *.heic *.heif *.bmp"),
            ("All Files", "*.*"),
        ]
        filepath = filedialog.askopenfilename(filetypes=filetypes)
        if filepath:
            self.analyze_file(filepath)

    def _update_thumbnail(self, img: "Image.Image"):
        try:
            preview = ImageOps.exif_transpose(img.copy())
            preview.thumbnail((UIKit.S(350), UIKit.S(176)), Image.Resampling.LANCZOS)
            self.tk_thumb = ImageTk.PhotoImage(preview)
            self.thumb_label.config(image=self.tk_thumb, text="")
        except OSError as e:
            self.thumb_label.config(image="", text="Bozuk / Kesik (Truncated)")
            if self.current_report is not None:
                if not any("Görsel Bütünlük Uyarısı" in n for n in self.current_report.forensic_narrative):
                    self.current_report.forensic_narrative.append(f"⚠️ Görsel Bütünlük Uyarısı: Görsel verisi kesilmiş veya bozuk (Truncated Image / {e}).")
        except Exception:
            self.thumb_label.config(image="", text="No Preview")

    def analyze_file(self, filepath: str):
        self.current_file_path = filepath
        self.current_gps_coords = None
        self.current_gps_heading = None
        self.current_report = None
        self.cached_uploaded_url = None
        self.cached_uploaded_file = None
        self.all_table_rows = []

        for b in self.action_buttons:
            b.configure(state=tk.DISABLED)

        if not filepath or not os.path.exists(filepath):
            self.set_var("status", self.tr("ph_missing"))
            return

        self.set_var("status", self.tr("ph_analyzing"))
        self.thumb_label.config(image="", text=self.tr("ph_analyzing"))

        def _bg_worker():
            try:
                engine = PhotoForensicEngine()
                report = engine.analyze_image(filepath)
                self.app.safe_after(0, self._render_analysis_report, filepath, report)
            except Exception as e:
                self.app.safe_after(0, self._render_failed, filepath, str(e))

        threading.Thread(target=_bg_worker, daemon=True).start()

    def _render_analysis_report(self, filepath: str, report: ForensicReport):
        if self.current_file_path != filepath:
            return  # analiz sürerken başka bir dosya seçildi; eski sonucu çizme
        self.current_report = report
        p = self.app.palette

        fname = report.file_info.get("name", os.path.basename(filepath))
        fsize_kb = report.file_info.get("size_kb", 0.0)
        img_format = report.file_info.get("format", "Unknown")
        img_dims = report.file_info.get("dimensions", "0x0")
        sha256_hash = report.file_info.get("sha256", "")
        md5_hash = report.file_info.get("md5", "")

        self.set_var("file_info", f"{fname} ({fsize_kb:.1f} KB) | {img_format} {img_dims} px")
        self.set_var("sha256", sha256_hash)

        # Handle 0-byte or empty file safely
        if report.file_info.get("size_bytes", 0) == 0:
            self.set_var("strip_status", "⚠️ 0-Byte Empty File")
            self.set_var("device_model", "—")
            self.set_var("lens_software", "—")
            self.set_var("datetime_orig", "—")
            self.set_var("camera_settings", "—")
            self.set_var("deep_trace", "0-Byte File")
            self.set_var("gps_decimal", "—")
            self.set_var("gps_dms", "—")
            self.set_var("gps_address", "—")
            self.set_var("gps_details", "—")
            self.all_table_rows = report.table_rows
            self._filter_table()
            self._populate_forensic_tab(report.forensic_narrative)
            self._rebuild_full_report()
            self.set_var("status", f"{fname} (Empty file)")
            return

        self._enable_result_actions()
        # Update thumbnail preview using in-memory bytes
        target_raw = getattr(report, "raw_bytes", None)
        try:
            if target_raw:
                with Image.open(io.BytesIO(target_raw)) as img_preview:
                    self._update_thumbnail(img_preview)
            else:
                with Image.open(filepath) as img_preview:
                    self._update_thumbnail(img_preview)
        except Exception:
            if report.embedded_thumbnail.get("present") and report.embedded_thumbnail.get("bytes"):
                try:
                    with Image.open(io.BytesIO(report.embedded_thumbnail["bytes"])) as tb_img:
                        self._update_thumbnail(tb_img)
                except Exception:
                    self.thumb_label.config(image="", text="No Preview", width=13, height=5)
            else:
                self.thumb_label.config(image="", text="No Preview", width=13, height=5)

        if report.embedded_thumbnail.get("present") and report.embedded_thumbnail.get("bytes"):
            self.current_thumb_bytes = report.embedded_thumbnail["bytes"]
            self.btn_thumb.config(state=tk.NORMAL, bg=p["amber"], fg="#000000", cursor="hand2")
        else:
            self.current_thumb_bytes = None
            self.btn_thumb.config(state=tk.DISABLED, bg=p["card"], fg=p["dim"], cursor="")

        # Tag counts and strip status (incorporating AI/C2PA signature detection)
        exif_tags_count = len([r for r in report.table_rows if r[0] in ("IFD0", "EXIF", "GPS")])
        is_ai_c2pa = any("🤖 AI / C2PA" in n for n in report.forensic_narrative)
        if is_ai_c2pa:
            self.set_var("strip_status", "🤖 AI / C2PA İzi Tespit Edildi")
        elif exif_tags_count > 0:
            self.set_var("strip_status", f"✓ {exif_tags_count} EXIF/GPS Tags")
        else:
            forensic_tags = len([r for r in report.table_rows if r[0] not in ("FILE",)])
            self.set_var("strip_status", f"⚠️ EXIF Stripped ({forensic_tags} Structural Tags)")

        # Device Model card
        make = self._sanitize_val(report.exif_tags.get("Make", ""))
        model = self._sanitize_val(report.exif_tags.get("Model", ""))
        dev_str = f"{make} {model}".strip() if (make or model) else ""
        if not dev_str:
            if report.social_intel.get("device_hint"):
                dev_str = report.social_intel["device_hint"]
            elif report.social_intel.get("platform"):
                dev_str = f"Origin: {report.social_intel['platform']}"
        self.set_var("device_model", dev_str or "—")

        # Lens & Software card
        lens = self._sanitize_val(report.exif_tags.get("LensModel", "") or report.exif_tags.get("LensMake", ""))
        sw = self._sanitize_val(report.exif_tags.get("Software", ""))
        lens_sw = " | ".join([x for x in (lens, sw) if x])
        if not lens_sw:
            if report.structural_jpeg.get("estimated_quality"):
                eq = report.structural_jpeg["estimated_quality"]
                icc_desc = report.structural_jpeg.get("app2_icc", {}).get("description") or ""
                lens_sw = f"MozJPEG/libjpeg (DQT: {eq}% Q)" + (f" | {icc_desc}" if icc_desc else "")
            elif report.structural_png.get("text_metadata", {}).get("Software"):
                lens_sw = report.structural_png["text_metadata"]["Software"]
            elif report.structural_png.get("icc_profile"):
                lens_sw = f"ICC: {report.structural_png['icc_profile']}"
        self.set_var("lens_software", lens_sw or "—")

        # DateTime Original card
        dt_orig = report.exif_tags.get("DateTimeOriginal") or report.exif_tags.get("DateTimeDigitized") or report.exif_tags.get("DateTime")
        tz = report.exif_tags.get("OffsetTimeOriginal") or report.exif_tags.get("OffsetTime")
        if dt_orig:
            dt_str = self._sanitize_val(dt_orig) + (f" (UTC{self._sanitize_val(tz)})" if tz else "")
        elif report.social_intel.get("recovered_date"):
            rd = report.social_intel["recovered_date"]
            rt = report.social_intel.get("recovered_time")
            dt_str = f"{rd} {rt}".strip() + " (Recovered Origin)"
        elif report.structural_png.get("time"):
            dt_str = f"{report.structural_png['time']} (tIME Chunk)"
        else:
            dt_str = "—"
        self.set_var("datetime_orig", dt_str)

        # Camera Settings card
        iso = report.exif_tags.get("ISOSpeedRatings") or report.exif_tags.get("PhotographicSensitivity")
        fnum = report.exif_tags.get("FNumber")
        exp = report.exif_tags.get("ExposureTime")
        focal = report.exif_tags.get("FocalLength")
        cam_list = []
        if iso:
            cam_list.append(f"ISO {self._sanitize_val(iso)}")
        if fnum:
            try:
                cam_list.append(f"f/{self._to_float(fnum):.1f}")
            except Exception:
                pass
        if exp:
            cam_list.append(f"{self._sanitize_val(exp)}s")
        if focal:
            try:
                cam_list.append(f"{self._to_float(focal):.1f}mm")
            except Exception:
                pass
        if not cam_list:
            if report.structural_jpeg.get("sof"):
                sof = report.structural_jpeg["sof"]
                eq = report.structural_jpeg.get("estimated_quality", "?")
                cam_list.append(f"Est. Quality: {eq}% | {sof['subsampling']} | {sof['dct_type']}")
            elif report.structural_png.get("phys_dpi"):
                dpi = report.structural_png["phys_dpi"]
                cam_list.append(f"Physical DPI: {dpi[0]}x{dpi[1]}")
        self.set_var("camera_settings", " | ".join(cam_list) if cam_list else "—")

        # Deep Traces card
        dummy_img = Image.new("RGB", (1, 1))
        try:
            if target_raw:
                with Image.open(io.BytesIO(target_raw)) as cur_img:
                    findings, short_trace = self._deep_binary_inspection(filepath, cur_img, fname, raw_bytes=target_raw)
            else:
                with Image.open(filepath) as cur_img:
                    findings, short_trace = self._deep_binary_inspection(filepath, cur_img, fname, raw_bytes=target_raw)
        except Exception:
            findings, short_trace = self._deep_binary_inspection(filepath, dummy_img, fname, raw_bytes=target_raw)

        if report.structural_jpeg.get("trailing_data"):
            td_sig = report.structural_jpeg["trailing_data"]["signature"]
            short_trace = (short_trace + " | " if short_trace != "—" else "") + f"Stego: {td_sig}"
        self.set_var("deep_trace", short_trace)

        # GPS Coordinates & Map Buttons
        geo = report.gps_data
        lat = geo.get("latitude")
        lon = geo.get("longitude")
        if lat is not None and lon is not None:
            self.current_gps_coords = (lat, lon)
            self.current_gps_heading = geo.get("heading")
            self.set_var("gps_decimal", f"{lat:.6f}, {lon:.6f}")
            self.set_var("gps_dms", f"{geo.get('lat_dms', '')}  |  {geo.get('lon_dms', '')}")
            self.set_var("gps_address", "Resolving OSM address...")
            self.btn_map.config(state=tk.NORMAL, bg=p["green"], fg="#ffffff", cursor="hand2")
            self.btn_street.config(state=tk.NORMAL, bg=p["cyan"], fg="#ffffff", cursor="hand2")
            threading.Thread(target=self._reverse_geocode_worker, args=(lat, lon, filepath), daemon=True).start()
        else:
            self.set_var("gps_decimal", "—")
            self.set_var("gps_dms", "—")
            self.set_var("gps_address", "—")

        # GPS Details (altitude, heading, atomic clock)
        gps_extra = []
        if geo.get("altitude_formatted"):
            gps_extra.append(geo["altitude_formatted"])
        if geo.get("heading") is not None:
            gps_extra.append(self._compass_direction(geo["heading"]))
        if geo.get("atomic_utc"):
            gps_extra.append(f"Atomic: {geo['atomic_utc']}")
        self.set_var("gps_details", " | ".join(gps_extra) if gps_extra else "—")

        # Table rows & narrative population
        self.all_table_rows = report.table_rows
        self._filter_table()

        combined_narrative = []
        for n in report.forensic_narrative:
            if n not in combined_narrative:
                combined_narrative.append(n)
        for f in findings:
            if f not in combined_narrative:
                combined_narrative.append(f)
        self._populate_forensic_tab(combined_narrative)
        self._rebuild_full_report()
        self.set_var("status", f"{fname} ({len(self.all_table_rows)} tags)")

    def _reverse_geocode_worker(self, lat: float, lon: float, expected_filepath: str):
        try:
            url = f"https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat}&lon={lon}&accept-language={self.app.current_lang.lower()}"
            session = get_thread_session()
            resp = session.get(url, headers={"User-Agent": "XROSINTSuite/6.0"}, timeout=6)
            data = resp.json()
            display_name = data.get("display_name", "—")
        except Exception:
            display_name = "—"

        def _update():
            if self.current_file_path == expected_filepath:
                self.set_var("gps_address", display_name)
                self._rebuild_full_report()

        # Tkinter thread-safe değildir: güncellemeyi ana thread kuyruğuna gönder
        self.app.safe_after(0, _update)

    def _filter_table(self):
        query = self.search_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        count = 0
        for row in self.all_table_rows:
            if not query or any(query in str(col).lower() for col in row):
                layer = str(row[0]).upper() if row else ""
                tags = ["odd"] if count % 2 else []
                if layer.startswith("GPS"):
                    tags.append("gps_row")
                elif layer in ("STEGO", "C2PA", "AI", "WARNING", "QUALITY"):
                    tags.append("warn_row")
                self.tree.insert("", tk.END, values=row, tags=tuple(tags))
                count += 1
        self.lbl_tag_count.config(text=f"{count} / {len(self.all_table_rows)}")

    def _populate_forensic_tab(self, deep_findings: list):
        self.forensic_text.delete("1.0", tk.END)
        for idx, item in enumerate(deep_findings, 1):
            self.forensic_text.insert(tk.END, f"{idx}. {item}\n\n")

    def _rebuild_full_report(self):
        if not self.current_file_path:
            return
        lines = [
            "=" * 75,
            "XR OSINT SUITE — PHOTO METADATA & FORENSIC REPORT",
            "=" * 75,
            f"File       : {self.current_file_path}",
            f"Info       : {self.vars['file_info'].get()}",
            f"SHA-256    : {self.vars['sha256'].get()}",
            f"Device     : {self.vars['device_model'].get()}",
            f"Software   : {self.vars['lens_software'].get()}",
            f"Date/Time  : {self.vars['datetime_orig'].get()}",
            f"Camera     : {self.vars['camera_settings'].get()}",
            f"GPS Coord  : {self.vars['gps_decimal'].get()}",
            f"Address    : {self.vars['gps_address'].get()}",
            f"Traces     : {self.vars['deep_trace'].get()}",
            "-" * 75,
        ]
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            lines.append("MAP & GEOSPATIAL INTELLIGENCE LINKS:")
            lines.append(f"  • Google Maps      : https://www.google.com/maps?q={lat:.7f},{lon:.7f}")
            lines.append(f"  • OpenStreetMap    : https://www.openstreetmap.org/?mlat={lat:.7f}&mlon={lon:.7f}#map=17/{lat:.7f}/{lon:.7f}")
            lines.append(f"  • Bing Maps        : https://www.bing.com/maps?cp={lat:.7f}~{lon:.7f}&lvl=17")
            lines.append(f"  • Yandex Maps      : https://yandex.com/maps/?pt={lon:.7f},{lat:.7f}&z=17&l=map")
            hdg = f"&heading={self.current_gps_heading:.1f}" if self.current_gps_heading is not None else ""
            lines.append(f"  • Street View      : https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat:.7f},{lon:.7f}{hdg}")
            lines.append("-" * 75)

        for row in self.all_table_rows:
            cells = [str(c) for c in row] + [""] * (4 - len(row))
            layer, tid, tname, val = cells[:4]
            lines.append(f"{layer:<10} | {tid:<8} | {tname:<26} | {val}")

        self.current_report_text = "\n".join(lines)
        self.report_text_widget.delete("1.0", tk.END)
        self.report_text_widget.insert(tk.END, self.current_report_text)

    def open_in_map(self):
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            open_url_clean_session(f"https://www.google.com/maps?q={lat:.7f},{lon:.7f}")

    def open_osm_map(self):
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            open_url_clean_session(f"https://www.openstreetmap.org/?mlat={lat:.7f}&mlon={lon:.7f}#map=17/{lat:.7f}/{lon:.7f}")

    def open_bing_map(self):
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            open_url_clean_session(f"https://www.bing.com/maps?cp={lat:.7f}~{lon:.7f}&lvl=17")

    def open_yandex_map(self):
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            open_url_clean_session(f"https://yandex.com/maps/?pt={lon:.7f},{lat:.7f}&z=17&l=map")

    def open_street_view(self):
        if self.current_gps_coords:
            lat, lon = self.current_gps_coords
            heading = f"&heading={self.current_gps_heading:.1f}" if self.current_gps_heading is not None else ""
            open_url_clean_session(f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat:.7f},{lon:.7f}{heading}")

    def _show_map_menu(self, event):
        if not self.current_gps_coords:
            return
        menu = self.app._menu(self.root)
        menu.add_command(label="Google Maps", command=self.open_in_map)
        menu.add_command(label="OpenStreetMap", command=self.open_osm_map)
        menu.add_command(label="Bing Maps (Aerial)", command=self.open_bing_map)
        menu.add_command(label="Yandex Maps", command=self.open_yandex_map)
        menu.add_separator()
        menu.add_command(label="Google Street View", command=self.open_street_view)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def view_embedded_thumbnail(self):
        """Displays IFD1 embedded thumbnail in a dedicated window with an export option."""
        if not getattr(self, "current_thumb_bytes", None):
            messagebox.showinfo("IFD1 Thumbnail", "Gömülü küçük resim bulunamadı.", parent=self.root)
            return
        p = self.app.palette
        S = UIKit.S
        thumb_bytes = self.current_thumb_bytes
        try:
            top = tk.Toplevel(self.root)
            top.title("IFD1 Embedded Thumbnail Viewer")
            top.configure(bg=p["bg"], padx=S(18), pady=S(16))
            top.transient(self.root)
            self.app.apply_windows_titlebar(top)

            with Image.open(io.BytesIO(thumb_bytes)) as tb_img:
                tb_w, tb_h = tb_img.width, tb_img.height
                disp_img = tb_img.copy()
            disp_img.thumbnail((S(360), S(360)))
            photo = ImageTk.PhotoImage(disp_img)

            tk.Label(top, text="IFD1 Embedded Thumbnail", bg=p["bg"], fg=p["fg"],
                     font=UIKit.font(12, "semibold")).pack(anchor="w")
            tk.Label(top, text=f"{tb_w}x{tb_h} px  ·  {len(thumb_bytes):,} bytes", bg=p["bg"], fg=p["muted"],
                     font=UIKit.font(9)).pack(anchor="w", pady=(S(2), S(10)))
            frame = tk.Frame(top, bg=p["card"], highlightthickness=1, highlightbackground=p["border"])
            frame.pack()
            img_lbl = tk.Label(frame, image=photo, bg=p["card"], bd=0)
            img_lbl.image = photo
            img_lbl.pack(padx=S(12), pady=S(12))

            def _save_tb():
                save_path = filedialog.asksaveasfilename(
                    parent=top, defaultextension=".jpg", initialfile="embedded_thumb.jpg",
                    filetypes=[("JPEG Image (*.jpg)", "*.jpg"), ("All Files (*.*)", "*.*")]
                )
                if not save_path:
                    return
                try:
                    with open(save_path, "wb") as f_out:
                        f_out.write(thumb_bytes)
                    self.app.toast(self.tr("toast_report_saved"), "success")
                except OSError as ex:
                    messagebox.showerror(self.tr("err_generic"), self.tr("toast_save_failed").format(ex), parent=top)

            ModernButton(top, text="💾 Küçük Resmi Kaydet", icon="save", variant="primary", surface=p["bg"],
                         command=_save_tb).pack(anchor="e", pady=(S(12), 0))
        except Exception as e:
            messagebox.showerror("Hata", f"Küçük resim görüntülenemedi: {e}", parent=self.root)

    def _upload_temp_image_for_osint(self, filepath: str) -> str:
        """OPSEC-Safe Image Upload: Cleans all EXIF, GPS, serials in memory before uploading (Proxy uyumlu)."""
        current_mtime = os.path.getmtime(filepath) if os.path.exists(filepath) else 0
        if self.cached_uploaded_url and self.cached_uploaded_file == filepath and getattr(self, "cached_uploaded_mtime", 0) == current_mtime:
            return self.cached_uploaded_url
        try:
            with Image.open(filepath) as img:
                transposed_img = ImageOps.exif_transpose(img)
                clean_img = transposed_img.convert("RGB")
                clean_img.thumbnail((2048, 2048), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                clean_img.save(buf, format="JPEG", quality=92, subsampling=0)
                buf.seek(0)
                session = get_thread_session()
                resp = session.post(
                    "https://litterbox.catbox.moe/resources/internals/api.php",
                    data={"reqtype": "fileupload", "time": "1h"},
                    files={"fileToUpload": ("sanitized_osint.jpg", buf, "image/jpeg")},
                    headers={"User-Agent": "XROSINTSuite/6.0"},
                    timeout=15,
                )
            if resp.status_code == 200 and resp.text.startswith("https://"):
                self.cached_uploaded_url = resp.text.strip()
                self.cached_uploaded_file = filepath
                self.cached_uploaded_mtime = current_mtime
                return self.cached_uploaded_url
        except Exception:
            pass
        return ""

    def visual_search(self, engine: str):
        if not self.current_file_path:
            return

        # OPSEC confirmation prompt on every upload
        confirm = messagebox.askyesno(
            self.tr("opsec_upload_confirm_title"),
            self.tr("opsec_upload_confirm_msg"),
            parent=self.root
        )
        if not confirm:
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(self.current_file_path)
        self.app.toast(self.tr("toast_uploading"), "info")
        target_file = self.current_file_path

        def _worker():
            img_url = self._upload_temp_image_for_osint(target_file)
            if img_url:
                encoded = urllib.parse.quote_plus(img_url)
                target_url = (
                    f"https://lens.google.com/uploadbyurl?url={encoded}"
                    if engine == "lens"
                    else f"https://yandex.com/images/search?rpt=imageview&url={encoded}"
                )
                open_url_clean_session(target_url)
            else:
                open_url_clean_session("https://lens.google.com/" if engine == "lens" else "https://yandex.com/images/")
                self.app.safe_after(0, self.app.toast, self.tr("toast_upload_failed"), "warn")

        threading.Thread(target=_worker, daemon=True).start()

    def export_report_txt(self):
        if not self.current_report_text:
            return
        base = os.path.splitext(os.path.basename(self.current_file_path))[0] if self.current_file_path else "report"
        save_path = filedialog.asksaveasfilename(
            defaultextension=".txt", initialfile=f"{base}_exif.txt", filetypes=[("Text File (*.txt)", "*.txt")]
        )
        if not save_path:
            return
        try:
            with open(save_path, "w", encoding="utf-8") as f:
                f.write(self.current_report_text)
            self.app.toast(self.tr("toast_report_saved"), "success")
        except OSError as e:
            messagebox.showerror(self.tr("err_generic"), self.tr("toast_save_failed").format(e), parent=self.root)

    def _card_header(self, parent, icon: str, tr_key: str, color: str = "accent"):
        """Kart başlığı: renkli ikon rozeti + başlık (dil değişiminde güncellenir)."""
        app = self.app
        S = UIKit.S
        head = app._frame(parent, "card")
        head.pack(fill=tk.X, pady=(0, S(10)))
        IconBadge(head, icon, color=color, surface="card", size=32, icon_size=11, shape="square").pack(side=tk.LEFT, padx=(0, S(10)))
        lbl = app._label(head, strip_icon_prefix(self.tr(tr_key)), bg="card", fg="fg", size=10, weight="semibold")
        lbl.pack(side=tk.LEFT)
        self.card_titles[tr_key] = lbl
        return head

    def _make_text(self, parent, fg: str, font: tuple, wrap):
        app = self.app
        S = UIKit.S
        holder = app._frame(parent, "card")
        holder.pack(fill=tk.BOTH, expand=True, padx=(S(18), S(4)), pady=(S(10), S(8)))
        txt = tk.Text(holder, font=font, wrap=wrap, relief=tk.FLAT, bd=0, padx=S(4), pady=S(4),
                      highlightthickness=0, spacing1=S(1), spacing3=S(2))
        app._paint(txt, bg="card", fg=fg, insertbackground="accent", selectbackground="accent")
        txt.configure(selectforeground="#ffffff")
        sy = ttk.Scrollbar(holder, orient=tk.VERTICAL, command=txt.yview)
        txt.configure(yscrollcommand=sy.set)
        if wrap == tk.NONE:
            sx = ttk.Scrollbar(holder, orient=tk.HORIZONTAL, command=txt.xview)
            txt.configure(xscrollcommand=sx.set)
            sx.pack(side=tk.BOTTOM, fill=tk.X)
        sy.pack(side=tk.RIGHT, fill=tk.Y)
        txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        return txt

    def _copy_selected_tag(self, _event=None):
        sel = self.tree.selection()
        if sel:
            vals = self.tree.item(sel[0], "values")
            if vals:
                self.root.clipboard_clear()
                self.root.clipboard_append(" | ".join(str(v) for v in vals))
                self.app.toast(self.tr("toast_copied"), "success")

    def _render_failed(self, filepath: str, message: str):
        if self.current_file_path != filepath:
            return
        self.thumb_label.config(image="", text="No Preview")
        self.set_var("status", self.tr("ph_error").format(message))

    def _enable_result_actions(self):
        for b in (self.btn_lens, self.btn_yandex, self.btn_export):
            b.configure(state=tk.NORMAL)

    def _tab_labels(self):
        return [strip_icon_prefix(self.tr(k)) for k in ("ph_tab_tags", "ph_tab_forensic", "ph_tab_report")]


class OSINTApp:
    def __init__(self, root):
        init_db()
        self.root = root
        self.root.report_callback_exception = self._log_tk_error
        self._thread_local = threading.local()
        self.category_nodes = {}
        self.row_nodes = {}
        self.row_results = {}
        self.upload_confirmed = False
        self.last_target_username = ""
        self.current_preset = "core_6"

        self.current_lang = get_db_setting("language", "TR")
        if self.current_lang not in TRANSLATIONS:
            self.current_lang = "TR"
        global _CURRENT_UI_LANG
        _CURRENT_UI_LANG = self.current_lang

        self.theme_mode = get_db_setting("theme_mode", "system")
        if self.theme_mode not in THEME_KEYS:
            self.theme_mode = "system"
        self.palette = resolve_palette(self.theme_mode)
        UIKit.init(root, self.palette)
        self._themed = []
        self._combos = []
        self._toast_widget = None
        self._toast_job = None

        self.twitter_bearer_token = dpapi_decrypt(get_db_setting("twitter_token", ""))
        self.show_not_found = (get_db_setting("show_not_found", "1") == "1")
        self.auto_refresh_enabled = (get_db_setting("auto_refresh", "0") == "1")
        try:
            self.max_auto_cycles = max(1, int(get_db_setting("auto_cycle_limit", "5")))
        except (TypeError, ValueError):
            self.max_auto_cycles = 5

        self.scan_depth = get_db_setting("scan_depth", "standard")
        if self.scan_depth not in DEPTH_BUDGETS:
            self.scan_depth = "standard"

        self._ui_queue = queue.Queue()
        self.auto_refresh_job = None

        self.root.title("XR OSINT Suite Pro")
        self.root.configure(bg=self.palette["bg"])
        self.root.unbind_class("TCombobox", "<MouseWheel>")
        self._restore_geometry()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.cancel_event = threading.Event()
        self.active_session = None
        self.active_executors = []
        self.active_futures = []
        self.scan_in_progress = False
        self.scan_id = 0

        self.last_results = []
        self.pinned_results = {}
        self.current_history_rows = []
        self.platform_stats = {}
        self.cooldowns = {}
        self.pacer = AdaptivePacer()
        self.scan_start_time = 0
        self.auto_refresh_cycle_count = 0
        self.state_lock = threading.Lock()
        self.metric_cards = []

        self.apply_ttk_theme()
        self.apply_windows_titlebar()

        S = UIKit.S
        self.shell = self._frame(self.root, "bg")
        self.shell.pack(fill=tk.BOTH, expand=True)
        self.setup_sidebar()
        self._frame(self.shell, "border", width=1).pack(side=tk.LEFT, fill=tk.Y)
        self.content = self._frame(self.shell, "bg")
        self.content.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.notebook = ttk.Notebook(self.content, style="Main.TNotebook")
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=S(28), pady=(S(22), S(18)))

        self.tab_scan = self._frame(self.notebook, "bg")
        self.tab_photo = self._frame(self.notebook, "bg")
        self.tab_history = self._frame(self.notebook, "bg")
        self.tab_settings = self._frame(self.notebook, "bg")
        for tab, key in ((self.tab_scan, "tab_scan"), (self.tab_photo, "tab_photo"),
                         (self.tab_history, "tab_history"), (self.tab_settings, "tab_settings")):
            self.notebook.add(tab, text=self.tr(key))

        self.setup_scan_tab()
        self.photo_osint_panel = PhotoOSINTPanel(self.tab_photo, self)
        self.setup_history_tab()
        self.setup_settings_tab()
        self.update_table_headings()

        self.notebook.bind("<<NotebookTabChanged>>", self.on_tab_change)
        self._bind_shortcuts()
        self.load_last_username()
        self.on_tab_change(None)
        self._update_empty_state()
        self._refresh_history_badge()
        self.check_first_launch_disclaimer()
        self.root.after(40, self._pump_ui_queue)

    def _log_tk_error(self, exc, val, tb):
        """Logs unexpected Tkinter callback exceptions to crash.log for headless .pyw debugging."""
        try:
            import traceback
            crash_file = os.path.join(APP_DATA_DIR, "crash.log")
            err_text = "".join(traceback.format_exception(exc, val, tb))
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open(crash_file, "a", encoding="utf-8") as f:
                f.write(f"\n[{timestamp}] Tkinter Callback Error:\n{err_text}\n")
        except Exception:
            pass

    def get_worker_session(self, pool_size=15):
        if not hasattr(self._thread_local, "session") or self._thread_local.session is None:
            self._thread_local.session = get_session(pool_size=pool_size)
        return self._thread_local.session

    def safe_after(self, delay, func, *args):
        self._ui_queue.put((delay, func, args))

    def _pump_ui_queue(self):
        try:
            for _ in range(35):
                try:
                    delay, func, args = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                if delay and delay > 0:
                    self.root.after(delay, lambda f=func, a=args: self._run_ui_callback(f, a))
                else:
                    self._run_ui_callback(func, args)
        except Exception:
            pass
        try:
            self.root.after(40, self._pump_ui_queue)
        except tk.TclError:
            pass

    def _run_ui_callback(self, func, args):
        try:
            func(*args)
        except tk.TclError:
            pass

    def tr(self, key):
        return TRANSLATIONS.get(self.current_lang, TRANSLATIONS["TR"]).get(key, key)

    def apply_windows_titlebar(self, window=None):
        target = window if window else self.root
        p = self.palette
        try:
            import ctypes
            target.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(target.winfo_id()) or target.winfo_id()
            dark_flag = ctypes.c_int(1 if p["is_dark"] else 0)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_flag), ctypes.sizeof(dark_flag))
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(dark_flag), ctypes.sizeof(dark_flag))
        except Exception:
            pass

    def apply_ttk_theme(self):
        p = self.palette
        S = UIKit.S
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", background=p["bg"], foreground=p["fg"], bordercolor=p["border"],
                        lightcolor=p["card"], darkcolor=p["card"], troughcolor=p["card"],
                        focuscolor=p["accent"], selectbackground=p["accent"], selectforeground="#ffffff",
                        fieldbackground=p["input"], font=UIKit.font(10))

        for nb in ("Main.TNotebook", "Clean.TNotebook"):
            style.layout(f"{nb}.Tab", [])
            style.layout(nb, [("Notebook.client", {"sticky": "nswe"})])
        style.configure("Main.TNotebook", background=p["bg"], borderwidth=0, padding=0, tabmargins=0,
                        lightcolor=p["bg"], darkcolor=p["bg"], bordercolor=p["bg"])
        style.configure("Clean.TNotebook", background=p["card"], borderwidth=0, padding=0, tabmargins=0,
                        lightcolor=p["card"], darkcolor=p["card"], bordercolor=p["card"])
        style.configure("TNotebook", background=p["card"], borderwidth=0, tabmargins=(S(6), S(6), S(6), 0),
                        lightcolor=p["card"], darkcolor=p["card"], bordercolor=p["border"])
        style.configure("TNotebook.Tab", background=p["card"], foreground=p["muted"], padding=(S(14), S(7)),
                        font=UIKit.font(9, "semibold"), borderwidth=0, lightcolor=p["card"],
                        darkcolor=p["card"], bordercolor=p["card"])
        style.map("TNotebook.Tab", background=[("selected", p["accent_soft"]), ("active", p["row_alt"])],
                  foreground=[("selected", p["accent_text"]), ("active", p["fg"])],
                  lightcolor=[("selected", p["accent_soft"])], bordercolor=[("selected", p["accent_soft"])],
                  expand=[("selected", (0, 0, 0, 0))])

        row_h = max(S(34), int(UIKit.fontobj(UIKit.font(10)).metrics("linespace") * 1.95))
        style.configure("Treeview", background=p["card"], fieldbackground=p["card"], foreground=p["fg"],
                        borderwidth=0, relief="flat", rowheight=row_h, font=UIKit.font(9), indent=S(18),
                        lightcolor=p["card"], darkcolor=p["card"], bordercolor=p["card"])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.map("Treeview", background=[("selected", p["tree_sel"])], foreground=[("selected", p["fg"])])
        style.configure("Treeview.Heading", background=p["card"], foreground=p["dim"],
                        font=UIKit.font(8, "semibold"), relief="flat", borderwidth=0,
                        padding=(S(10), S(9)), lightcolor=p["card"], darkcolor=p["card"], bordercolor=p["border"])
        style.map("Treeview.Heading", background=[("active", p["card"])], foreground=[("active", p["fg"])],
                  relief=[("active", "flat"), ("pressed", "flat")])
        style.configure("Treeview.Item", padding=(S(4), 0))

        for orient, sticky in (("Vertical", "ns"), ("Horizontal", "ew")):
            layout = [(f"{orient}.Scrollbar.trough", {"children": [(f"{orient}.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})], "sticky": sticky})]
            for name, trough in ((f"{orient}.TScrollbar", p["card"]), (f"Page.{orient}.TScrollbar", p["bg"])):
                style.layout(name, layout)
                style.configure(name, troughcolor=trough, background=p["border"], bordercolor=trough,
                                lightcolor=p["border"], darkcolor=p["border"], arrowsize=S(8),
                                gripcount=0, relief="flat", borderwidth=0)
                style.map(name, background=[("pressed", p["muted"]), ("active", p["border_strong"])],
                          lightcolor=[("active", p["border_strong"])], darkcolor=[("active", p["border_strong"])])

    def setup_header(self):
        p = self.palette
        self.header_frame = tk.Frame(self.root, bg=p["panel"], height=60, padx=18, pady=10)
        self.header_frame.pack(fill=tk.X, side=tk.TOP, pady=(0, 6))

        self.brand_frame = tk.Frame(self.header_frame, bg=p["panel"])
        self.brand_frame.pack(side=tk.LEFT)

        self.title_lbl = tk.Label(self.brand_frame, text="XR Osint Pro", font=("Segoe Script", 16, "bold"), bg=p["panel"], fg=p["accent"])
        self.title_lbl.pack(side=tk.LEFT, padx=(0, 10))

        self.subtitle_lbl = tk.Label(self.brand_frame, text="| All-In-One Username & Photo Intelligence Suite", font=("Segoe UI", 9), bg=p["panel"], fg=p["dim"])
        self.subtitle_lbl.pack(side=tk.LEFT)

        self.right_nav = tk.Frame(self.header_frame, bg=p["panel"])
        self.right_nav.pack(side=tk.RIGHT)

        self.btn_quick_user = tk.Button(
            self.right_nav, text=self.tr("tab_scan"), font=("Segoe UI", 9, "bold"),
            bg=p["accent"], fg="#ffffff", relief="flat", padx=12, pady=4, cursor="hand2",
            command=lambda: self.notebook.select(self.tab_scan)
        )
        self.btn_quick_user.pack(side=tk.LEFT, padx=4)

        self.btn_quick_photo = tk.Button(
            self.right_nav, text=self.tr("tab_photo"), font=("Segoe UI", 9, "bold"),
            bg=p["card"], fg=p["accent"], relief="flat", padx=12, pady=4, cursor="hand2",
            command=lambda: self.notebook.select(self.tab_photo)
        )
        self.btn_quick_photo.pack(side=tk.LEFT, padx=4)

        self.lang_badge = tk.Label(
            self.right_nav, text=f"🌐 {self.current_lang}", font=("Segoe UI", 9, "bold"),
            bg=p["card"], fg=p["accent"], padx=12, pady=4, cursor="hand2",
            highlightbackground=p["border"], highlightthickness=1
        )
        self.lang_badge.pack(side=tk.LEFT, padx=(8, 0))
        self.lang_badge.bind("<Button-1>", lambda e: self.notebook.select(self.tab_settings))

    def setup_scan_tab(self):
        S = UIKit.S
        page = self.tab_scan
        self.lbl_page_scan, self.lbl_page_scan_sub, actions = self._page_header(
            page, self.tr("page_scan_title"), self.tr("page_scan_sub"))
        self.export_btn = ModernButton(actions, text=self.tr("btn_export"), icon="download", variant="primary",
                                       surface="bg", command=self.export_report_dialog, tooltip="Ctrl+E")
        self.export_btn.pack(side=tk.RIGHT)
        self.copy_found_btn = ModernButton(actions, text=self.tr("btn_copy_found"), icon="copy", variant="secondary",
                                           surface="bg", icon_color="green", command=self.copy_found_links)
        self.copy_found_btn.pack(side=tk.RIGHT, padx=(0, S(8)))
        self.clear_btn = ModernButton(actions, text=self.tr("btn_clear"), icon="delete", variant="ghost",
                                      surface="bg", command=self.clear_table)
        self.clear_btn.pack(side=tk.RIGHT, padx=(0, S(6)))

        # ── Hero command card ──
        hero = self._card(page, pad=(22, 18, 22, 18))
        hero.pack(fill=tk.X, pady=(0, S(14)))
        self.input_card = hero
        hb = hero.body
        top_line = self._frame(hb, "card")
        top_line.pack(fill=tk.X, pady=(0, S(8)))
        self.lbl_uname = self._section_label(top_line, self.tr("target_title"))
        self.lbl_uname.pack(side=tk.LEFT)
        self.lbl_scope_info = self._label(top_line, self.tr("scope_info_core"), bg="card", fg="dim", size=8, anchor="e")
        self.lbl_scope_info.pack(side=tk.RIGHT)
        row = self._frame(hb, "card")
        row.pack(fill=tk.X)
        self.action_frame = self._frame(row, "card")
        self.action_frame.pack(side=tk.RIGHT, padx=(S(12), 0))
        self.scan_btn = ModernButton(self.action_frame, text=self.tr("btn_start"), icon="play", variant="primary", size="xl",
                                     surface="card", command=lambda: self.start_scan_thread(refresh=False), tooltip="Enter / F5")
        self.scan_btn.pack(side=tk.LEFT)
        self.refresh_btn = ModernButton(self.action_frame, text=self.tr("btn_refresh"), icon="refresh", variant="secondary",
                                        size="xl", surface="card", icon_color="accent", command=lambda: self.start_scan_thread(refresh=True))
        self.refresh_btn.pack(side=tk.LEFT, padx=(S(8), 0))
        self.cancel_btn = ModernButton(self.action_frame, text=self.tr("btn_cancel"), icon="stop", variant="danger", size="xl",
                                       surface="card", command=self.cancel_scan, tooltip="Esc")
        self.cancel_btn.configure(state=tk.DISABLED)
        self.cancel_btn.pack(side=tk.LEFT, padx=(S(8), 0))
        self.username_field = RoundedField(row, surface="card", icon="search", font_size=12, pad_y=19, radius=10,
                                           placeholder=self.tr("ph_username"))
        self.username_field.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.username_entry = self.username_field.entry
        self.username_entry.bind("<Return>", lambda e: self.start_scan_thread(refresh=False))

        # scope + depth + platform chips share one wrapping row
        self.core_cbs_row = self._paint(FlowFrame(hb, hgap=6, vgap=8), bg="card")
        self.core_cbs_row.pack(fill=tk.X, pady=(S(14), 0))
        self.platform_frame = self.core_cbs_row
        flow = self.core_cbs_row
        self.lbl_preset = self._label(flow, self.tr("scope_label"), bg="card", fg="muted", size=9, weight="semibold")
        flow.add(self.lbl_preset)
        self.scope_preset_combo = self._combo(flow, self.tr("preset_options"), width=28)
        self.scope_preset_combo.current(0)
        self.scope_preset_combo.bind("<<ComboboxSelected>>", self.on_scope_preset_changed)
        flow.add(self.scope_preset_combo, gap_before=4)
        self.lbl_depth = self._label(flow, self.tr("depth_label"), bg="card", fg="muted", size=9, weight="semibold")
        flow.add(self.lbl_depth, gap_before=14)
        self.depth_combo = self._combo(flow, self.tr("depth_options"), width=17)
        depth_idx = DEPTH_KEYS.index(self.scan_depth) if self.scan_depth in DEPTH_KEYS else 1
        self.depth_combo.set(self.tr("depth_options")[depth_idx])
        self.depth_combo.bind("<<ComboboxSelected>>", self.on_depth_changed)
        flow.add(self.depth_combo, gap_before=4)
        self.lbl_platforms = self._label(flow, self.tr("platforms_label"), bg="card", fg="muted", size=9, weight="semibold")
        flow.add(self.lbl_platforms, gap_before=18, group_start=True)
        self.platform_vars = {}
        self.platform_cbs = []
        self.select_all_var = tk.BooleanVar(value=True)
        self.select_all_cb = ChipToggle(flow, self.tr("btn_select_all"), self.select_all_var,
                                        command=self.toggle_all, surface="card")
        flow.add(self.select_all_cb, gap_before=4)
        for plat in SUPPORTED_PLATFORMS:
            var = tk.BooleanVar(value=True)
            self.platform_vars[plat] = var
            cb = ChipToggle(flow, plat, var, command=self._sync_select_all, surface="card")
            flow.add(cb)
            self.platform_cbs.append(cb)

        # ── Stat tiles ──
        self.metrics_frame = self._frame(page, "bg")
        self.metrics_frame.pack(fill=tk.X, pady=(0, S(14)))
        specs = [("card_total", "accent", "search"), ("card_found", "green", "accept"),
                 ("card_not_found", "dim", "cancel"), ("card_errors", "red", "warning")]
        tiles = []
        for col, (key, color, icon) in enumerate(specs):
            self.metrics_frame.columnconfigure(col, weight=1, uniform="metric")
            tiles.append(self._stat_tile(self.metrics_frame, col, key, color, icon))
        (self.card_total_title_lbl, self.card_total_lbl), (self.card_found_title_lbl, self.card_found_lbl), \
            (self.card_nf_title_lbl, self.card_nf_lbl), (self.card_err_title_lbl, self.card_err_lbl) = tiles
        self.metrics_frame.columnconfigure(4, weight=1, uniform="metric")
        prog = self._card(self.metrics_frame, pad=(16, 12, 16, 12))
        prog.grid(row=0, column=4, sticky="nsew", padx=(S(7), 0))
        self.progress = ProgressRing(prog.body, surface="card", size=52, thickness=5, color="accent")
        self.progress.pack(side=tk.LEFT, padx=(0, S(14)))
        pcol = self._frame(prog.body, "card")
        pcol.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.card_time_title_lbl = self._section_label(pcol, self.tr("stat_progress"))
        self.card_time_title_lbl.pack(anchor="w")
        self.card_time_lbl = self._label(pcol, self.tr("state_ready"), bg="card", fg="amber", size=13, weight="semibold", anchor="w")
        self.card_time_lbl.pack(anchor="w", fill=tk.X, pady=(S(2), 0))
        self.lbl_eta = self._label(pcol, "", bg="card", fg="dim", size=8, anchor="w")
        self.lbl_eta.pack(anchor="w", fill=tk.X)

        # ── Results card ──
        self.tree_card = self._card(page, pad=(0, 0, 0, 0), expand=True)
        self.tree_card.pack(fill=tk.BOTH, expand=True)
        rc = self.tree_card.body

        head = self._frame(rc, "card")
        head.pack(fill=tk.X, padx=S(20), pady=(S(16), S(10)))
        self.lbl_results_title = self._label(head, self.tr("results_title"), bg="card", fg="fg", size=12, weight="semibold")
        self.lbl_results_title.pack(side=tk.LEFT)
        self.lbl_result_count = self._label(head, "0", bg="accent_soft", fg="accent_text", size=9, weight="semibold", padx=S(9), pady=S(2))
        self.lbl_result_count.pack(side=tk.LEFT, padx=(S(10), 0))
        self.search_field = RoundedField(head, surface="card", icon="search", width_chars=26, font_size=9,
                                         placeholder=self.tr("ph_search_table"))
        self.search_field.pack(side=tk.RIGHT)
        self.search_entry = self.search_field.entry
        self.search_entry.bind("<KeyRelease>", lambda e: self.apply_filter())
        self.lbl_search = self.lbl_results_title

        self.filter_frame = self._paint(FlowFrame(rc, hgap=6, vgap=6), bg="card")
        self.filter_frame.pack(fill=tk.X, padx=S(20), pady=(0, S(12)))
        self.confidence_filter = Segmented(self.filter_frame, [strip_icon_prefix(v) for v in self.tr("conf_options")],
                                           surface="card", command=lambda i: self.on_confidence_filter_changed())
        self.filter_frame.add(self.confidence_filter)
        self.lbl_min_c = self.confidence_filter
        self.show_not_found_var = tk.BooleanVar(value=self.show_not_found)
        self.show_not_found_cb = ChipToggle(self.filter_frame, self.tr("cb_show_not_found"), self.show_not_found_var,
                                            command=self.on_toggle_not_found_cb, surface="card")
        self.filter_frame.add(self.show_not_found_cb, gap_before=10)
        self.group_by_platform_var = tk.BooleanVar(value=True)
        self.group_cb = ChipToggle(self.filter_frame, self.tr("cb_group"), self.group_by_platform_var,
                                   command=self.apply_filter, surface="card")
        self.filter_frame.add(self.group_cb)
        self.auto_refresh_var = tk.BooleanVar(value=self.auto_refresh_enabled)
        self.auto_refresh_cb = ChipToggle(self.filter_frame, self.tr("cb_auto_refresh"), self.auto_refresh_var,
                                          command=self.on_toggle_auto_refresh, surface="card")
        self.filter_frame.add(self.auto_refresh_cb)

        self._separator(rc, "border")

        # footer (packed before body so it stays visible)
        foot = self._frame(rc, "card")
        foot.pack(side=tk.BOTTOM, fill=tk.X, padx=S(20), pady=(S(8), S(10)))
        self.status_frame = foot
        # platform progress is packed first so a long status text is clipped instead of overlapping it
        self.platform_status_label = self._label(foot, "", bg="card", fg="dim", size=8)
        self.platform_status_label.pack(side=tk.RIGHT, padx=(S(12), 0))
        self.status_label = self._label(foot, self.tr("status_ready"), bg="card", fg="muted", size=9, weight="semibold",
                                        anchor="w", width=1)
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._separator(rc, "border").pack_configure(side=tk.BOTTOM)

        body = self._frame(rc, "card")
        body.pack(fill=tk.BOTH, expand=True)
        self.progress_box = body
        self.tree_frame = self._frame(body, "card")
        self.tree_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(S(12), S(4)), pady=(S(4), S(4)))

        columns = ("platform", "username", "confidence", "url")
        self.tree = ttk.Treeview(self.tree_frame, columns=columns, show="tree headings", height=14, selectmode="browse")
        self.tree.column("#0", width=S(230), minwidth=S(150), anchor="w", stretch=False)
        self.tree.column("platform", width=S(120), anchor="w", stretch=False)
        self.tree.column("username", width=S(190), anchor="w", stretch=False)
        self.tree.column("confidence", width=S(300), anchor="w", stretch=True)
        self.tree.column("url", width=S(360), anchor="w", stretch=True)
        self.configure_tree_tags(self.tree)
        scrollbar = ttk.Scrollbar(self.tree_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda e: self.open_link(self.tree) if self._selected_is_result(self.tree) else None)
        self.tree.bind("<Control-c>", lambda e: self.copy_link(self.tree))
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        self.empty_state = self._frame(self.tree_frame, "card")
        IconBadge(self.empty_state, "search", color="accent", surface="card", size=64, icon_size=22).pack(pady=(0, S(14)))
        self.lbl_empty_title = self._label(self.empty_state, self.tr("empty_scan_title"), bg="card", fg="fg", size=12, weight="semibold")
        self.lbl_empty_title.pack()
        self.lbl_empty_hint = self._label(self.empty_state, self.tr("empty_scan_hint"), bg="card", fg="muted", size=9)
        self.lbl_empty_hint.pack(pady=(S(4), 0))

        self._build_detail_drawer(body)

        self.context_menu = self._menu(self.tab_scan)
        self.context_menu.add_command(label=self.tr("ctx_open_isolated"), command=lambda: self.open_link(self.tree))
        self.context_menu.add_command(label=self.tr("ctx_copy_url"), command=lambda: self.copy_link(self.tree))
        self.context_menu.add_command(label=self.tr("ctx_copy_username"), command=lambda: self.copy_username(self.tree))
        self.context_menu.add_separator()
        self.context_menu.add_command(label=self.tr("ctx_google_dork"), command=lambda: self.search_google_dork(self.tree))
        self.context_menu.add_command(label=self.tr("ctx_roblox_inspect"), command=self.inspect_roblox_selected)
        self.tree.bind("<Button-3>", self.show_context_menu)

        self.on_confidence_filter_changed()

    def configure_tree_tags(self, tree_widget):
        p = self.palette
        tree_widget.tag_configure("odd", background=p["row_alt"])
        tree_widget.tag_configure("pinned_found", foreground=p["fg"], font=UIKit.font(9, "semibold"))
        tree_widget.tag_configure("high_conf", foreground=p["fg"], font=UIKit.font(9, "semibold"))
        tree_widget.tag_configure("med_conf", foreground=p["amber"])
        tree_widget.tag_configure("low_conf", foreground=p["accent_text"])
        tree_widget.tag_configure("not_found", foreground=p["dim"])
        tree_widget.tag_configure("unverified_status", foreground=p["amber"])
        tree_widget.tag_configure("rate_limited", foreground=p["amber"])
        tree_widget.tag_configure("error_status", foreground=mix_color(p["red"], p["fg"], 0.15))
        tree_widget.tag_configure("blocked_status", foreground=mix_color(p["red"], p["fg"], 0.15))
        tree_widget.tag_configure("category_header", foreground=p["fg"], background=mix_color(p["card"], p["fg"], 0.035),
                                  font=UIKit.font(9, "bold"))
        tree_widget.tag_configure("gps_row", foreground=p["green"])
        tree_widget.tag_configure("warn_row", foreground=p["amber"])

    def create_metric_card(self, parent, title, initial_val, color):
        p = self.palette
        card = tk.Frame(parent, bg=p["card"], padx=14, pady=8, highlightbackground=p["border"], highlightthickness=1)
        card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=4)
        t_lbl = tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), bg=p["card"], fg=p["muted"])
        t_lbl.pack(anchor="w")
        v_lbl = tk.Label(card, text=initial_val, font=("Segoe UI", 14, "bold"), bg=p["card"], fg=color)
        v_lbl.pack(anchor="w", pady=(2, 0))
        self.metric_cards.append((card, t_lbl, v_lbl))
        return t_lbl, v_lbl

    def setup_history_tab(self):
        S = UIKit.S
        page = self.tab_history
        self.lbl_page_hist, self.lbl_page_hist_sub, _ = self._page_header(
            page, self.tr("page_history_title"), self.tr("page_history_sub"))

        wrap = self._frame(page, "bg")
        wrap.pack(fill=tk.BOTH, expand=True)

        left_holder = self._frame(wrap, "bg", width=S(380))
        left_holder.pack(side=tk.LEFT, fill=tk.Y, padx=(0, S(14)))
        left_holder.pack_propagate(False)
        self.hist_list_frame = self._card(left_holder, pad=(0, 0, 0, 0), expand=True)
        self.hist_list_frame.pack(fill=tk.BOTH, expand=True)
        lb = self.hist_list_frame.body

        head = self._frame(lb, "card")
        head.pack(fill=tk.X, padx=S(18), pady=(S(16), S(10)))
        self.lbl_hist_title = self._label(head, self.tr("history_title"), bg="card", fg="fg", size=11, weight="semibold")
        self.lbl_hist_title.pack(side=tk.LEFT)
        self.lbl_hist_count = self._label(head, "0", bg="accent_soft", fg="accent_text", size=9, weight="semibold", padx=S(8), pady=S(1))
        self.lbl_hist_count.pack(side=tk.LEFT, padx=(S(8), 0))

        self.hist_btn_box = self._frame(lb, "card")
        self.hist_btn_box.pack(side=tk.BOTTOM, fill=tk.X, padx=S(18), pady=(S(10), S(16)))
        self.btn_hist_del = ModernButton(self.hist_btn_box, text=self.tr("history_delete"), icon="delete", variant="secondary",
                                         icon_color="red", size="sm", surface="card", command=self.delete_selected_history)
        self.btn_hist_del.pack(side=tk.LEFT)
        self.btn_hist_clear = ModernButton(self.hist_btn_box, text=self.tr("history_clear_all"), icon="cancel", variant="ghost",
                                           size="sm", surface="card", command=self.clear_all_history)
        self.btn_hist_clear.pack(side=tk.RIGHT)
        self._separator(lb, "border").pack_configure(side=tk.BOTTOM)

        list_holder = self._frame(lb, "card")
        list_holder.pack(fill=tk.BOTH, expand=True, padx=(S(8), S(4)), pady=(0, S(4)))
        self.history_list = ttk.Treeview(list_holder, columns=("date", "found"), show="tree headings", selectmode="browse")
        self.history_list.column("#0", width=S(150), anchor="w", stretch=True)
        self.history_list.column("date", width=S(120), anchor="w", stretch=False)
        self.history_list.column("found", width=S(64), anchor="center", stretch=False)
        self.configure_tree_tags(self.history_list)
        hl_scroll = ttk.Scrollbar(list_holder, orient=tk.VERTICAL, command=self.history_list.yview)
        self.history_list.configure(yscroll=hl_scroll.set)
        self.history_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        hl_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.history_list.bind("<<TreeviewSelect>>", self.load_history_details)
        self.history_list.bind("<Delete>", lambda e: self.delete_selected_history())

        self.hist_detail_frame = self._card(wrap, pad=(0, 0, 0, 0), expand=True)
        self.hist_detail_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        db = self.hist_detail_frame.body
        self.h_search_frame = self._frame(db, "card")
        self.h_search_frame.pack(fill=tk.X, padx=S(20), pady=(S(16), S(12)))
        tcol = self._frame(self.h_search_frame, "card")
        tcol.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.lbl_hist_detail_title = self._label(tcol, self.tr("results_title"), bg="card", fg="fg", size=12, weight="semibold", anchor="w")
        self.lbl_hist_detail_title.pack(anchor="w")
        self.lbl_hist_meta = self._label(tcol, "", bg="card", fg="muted", size=9, anchor="w")
        self.lbl_hist_meta.pack(anchor="w")
        self.btn_hist_send = ModernButton(self.h_search_frame, text=self.tr("hist_send"), icon="play", variant="secondary",
                                          icon_color="accent", size="sm", surface="card", command=self._send_history_target)
        self.btn_hist_send.pack(side=tk.RIGHT, padx=(S(10), 0))
        self.history_search_field = RoundedField(self.h_search_frame, surface="card", icon="search", width_chars=26,
                                                 font_size=9, placeholder=self.tr("ph_history_search"))
        self.history_search_field.pack(side=tk.RIGHT)
        self.history_search_entry = self.history_search_field.entry
        self.history_search_entry.bind("<KeyRelease>", lambda e: self.filter_history_tree())
        self.lbl_hist_search = self.lbl_hist_detail_title
        self._separator(db, "border")

        tree_holder = self._frame(db, "card")
        tree_holder.pack(fill=tk.BOTH, expand=True, padx=(S(12), S(4)), pady=(S(4), S(8)))
        columns = ("platform", "username", "confidence", "url")
        self.history_tree = ttk.Treeview(tree_holder, columns=columns, show="tree headings", selectmode="browse")
        self.history_tree["displaycolumns"] = ("username", "confidence", "url")
        self.history_tree.column("#0", width=S(200), anchor="w", stretch=False)
        for col, width, stretch in (("platform", 120, False), ("username", 190, False), ("confidence", 280, True), ("url", 330, True)):
            self.history_tree.column(col, width=S(width), anchor="w", stretch=stretch)
        self.configure_tree_tags(self.history_tree)
        h_scroll = ttk.Scrollbar(tree_holder, orient=tk.VERTICAL, command=self.history_tree.yview)
        self.history_tree.configure(yscroll=h_scroll.set)
        self.history_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        h_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.hist_empty = self._frame(tree_holder, "card")
        IconBadge(self.hist_empty, "history", color="accent", surface="card", size=64, icon_size=22).pack(pady=(0, S(14)))
        self.lbl_hist_empty_title = self._label(self.hist_empty, self.tr("empty_hist_title"), bg="card", fg="fg", size=12, weight="semibold")
        self.lbl_hist_empty_title.pack()
        self.lbl_hist_empty_hint = self._label(self.hist_empty, self.tr("empty_hist_hint"), bg="card", fg="muted", size=9)
        self.lbl_hist_empty_hint.pack(pady=(S(4), 0))
        self.hist_empty.place(relx=0.5, rely=0.5, anchor="center")

        self.history_tree.bind("<Double-1>", lambda e: self.open_link(self.history_tree))
        self.h_context_menu = self._menu(self.tab_history)
        self.h_context_menu.add_command(label=self.tr("ctx_open_isolated"), command=lambda: self.open_link(self.history_tree))
        self.h_context_menu.add_command(label=self.tr("ctx_copy_url"), command=lambda: self.copy_link(self.history_tree))
        self.h_context_menu.add_separator()
        self.h_context_menu.add_command(label=self.tr("history_load"), command=self.load_history_item_to_scan)
        self.history_tree.bind("<Button-3>", lambda e: self.show_context_menu(e, self.history_tree, self.h_context_menu))

    def setup_settings_tab(self):
        S = UIKit.S
        self._settings_titles = []
        self.lbl_set_title, self.lbl_set_header, actions = self._page_header(
            self.tab_settings, self.tr("settings_title"), self.tr("settings_header"))
        self.btn_save_settings = ModernButton(actions, text=self.tr("settings_save_btn"), icon="save", variant="primary",
                                              surface="bg", command=self.save_settings)
        self.btn_save_settings.pack(side=tk.RIGHT)
        self.lbl_settings_footer = self._label(actions, self.tr("settings_footer_hint"), bg="bg", fg="dim", size=8)
        self.lbl_settings_footer.pack(side=tk.RIGHT, padx=(0, S(14)))

        self.settings_scroll = ScrollableFrame(self.tab_settings, surface="bg")
        self.settings_scroll.pack(fill=tk.BOTH, expand=True)
        page = self.settings_scroll.body
        self.settings_card = page
        grid = self._frame(page, "bg")
        grid.pack(fill=tk.BOTH, expand=True, padx=(0, S(10)))
        grid.columnconfigure(0, weight=1, uniform="settings")
        grid.columnconfigure(1, weight=1, uniform="settings")

        sec = self._settings_section(grid, 0, 0, "sec_appearance", "sec_appearance_sub", "eye", "purple")
        self.lang_row, self.lbl_set_lang = self._settings_row(sec, "settings_lang")
        self.lang_combo = self._combo(self.lang_row, list(LANG_LABELS.values()), width=30)
        self.lang_combo.set(LANG_LABELS.get(self.current_lang, LANG_LABELS["TR"]))
        self.lang_combo.pack(anchor="w")
        self.theme_row, self.lbl_set_theme = self._settings_row(sec, "settings_theme")
        self.theme_combo = self._combo(self.theme_row, self.tr("theme_options"), width=30)
        t_idx = THEME_KEYS.index(self.theme_mode) if self.theme_mode in THEME_KEYS else 0
        self.theme_combo.set(self.tr("theme_options")[t_idx])
        self.theme_combo.pack(anchor="w")

        sec = self._settings_section(grid, 0, 1, "sec_engine", "sec_engine_sub", "target", "accent")
        self.depth_row, self.lbl_set_depth = self._settings_row(sec, "settings_depth")
        self.settings_depth_combo = self._combo(self.depth_row, self.tr("depth_options"), width=30)
        cur_d_idx = DEPTH_KEYS.index(self.scan_depth) if self.scan_depth in DEPTH_KEYS else 1
        self.settings_depth_combo.set(self.tr("depth_options")[cur_d_idx])
        self.settings_depth_combo.pack(anchor="w")
        self.nf_row = self._frame(sec, "card")
        self.nf_row.pack(fill=tk.X, pady=(S(14), S(4)))
        self.settings_show_nf_var = tk.BooleanVar(value=self.show_not_found)
        self.settings_show_nf_cb = ToggleSwitch(self.nf_row, self.settings_show_nf_var, surface="card")
        self.settings_show_nf_cb.pack(side=tk.RIGHT)
        self.lbl_set_nf = self._label(self.nf_row, self.tr("settings_show_not_found").rstrip(":"), bg="card", fg="fg", size=9, weight="semibold", anchor="w")
        self.lbl_set_nf.pack(side=tk.LEFT, fill=tk.X, expand=True)
        two = self._frame(sec, "card")
        two.pack(fill=tk.X)
        two.columnconfigure(0, weight=1, uniform="two")
        two.columnconfigure(1, weight=1, uniform="two")
        self.cycle_row = self._frame(two, "card")
        self.cycle_row.grid(row=0, column=0, sticky="ew", padx=(0, S(8)), pady=(S(8), 0))
        self.lbl_set_cycle = self._label(self.cycle_row, self.tr("settings_auto_cycle_limit").rstrip(":"), bg="card", fg="fg", size=9, weight="semibold", anchor="w")
        self.lbl_set_cycle.pack(anchor="w", pady=(0, S(6)))
        self.cycle_combo = self._combo(self.cycle_row, ["3", "5", "10", "20", "Unlimited"], width=10)
        self.cycle_combo.set("Unlimited" if self.max_auto_cycles >= 9999 else str(self.max_auto_cycles))
        self.cycle_combo.pack(anchor="w", fill=tk.X)
        self.interval_row = self._frame(two, "card")
        self.interval_row.grid(row=0, column=1, sticky="ew", pady=(S(8), 0))
        self.lbl_set_interval = self._label(self.interval_row, self.tr("settings_interval").rstrip(":"), bg="card", fg="fg", size=9, weight="semibold", anchor="w")
        self.lbl_set_interval.pack(anchor="w", pady=(0, S(6)))
        self.interval_combo = self._combo(self.interval_row, ["15", "30", "60", "120", "300"], width=10)
        cur_inv = get_db_setting("auto_refresh_interval", "60")
        self.interval_combo.set(cur_inv if cur_inv in ["15", "30", "60", "120", "300"] else "60")
        self.interval_combo.pack(anchor="w", fill=tk.X)

        sec = self._settings_section(grid, 1, 0, "sec_network", "sec_network_sub", "shield", "green")
        self.proxy_row, self.lbl_set_proxy = self._settings_row(sec, "settings_proxy")
        proxy_line = self._frame(self.proxy_row, "card")
        proxy_line.pack(fill=tk.X)
        self.btn_test_proxy = ModernButton(proxy_line, text=self.tr("btn_test_proxy"), icon="link", variant="secondary",
                                           icon_color="green", surface="card", command=self._test_proxy_connection)
        self.btn_test_proxy.pack(side=tk.RIGHT, padx=(S(8), 0))
        self.proxy_field = RoundedField(proxy_line, surface="card", icon="globe", font_size=9, placeholder="socks5h://127.0.0.1:9050")
        self.proxy_field.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.proxy_entry = self.proxy_field.entry
        self.proxy_entry.insert(0, get_db_setting("proxy_url", ""))
        self.lbl_proxy_hint = self._settings_hint(self.proxy_row, "settings_proxy_hint")
        self.ua_row, self.lbl_set_ua = self._settings_row(sec, "settings_ua_contact")
        self.ua_field = RoundedField(self.ua_row, surface="card", icon="contact", font_size=9, placeholder="mail@example.com")
        self.ua_field.pack(fill=tk.X)
        self.ua_entry = self.ua_field.entry
        self.ua_entry.insert(0, get_db_setting("custom_ua_contact", ""))
        self.lbl_ua_hint = self._settings_hint(self.ua_row, "settings_ua_hint")

        sec = self._settings_section(grid, 1, 1, "sec_api", "sec_api_sub", "tag", "amber")
        self.token_row, self.lbl_set_token = self._settings_row(sec, "settings_twitter_token")
        token_line = self._frame(self.token_row, "card")
        token_line.pack(fill=tk.X)
        self.token_visible = False
        self.btn_toggle_token = ModernButton(token_line, icon="eye", variant="secondary", surface="card",
                                             command=self.toggle_token_visibility)
        self.btn_toggle_token.pack(side=tk.RIGHT, padx=(S(8), 0))
        self.token_field = RoundedField(token_line, surface="card", icon="tag", font_size=9, show="•")
        self.token_field.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.token_entry = self.token_field.entry
        self.token_entry.insert(0, self.twitter_bearer_token)
        self.lbl_set_hint = self._settings_hint(self.token_row, "settings_token_hint")
        data_row, self.lbl_data_folder = self._settings_row(sec, "data_folder")
        data_line = self._frame(data_row, "card")
        data_line.pack(fill=tk.X)
        self.btn_open_data = ModernButton(data_line, text=self.tr("btn_open_folder"), icon="folder", variant="secondary",
                                          icon_color="amber", surface="card", command=self._open_data_folder)
        self.btn_open_data.pack(side=tk.RIGHT, padx=(S(8), 0))
        self._label(data_line, APP_DATA_DIR, bg="card", fg="muted", font=("Consolas", 9), anchor="w").pack(side=tk.LEFT, fill=tk.X, expand=True)

    def apply_runtime_theme(self):
        self.palette = resolve_palette(self.theme_mode)
        UIKit.palette = self.palette
        self.apply_ttk_theme()
        self.apply_windows_titlebar()
        self.root.configure(bg=self.palette["bg"])
        alive = []
        for widget, roles in self._themed:
            try:
                if widget.winfo_exists():
                    self._apply_roles(widget, roles)
                    alive.append((widget, roles))
            except tk.TclError:
                pass
        self._themed = alive
        UIKit.refresh_all()
        for tree in (self.tree, self.history_tree, self.history_list):
            self.configure_tree_tags(tree)
        self.photo_osint_panel.apply_theme()
        self._update_theme_item()
        self.apply_filter()
        self.refresh_history_list()
        if self.current_history_rows:
            self.filter_history_tree()
        self._hide_detail()
        self.on_tab_change(None)

    def _test_proxy_connection(self):
        raw_p = self.proxy_entry.get().strip()
        if not raw_p:
            messagebox.showinfo(self.tr("proxy_test_title"), self.tr("proxy_test_enter"), parent=self.root)
            return
        test_p = raw_p
        if test_p.lower().startswith("socks5://"):
            test_p = "socks5h://" + test_p[9:]
        elif test_p.lower().startswith("socks4://"):
            test_p = "socks4a://" + test_p[9:]
        if test_p.lower().startswith(("socks4", "socks5")):
            try:
                import socks
            except ImportError:
                messagebox.showerror(
                    self.tr("proxy_test_title"),
                    self.tr("proxy_pysocks_missing"),
                    parent=self.root
                )
                return

        def _worker():
            try:
                session = requests.Session()
                r = session.get(
                    "https://check.torproject.org/api/ip",
                    proxies={"http": test_p, "https": test_p},
                    headers={"User-Agent": "XR-OSINT-Verifier/8.0"},
                    timeout=8
                )
                data = r.json()
                ip = data.get("IP", "Unknown")
                is_tor = "✓ Evet (Tor Çıkışı)" if data.get("IsTor") else "✗ Hayır (Standart Proxy)"
                if self.current_lang == "EN":
                    is_tor = "✓ Yes (Tor Exit Node)" if data.get("IsTor") else "✗ No (Standard Proxy)"
                elif self.current_lang == "RU":
                    is_tor = "✓ Да (Узел Tor)" if data.get("IsTor") else "✗ Нет (Обычный прокси)"

                msg = self.tr("proxy_success").format(ip, is_tor, test_p)
                self.safe_after(0, lambda: messagebox.showinfo(
                    self.tr("proxy_test_title"),
                    msg,
                    parent=self.root
                ))
            except Exception as ex:
                msg = self.tr("proxy_failed").format(str(ex))
                self.safe_after(0, lambda err=msg: messagebox.showerror(
                    self.tr("proxy_test_title"),
                    err,
                    parent=self.root
                ))

        threading.Thread(target=_worker, daemon=True).start()

    def save_settings(self):
        sel_lang = self.lang_combo.get()
        self.current_lang = "EN" if "EN" in sel_lang else ("RU" if "RU" in sel_lang else "TR")
        set_db_setting("language", self.current_lang)
        t_idx = max(0, self.theme_combo.current())
        if t_idx < len(THEME_KEYS):
            self.theme_mode = THEME_KEYS[t_idx]
            set_db_setting("theme_mode", self.theme_mode)
        sel_depth_idx = max(0, self.settings_depth_combo.current())
        if sel_depth_idx < len(DEPTH_KEYS):
            self.scan_depth = DEPTH_KEYS[sel_depth_idx]
            set_db_setting("scan_depth", self.scan_depth)
        self.show_not_found = self.settings_show_nf_var.get()
        self.show_not_found_var.set(self.show_not_found)
        set_db_setting("show_not_found", "1" if self.show_not_found else "0")
        sel_cycle = self.cycle_combo.get()
        if "Unlimited" in sel_cycle or "Sınırsız" in sel_cycle:
            self.max_auto_cycles = 999999
        else:
            try:
                self.max_auto_cycles = int(sel_cycle)
            except ValueError:
                self.max_auto_cycles = 5
        set_db_setting("auto_cycle_limit", str(self.max_auto_cycles))
        self.twitter_bearer_token = self.token_entry.get().strip()
        set_db_setting("twitter_token", dpapi_encrypt(self.twitter_bearer_token))
        proxy_val = self.proxy_entry.get().strip()
        if proxy_val.lower().startswith("socks5://"):
            proxy_val = "socks5h://" + proxy_val[9:]
        elif proxy_val.lower().startswith("socks4://"):
            proxy_val = "socks4a://" + proxy_val[9:]
        if proxy_val.lower().startswith(("socks4", "socks5")):
            if importlib.util.find_spec("socks") is None:
                messagebox.showwarning(self.tr("proxy_test_title"), self.tr("proxy_pysocks_missing"), parent=self.root)
        set_db_setting("proxy_url", proxy_val)
        if proxy_val != self.proxy_entry.get().strip():
            self.proxy_entry.delete(0, tk.END)
            self.proxy_entry.insert(0, proxy_val)
        set_db_setting("custom_ua_contact", self.ua_entry.get().strip())
        if self.twitter_bearer_token:
            enc_check = dpapi_encrypt(self.twitter_bearer_token)
            if enc_check and not enc_check.startswith("DPAPI:"):
                messagebox.showwarning(self.tr("dpapi_warn_title"), self.tr("dpapi_warn_msg"), parent=self.root)
        set_db_setting("auto_refresh_interval", self.interval_combo.get().strip())
        close_all_active_sessions()
        self.apply_runtime_theme()
        self.apply_language_change()
        self.toast(self.tr("toast_settings_saved"), "success")

    def apply_language_change(self):
        global _CURRENT_UI_LANG
        _CURRENT_UI_LANG = self.current_lang
        tr = self.tr
        self.subtitle_lbl.config(text=tr("app_tagline"))
        self.lbl_menu.config(text=tr("menu_label"))
        self.lbl_prefs.config(text=tr("prefs_label"))
        for key, item in self.nav_items.items():
            item.set_text(tr(f"nav_{key}"))
        self.lang_item.set_text(tr("lang_name"))
        self.lang_item.set_badge(self.current_lang)
        self._update_theme_item()
        for tab, key in ((self.tab_scan, "tab_scan"), (self.tab_photo, "tab_photo"),
                         (self.tab_history, "tab_history"), (self.tab_settings, "tab_settings")):
            self.notebook.tab(tab, text=tr(key))

        self.lbl_page_scan.config(text=tr("page_scan_title"))
        self.lbl_page_scan_sub.config(text=tr("page_scan_sub"))
        self.lbl_uname.config(text=tr("target_title").upper())
        self.username_entry.set_placeholder(tr("ph_username"))
        self.search_entry.set_placeholder(tr("ph_search_table"))
        self.history_search_entry.set_placeholder(tr("ph_history_search"))
        self.lbl_results_title.config(text=tr("results_title"))
        self.select_all_cb.config(text=tr("btn_select_all"))
        self.lbl_preset.config(text=tr("scope_label"))
        self.lbl_depth.config(text=tr("depth_label"))
        self.lbl_platforms.config(text=tr("platforms_label"))
        cur_p_idx = max(self.scope_preset_combo.current(), 0)
        preset_opts = tr("preset_options")
        self.scope_preset_combo["values"] = preset_opts
        self.scope_preset_combo.set(preset_opts[cur_p_idx])
        self.update_scope_info_label(cur_p_idx)
        self.scan_btn.config(text=tr("btn_start"))
        self.refresh_btn.config(text=tr("btn_refresh"))
        self.cancel_btn.config(text=tr("btn_cancel"))
        self.clear_btn.config(text=tr("btn_clear"))
        self.export_btn.config(text=tr("btn_export"))
        self.copy_found_btn.config(text=tr("btn_copy_found"))
        self.card_total_title_lbl.config(text=tr("card_total").upper())
        self.card_found_title_lbl.config(text=tr("card_found").upper())
        self.card_nf_title_lbl.config(text=tr("card_not_found").upper())
        self.card_err_title_lbl.config(text=tr("card_errors").upper())
        self.card_time_title_lbl.config(text=tr("stat_progress").upper())

        cur_d_idx = DEPTH_KEYS.index(self.scan_depth) if self.scan_depth in DEPTH_KEYS else 1
        depth_opts = tr("depth_options")
        for combo in (self.depth_combo, self.settings_depth_combo):
            combo["values"] = depth_opts
            combo.set(depth_opts[cur_d_idx])
        cur_t_idx = THEME_KEYS.index(self.theme_mode) if self.theme_mode in THEME_KEYS else 0
        theme_opts = tr("theme_options")
        self.theme_combo["values"] = theme_opts
        self.theme_combo.set(theme_opts[cur_t_idx])
        cur_idx = max(self.confidence_filter.current(), 0)
        self.confidence_filter["values"] = [strip_icon_prefix(v) for v in tr("conf_options")]
        self.confidence_filter.current(cur_idx)

        self.show_not_found_cb.config(text=tr("cb_show_not_found"))
        self.auto_refresh_cb.config(text=tr("cb_auto_refresh"))
        self.group_cb.config(text=tr("cb_group"))
        self.core_cbs_row.refresh()
        self.filter_frame.refresh()
        self.lbl_empty_title.config(text=tr("empty_scan_title"))
        self.lbl_empty_hint.config(text=tr("empty_scan_hint"))
        self.lbl_detail_title.config(text=tr("detail_title").upper())

        self.lbl_page_hist.config(text=tr("page_history_title"))
        self.lbl_page_hist_sub.config(text=tr("page_history_sub"))
        self.lbl_hist_title.config(text=tr("history_title"))
        self.btn_hist_del.config(text=tr("history_delete"))
        self.btn_hist_clear.config(text=tr("history_clear_all"))
        self.btn_hist_send.config(text=tr("hist_send"))
        self.lbl_hist_empty_title.config(text=tr("empty_hist_title"))
        self.lbl_hist_empty_hint.config(text=tr("empty_hist_hint"))

        self.lbl_set_title.config(text=tr("settings_title"))
        self.lbl_set_header.config(text=tr("settings_header"))
        for lbl, key in self._settings_titles:
            lbl.config(text=tr(key))
        for lbl, key in ((self.lbl_set_lang, "settings_lang"), (self.lbl_set_theme, "settings_theme"),
                         (self.lbl_set_depth, "settings_depth"), (self.lbl_set_nf, "settings_show_not_found"),
                         (self.lbl_set_cycle, "settings_auto_cycle_limit"), (self.lbl_set_interval, "settings_interval"),
                         (self.lbl_set_proxy, "settings_proxy"), (self.lbl_set_ua, "settings_ua_contact"),
                         (self.lbl_set_token, "settings_twitter_token"), (self.lbl_data_folder, "data_folder")):
            lbl.config(text=tr(key).rstrip(":"))
        self.lbl_proxy_hint.config(text=tr("settings_proxy_hint"))
        self.lbl_ua_hint.config(text=tr("settings_ua_hint"))
        self.lbl_set_hint.config(text=tr("settings_token_hint"))
        self.btn_test_proxy.config(text=tr("btn_test_proxy"))
        self.btn_open_data.config(text=tr("btn_open_folder"))
        self.btn_save_settings.config(text=tr("settings_save_btn"))
        self.lbl_settings_footer.config(text=tr("settings_footer_hint"))

        for i, label in ((0, "ctx_open_isolated"), (1, "ctx_copy_url"), (2, "ctx_copy_username"), (4, "ctx_google_dork"), (5, "ctx_roblox_inspect")):
            self.context_menu.entryconfig(i, label=tr(label))
        for i, label in ((0, "ctx_open_isolated"), (1, "ctx_copy_url"), (3, "history_load")):
            self.h_context_menu.entryconfig(i, label=tr(label))

        self.update_table_headings()
        self.photo_osint_panel.apply_language()
        if not self.scan_in_progress:
            self.status_label.config(text=tr("status_ready"))
            self.card_time_lbl.config(text=tr("state_ready"))
        self.apply_filter()
        if self.current_history_rows:
            self.filter_history_tree()
        self._hide_detail()
        self.on_confidence_filter_changed()

    def get_current_scope_preset(self):
        idx = self.scope_preset_combo.current() if hasattr(self, "scope_preset_combo") else 0
        return SCOPE_PRESET_KEYS[idx] if 0 <= idx < len(SCOPE_PRESET_KEYS) else "core_6"

    def get_platforms_for_preset(self, preset_key):
        if preset_key == "core_6":
            return [p for p, var in self.platform_vars.items() if var.get()]
        if preset_key == "all_global":
            return list(OSINT_SITE_CATALOG.keys())
        cat_map = {
            "tech": "Tech / Coding",
            "social": "Social / Community",
            "gaming": "Gaming",
            "creative": "Creative / Media",
            "identity": "Identity / Professional",
        }
        target_cat = cat_map.get(preset_key)
        if not target_cat:
            return list(OSINT_SITE_CATALOG.keys())
        return [p for p, data in OSINT_SITE_CATALOG.items() if data.get("category") == target_cat]

    def on_scope_preset_changed(self, event=None):
        idx = self.scope_preset_combo.current() if hasattr(self, "scope_preset_combo") else 0
        self.update_scope_info_label(idx)
        self._sync_platform_chip_state()

    def update_scope_info_label(self, idx=0):
        info_keys = [
            "scope_info_core",
            "scope_info_global",
            "scope_info_tech",
            "scope_info_social",
            "scope_info_gaming",
            "scope_info_creative",
            "scope_info_identity",
        ]
        key = info_keys[idx] if 0 <= idx < len(info_keys) else "scope_info_core"
        if hasattr(self, "lbl_scope_info"):
            self.lbl_scope_info.config(text=self.tr(key))

    def on_depth_changed(self, event=None):
        idx = max(0, self.depth_combo.current())
        if idx < len(DEPTH_KEYS):
            self.scan_depth = DEPTH_KEYS[idx]
            set_db_setting("scan_depth", self.scan_depth)

    def on_confidence_filter_changed(self, event=None):
        if hasattr(self, "show_not_found_cb") and hasattr(self, "confidence_filter"):
            self.show_not_found_cb.config(state=tk.NORMAL if self.confidence_filter.current() == 0 else tk.DISABLED)
        self.apply_filter()

    def on_toggle_not_found_cb(self):
        self.show_not_found = self.show_not_found_var.get()
        set_db_setting("show_not_found", "1" if self.show_not_found else "0")
        self.settings_show_nf_var.set(self.show_not_found)
        self.apply_filter()

    def on_toggle_auto_refresh(self):
        self.auto_refresh_enabled = self.auto_refresh_var.get()
        set_db_setting("auto_refresh", "1" if self.auto_refresh_enabled else "0")
        if self.auto_refresh_enabled:
            self.auto_refresh_cycle_count = 0

    def toggle_token_visibility(self):
        self.token_visible = not self.token_visible
        self.token_entry.config(show="" if self.token_visible else "•")
        self.btn_toggle_token.configure(variant="primary" if self.token_visible else "secondary")

    def get_filter_min_score(self):
        idx = self.confidence_filter.current()
        return -99 if idx <= 0 else (1 if idx == 1 else 3)

    def get_tag_for_result(self, res):
        if (res[0], res[1].lower()) in self.pinned_results:
            return "pinned_found"
        return self._tag_for_score(get_conf_score(res))

    def update_table_headings(self):
        for t in (getattr(self, "tree", None), getattr(self, "history_tree", None)):
            if t:
                t.heading("platform", text=self.tr("col_platform").upper(), anchor="w")
                t.heading("username", text=self.tr("col_user").upper(), anchor="w")
                t.heading("confidence", text=self.tr("col_conf").upper(), anchor="w")
                t.heading("url", text=self.tr("col_url").upper(), anchor="w")
        if hasattr(self, "tree"):
            self._apply_tree_mode()
        if hasattr(self, "history_tree"):
            self.history_tree.heading("#0", text=self.tr("col_platform").upper(), anchor="w")
        if hasattr(self, "history_list"):
            self.history_list.heading("#0", text=self.tr("hist_col_target").upper(), anchor="w")
            self.history_list.heading("date", text=self.tr("hist_col_date").upper(), anchor="w")
            self.history_list.heading("found", text=self.tr("hist_col_found").upper(), anchor="center")

    def show_context_menu(self, event, tree=None, menu=None):
        target_tree = tree or self.tree
        target_menu = menu or self.context_menu
        item = target_tree.identify_row(event.y)
        if item:
            if "category_header" in target_tree.item(item, "tags"):
                return
            target_tree.selection_set(item)
            target_menu.post(event.x_root, event.y_root)

    def open_link(self, tree_widget):
        item = tree_widget.selection()
        if item:
            vals = tree_widget.item(item[0], "values")
            if len(vals) >= 4 and str(vals[3]).startswith("http"):
                used_browser = open_url_clean_session(vals[3])
                self.status_label.config(text=self.tr("link_opened_msg").format(used_browser), fg=self.palette["accent"])

    def copy_link(self, tree_widget):
        item = tree_widget.selection()
        if item:
            vals = tree_widget.item(item[0], "values")
            if len(vals) >= 4 and str(vals[3]).startswith("http"):
                self.root.clipboard_clear()
                self.root.clipboard_append(vals[3])
                self.toast(self.tr("toast_copied_url"), "success")

    def copy_username(self, tree_widget):
        item = tree_widget.selection()
        if item:
            vals = tree_widget.item(item[0], "values")
            if len(vals) >= 2 and vals[1]:
                self.root.clipboard_clear()
                self.root.clipboard_append(vals[1])
                self.toast(self.tr("toast_copied_user"), "success")

    def search_google_dork(self, tree_widget):
        item = tree_widget.selection()
        if item:
            vals = tree_widget.item(item[0], "values")
            if len(vals) >= 2 and vals[1]:
                domain = ""
                if len(vals) >= 4 and str(vals[3]).startswith("http"):
                    try:
                        domain = urllib.parse.urlparse(vals[3]).netloc.lower().replace("www.", "")
                    except Exception:
                        domain = ""
                if not domain:
                    site_map = {
                        "Instagram": "instagram.com", "TikTok": "tiktok.com", "Twitter (X)": "x.com",
                        "YouTube": "youtube.com", "Roblox": "roblox.com", "Steam": "steamcommunity.com"
                    }
                    domain = site_map.get(vals[0], "")
                query = f'site:{domain} "{vals[1]}"' if domain else f'"{vals[1]}"'
                open_url_clean_session(f"https://www.google.com/search?q={urllib.parse.quote(query)}")

    def inspect_roblox_selected(self):
        item = self.tree.selection()
        if not item:
            return
        vals = self.tree.item(item[0], "values")
        if not vals or vals[0] != "Roblox":
            messagebox.showinfo("XR OSINT", self.tr("warn_select_roblox"))
            return

        username = vals[1]
        self.status_label.config(text=self.tr("roblox_fetching").format(username), fg=self.palette["accent"])

        def run_inspect():
            intel = get_roblox_deep_intel(username)
            self.safe_after(0, self.display_roblox_dialog, username, intel)

        threading.Thread(target=run_inspect, daemon=True).start()

    def display_roblox_dialog(self, username, intel):
        p = self.palette
        S = UIKit.S
        self.status_label.config(text=self.tr("status_ready"), fg=p["muted"])
        if not intel or not intel.get("user_id"):
            messagebox.showerror(self.tr("roblox_err_title"), self.tr("roblox_err_msg").format(username))
            return
        dialog = tk.Toplevel(self.root)
        self.apply_windows_titlebar(dialog)
        dialog.title(self.tr("roblox_report_title").format(username))
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        dialog.geometry(f"{min(S(900), int(sw * 0.8))}x{min(S(680), int(sh * 0.8))}")
        dialog.configure(bg=p["bg"], padx=S(22), pady=S(18))
        dialog.image_cache = []

        header = tk.Frame(dialog, bg=p["bg"])
        header.pack(fill=tk.X, pady=(0, S(14)))
        badge = Badges.platform("Roblox", S(44))
        if badge is not None:
            dialog.image_cache.append(badge)
            tk.Label(header, image=badge, bg=p["bg"]).pack(side=tk.LEFT, padx=(0, S(14)))
        tcol = tk.Frame(header, bg=p["bg"])
        tcol.pack(side=tk.LEFT)
        tk.Label(tcol, text=f"@{username}", font=UIKit.font(16, "semibold"), bg=p["bg"], fg=p["fg"]).pack(anchor="w")
        tk.Label(tcol, text=f"Roblox  ·  ID {intel['user_id']}", font=UIKit.font(9), bg=p["bg"], fg=p["muted"]).pack(anchor="w")
        profile_url = f"https://www.roblox.com/users/{intel['user_id']}/profile"
        ModernButton(header, text=self.tr("roblox_open_btn"), icon="open", variant="primary", surface=p["bg"],
                     command=lambda: open_url_clean_session(profile_url)).pack(side=tk.RIGHT)

        seg_holder = tk.Frame(dialog, bg=p["bg"])
        seg_holder.pack(fill=tk.X, pady=(0, S(12)))
        card = RoundedCard(dialog, surface=p["bg"], fill="card", pad=(0, 0, 0, 0), expand=True)
        card.pack(fill=tk.BOTH, expand=True)
        nb = ttk.Notebook(card.body, style="Clean.TNotebook")
        nb.pack(fill=tk.BOTH, expand=True, padx=S(4), pady=S(8))
        seg = Segmented(seg_holder, [strip_icon_prefix(self.tr("roblox_tab_games").format(len(intel["games"]))),
                                     strip_icon_prefix(self.tr("roblox_tab_friends").format(len(intel["friends"])))],
                        surface=p["bg"], fill="card", command=lambda i: nb.select(i))
        seg.pack(side=tk.LEFT)

        tab_games = tk.Frame(nb, bg=p["card"])
        nb.add(tab_games, text="games")
        games_scroll = ScrollableFrame(tab_games, surface="card")
        games_scroll.pack(fill=tk.BOTH, expand=True, padx=(S(12), S(2)), pady=S(6))
        sf = games_scroll.body
        if not intel["games"]:
            tk.Label(sf, text=self.tr("roblox_no_games"), font=UIKit.font(10), bg=p["card"], fg=p["muted"], pady=S(25)).pack()
        for g in intel["games"]:
            gcard = RoundedCard(sf, surface="card", fill="raised", pad=(16, 14, 16, 14), radius=12)
            gcard.pack(fill=tk.X, pady=(0, S(10)), padx=(0, S(10)))
            gb = gcard.body
            if g.get("thumb_b64"):
                try:
                    photo = tk.PhotoImage(data=g["thumb_b64"])
                    dialog.image_cache.append(photo)
                    tk.Label(gb, image=photo, bg=p["raised"]).pack(side=tk.LEFT, padx=(0, S(14)))
                except Exception:
                    pass
            info = tk.Frame(gb, bg=p["raised"])
            info.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            top_info = tk.Frame(info, bg=p["raised"])
            top_info.pack(fill=tk.X)
            tk.Label(top_info, text=g["title"], font=UIKit.font(11, "semibold"), fg=p["fg"], bg=p["raised"], anchor="w").pack(side=tk.LEFT)
            if g["root_place_id"]:
                play_url = f"https://www.roblox.com/games/{g['root_place_id']}"
                ModernButton(top_info, text=self.tr("roblox_play_btn"), icon="play", variant="success", size="sm",
                             surface="raised", command=lambda u=play_url: open_url_clean_session(u)).pack(side=tk.RIGHT)
            tk.Label(info, text=f"Universe {g['id']}  ·  Root Place {g['root_place_id']}", font=UIKit.font(9),
                     fg=p["muted"], bg=p["raised"], anchor="w").pack(fill=tk.X, pady=(S(2), S(6)))
            for pl in g["places"]:
                tk.Label(info, text=f"•  {pl['name']}  ({pl['id']})", font=("Consolas", 9), fg=p["fg"], bg=p["raised"], anchor="w").pack(fill=tk.X)

        tab_friends = tk.Frame(nb, bg=p["card"])
        nb.add(tab_friends, text="friends")
        fh = tk.Frame(tab_friends, bg=p["card"])
        fh.pack(fill=tk.BOTH, expand=True, padx=S(10), pady=S(6))
        f_columns = ("name", "displayName", "id", "url")
        f_tree = ttk.Treeview(fh, columns=f_columns, show="headings")
        for col, width in zip(f_columns, [160, 170, 120, 340]):
            f_tree.heading(col, text=col.upper(), anchor="w")
            f_tree.column(col, width=S(width), anchor="w")
        self.configure_tree_tags(f_tree)
        f_scroll = ttk.Scrollbar(fh, orient=tk.VERTICAL, command=f_tree.yview)
        f_tree.configure(yscroll=f_scroll.set)
        f_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        f_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        for i, fr in enumerate(intel["friends"]):
            f_tree.insert("", tk.END, values=(fr["name"], fr["displayName"], fr["id"], fr["url"]), tags=("odd",) if i % 2 else ())
        f_tree.bind("<Double-1>", lambda e: self.open_link(f_tree))

    def check_first_launch_disclaimer(self):
        if get_db_setting("disclaimer_accepted", "0") == "1":
            return

        def _show():
            p = self.palette
            S = UIKit.S
            dlg = tk.Toplevel(self.root)
            dlg.title("XR OSINT Suite — Yasal Uyarı ve Etik Bildirim")
            dlg.geometry(f"{S(620)}x{S(470)}")
            dlg.minsize(S(520), S(400))
            dlg.transient(self.root)
            dlg.grab_set()
            dlg.configure(bg=p["bg"], padx=S(24), pady=S(20))
            self.apply_windows_titlebar(dlg)
            head = tk.Frame(dlg, bg=p["bg"])
            head.pack(fill=tk.X, pady=(0, S(14)))
            IconBadge(head, "shield", color="accent", surface=p["bg"], size=46, icon_size=16, shape="square").pack(side=tk.LEFT, padx=(0, S(14)))
            tcol = tk.Frame(head, bg=p["bg"])
            tcol.pack(side=tk.LEFT)
            tk.Label(tcol, text="Yasal Uyarı ve Kullanım Şartları", font=UIKit.font(14, "semibold"), bg=p["bg"], fg=p["fg"]).pack(anchor="w")
            tk.Label(tcol, text="XR OSINT Suite Pro", font=UIKit.font(9), bg=p["bg"], fg=p["muted"]).pack(anchor="w")
            card = RoundedCard(dlg, surface=p["bg"], fill="card", pad=(18, 16, 18, 16), expand=True)
            card.pack(fill="both", expand=True)
            text_box = tk.Text(card.body, wrap="word", bg=p["card"], fg=p["fg"], font=UIKit.font(10),
                               relief="flat", bd=0, highlightthickness=0, spacing2=S(3), spacing3=S(2))
            text_box.pack(fill="both", expand=True)
            text_box.insert("1.0", (
                "XR OSINT Suite Pro, yalnızca kamuya açık verilerin (Open Source Intelligence) "
                "yetkili güvenlik araştırmaları, siber tehdit istihbaratı ve akademik analiz "
                "amacıyla araştırılması için tasarlanmıştır.\n\n"
                "1. Kişisel verilerin korunması (KVKK / GDPR / CCPA) kurallarına ve platformların "
                "kullanım şartlarına uymak tamamen kullanıcının sorumluluğundadır.\n"
                "2. Bu araç yetkisiz erişim, siber zorbalık veya hedef gözeterek taciz amacıyla kullanılamaz.\n"
                "3. Yapılan tüm tarama ve adli analiz işlemlerinin hukuki sorumluluğu kullanıcıya aittir.\n\n"
                "Devam ederek bu şartları kabul etmiş olursunuz."
            ))
            text_box.config(state="disabled")

            def _accept():
                set_db_setting("disclaimer_accepted", "1")
                dlg.destroy()

            ModernButton(dlg, text="✓ Anladım ve Kabul Ediyorum", icon="accept", variant="success", size="lg",
                         surface=p["bg"], command=_accept).pack(anchor="e", pady=(S(16), 0))

        self.safe_after(200, _show)

    def on_tab_change(self, event):
        selected_tab = self.notebook.select()
        for key, item in self.nav_items.items():
            item.set_active(selected_tab == str(getattr(self, f"tab_{key}")))
        if selected_tab == str(self.tab_history):
            self.refresh_history_list()

    def load_history_item_to_scan(self):
        item = self.history_tree.selection()
        if item:
            vals = self.history_tree.item(item[0], "values")
            if len(vals) >= 2 and vals[1]:
                self.username_entry.delete(0, tk.END)
                self.username_entry.insert(0, vals[1])
                self.notebook.select(self.tab_scan)

    def clear_all_history(self):
        if not messagebox.askyesno("XR OSINT", self.tr("history_confirm_clear"), parent=self.root):
            return
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                with conn:
                    conn.execute("DELETE FROM results")
                    conn.execute("DELETE FROM scans")
        except sqlite3.Error as e:
            messagebox.showerror(self.tr("err_generic"), str(e), parent=self.root)
            return
        self.current_history_rows = []
        self.refresh_history_list()
        self.history_tree.delete(*self.history_tree.get_children())
        self.lbl_hist_detail_title.config(text=self.tr("results_title"))
        self.lbl_hist_meta.config(text="")
        self.hist_empty.place(relx=0.5, rely=0.5, anchor="center")
        self.toast(self.tr("history_cleared"), "success")

    def refresh_history_list(self):
        selected = self.history_list.selection()
        self.history_list.delete(*self.history_list.get_children())
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                rows = conn.execute("SELECT id, timestamp, target, found_count, total_count FROM scans ORDER BY id DESC").fetchall()
        except sqlite3.Error:
            rows = []
        for i, row in enumerate(rows):
            tags = ["odd"] if i % 2 else []
            tags.append("high_conf" if row[3] else "not_found")
            img = Badges.platform(str(row[2]) or "?", UIKit.S(20))
            kw = {"image": img} if img is not None else {}
            self.history_list.insert("", tk.END, iid=str(row[0]), text=f"  {row[2]}",
                                     values=(str(row[1])[:16], row[3]), tags=tuple(tags), **kw)
        self.lbl_hist_count.config(text=str(len(rows)))
        self.nav_items["history"].set_badge(str(len(rows)) if rows else "")
        if selected and self.history_list.exists(selected[0]):
            self.history_list.selection_set(selected[0])

    def load_history_details(self, event=None):
        scan_id = self._selected_scan_id()
        if scan_id is None:
            return
        meta = None
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                self.current_history_rows = conn.execute(
                    "SELECT platform, username, confidence, url, status, display_name, evidence, rationale FROM results WHERE scan_id = ?", (scan_id,)
                ).fetchall()
                meta = conn.execute("SELECT timestamp, target, found_count, total_count FROM scans WHERE id = ?", (scan_id,)).fetchone()
        except sqlite3.Error:
            self.current_history_rows = []
        if meta:
            self.lbl_hist_detail_title.config(text=f"@{meta[1]}")
            self.lbl_hist_meta.config(text=self.tr("hist_meta").format(meta[0], meta[3], meta[2]))
        self.history_search_entry.delete(0, tk.END)
        self.filter_history_tree()

    def filter_history_tree(self):
        self.history_tree.delete(*self.history_tree.get_children())
        rows = getattr(self, "current_history_rows", None) or []
        q = self.history_search_entry.get().strip().lower()
        show_nf = self.show_not_found_var.get()
        shown = 0
        prepared = []
        for row in rows:
            status_enum_str = row[4] if len(row) > 4 else ""
            dn_val = row[5] if len(row) > 5 else ""
            raw_ev = row[6] if len(row) > 6 else ""
            raw_rat = row[7] if len(row) > 7 else ""
            ev_parsed = raw_ev
            if raw_ev and str(raw_ev).startswith("{"):
                try:
                    ev_parsed = json.loads(raw_ev)
                except Exception:
                    ev_parsed = raw_ev
            if status_enum_str:
                try:
                    st_enum = ScanStatus(status_enum_str)
                    score = STATUS_SCORE_MAP.get(st_enum, 0)
                    sr = ScanResult(row[0], row[1], row[3], st_enum, score, display_name=dn_val, evidence=ev_parsed, rationale=raw_rat)
                    display_conf = sr.get_display_status(self.current_lang)
                except Exception:
                    display_conf = row[2]
                    score = get_conf_score(row[2])
            else:
                display_conf = row[2]
                score = get_conf_score(row[2])
            if score == 0 and not show_nf:
                continue
            if q and q not in str(row[0]).lower() and q not in str(row[1]).lower():
                continue
            prepared.append((score, row, display_conf))
        prepared.sort(key=lambda t: (-t[0], str(t[1][0]).lower()))
        for score, row, display_conf in prepared:
            tag = self._tag_for_score(score)
            tags = (tag,) + (("odd",) if shown % 2 else ())
            img = self._row_image(row[0], tag, False)
            kw = {"image": img} if img is not None else {}
            self.history_tree.insert("", tk.END, text=f"  {row[0]}", values=(row[0], row[1], clean_status_text(display_conf), row[3]),
                                     tags=tags, **kw)
            shown += 1
        if shown:
            self.hist_empty.place_forget()
        else:
            self.hist_empty.place(relx=0.5, rely=0.5, anchor="center")

    def delete_selected_history(self):
        scan_id = self._selected_scan_id()
        if scan_id is None:
            return
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                with conn:
                    conn.execute("DELETE FROM results WHERE scan_id = ?", (scan_id,))
                    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        except sqlite3.Error as e:
            messagebox.showerror(self.tr("err_generic"), str(e), parent=self.root)
            return
        self.current_history_rows = []
        self.refresh_history_list()
        self.history_tree.delete(*self.history_tree.get_children())
        self.lbl_hist_detail_title.config(text=self.tr("results_title"))
        self.lbl_hist_meta.config(text="")
        self.hist_empty.place(relx=0.5, rely=0.5, anchor="center")

    def toggle_all(self):
        state = self.select_all_var.get()
        for var in self.platform_vars.values():
            var.set(state)

    def toggle_inputs(self, state):
        for w in (self.scan_btn, self.refresh_btn, self.clear_btn, self.export_btn, self.username_entry,
                  self.auto_refresh_cb, self.group_cb, self.copy_found_btn):
            w.config(state=state)
        for combo in (self.confidence_filter, self.scope_preset_combo, self.depth_combo):
            combo.config(state=state)
        self._sync_platform_chip_state()
        self.show_not_found_cb.config(state=tk.NORMAL if (self.confidence_filter.current() == 0 and state == tk.NORMAL) else tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL if state == tk.DISABLED else tk.DISABLED)
        self.progress.set_color("accent" if state == tk.DISABLED else "green")
        if state == tk.DISABLED:
            self.lbl_eta.config(text="")

    def cancel_scan(self):
        if not self.scan_in_progress:
            return
        self.scan_in_progress = False
        self.cancel_event.set()
        self.auto_refresh_var.set(False)

        close_all_active_sessions()

        for fut in list(self.active_futures):
            try:
                fut.cancel()
            except Exception:
                pass
        for ex in list(self.active_executors):
            try:
                ex.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        if self.active_session:
            try:
                self.active_session.close()
            except Exception:
                pass
        if self.auto_refresh_job:
            try:
                self.root.after_cancel(self.auto_refresh_job)
            except Exception:
                pass
            self.auto_refresh_job = None

        self.toggle_inputs(tk.NORMAL)
        self.status_label.config(text=self.tr("status_canceled"), fg=self.palette["red"])
        self.card_time_lbl.config(text=self.tr("state_canceled"), fg=self.palette["red"])
        self.progress["value"] = 0

    def clear_table(self):
        if self.auto_refresh_job:
            try:
                self.root.after_cancel(self.auto_refresh_job)
            except Exception:
                pass
            self.auto_refresh_job = None
        self.tree.delete(*self.tree.get_children())
        self.category_nodes.clear()
        self.row_nodes.clear()
        self.row_results.clear()
        self.last_results = []
        self.pinned_results = {}
        self.auto_refresh_cycle_count = 0
        self.search_entry.delete(0, tk.END)
        self.status_label.config(text=self.tr("table_cleaned"), fg=self.palette["muted"])
        self.platform_status_label.config(text="")
        self.progress["value"] = 0
        self.lbl_eta.config(text="")
        for lbl in (self.card_total_lbl, self.card_found_lbl, self.card_nf_lbl, self.card_err_lbl):
            lbl.config(text="0")
        self.card_time_lbl.config(text=self.tr("state_cleared"), fg=self.palette["amber"])
        self._update_empty_state()

    def update_platform_status(self):
        if not getattr(self, "platform_stats", None):
            return
        if len(self.platform_stats) > 8:
            total_items = sum(s["total"] for s in self.platform_stats.values())
            done_items = sum(s["done"] for s in self.platform_stats.values())
            cooling = [p for p in self.platform_stats if self.pacer.is_cooling_down(p)]
            cool_str = f"  ·  ⏳ Cooldown: {', '.join(cooling[:2])}" if cooling else ""
            text = f"{done_items}/{total_items}{cool_str}"
        else:
            parts = []
            for plat, stats in self.platform_stats.items():
                if self.pacer.is_cooling_down(plat):
                    parts.append(f"{plat}: ({self.tr('rate_limit_wait')})")
                else:
                    check = "✓" if stats["done"] >= stats["total"] and stats["total"] > 0 else ""
                    parts.append(f"{plat} {stats['done']}/{stats['total']} {check}".strip())
            text = "   ".join(parts)
        if self.platform_status_label.cget("text") != text:
            self.platform_status_label.config(text=text)

    def get_or_create_category_header(self, platform):
        if platform in self.category_nodes and self.tree.exists(self.category_nodes[platform]):
            return self.category_nodes[platform]
        img = Badges.platform(platform, UIKit.S(20))
        kw = {"image": img} if img is not None else {}
        node_id = self.tree.insert("", tk.END, text=f"  {platform}", values=(platform, "", "", ""), open=True,
                                   tags=("category_header",), **kw)
        self.category_nodes[platform] = node_id
        return node_id

    def insert_single_result(self, res):
        score = get_conf_score(res)
        if self.confidence_filter.current() != 0 and score < 1:
            return
        if self.confidence_filter.current() == 0 and score == 0 and not self.show_not_found_var.get():
            return
        min_score = self.get_filter_min_score()
        search_query = self.search_entry.get().strip().lower()
        if score >= min_score and (not search_query or search_query in res[1].lower() or search_query in res[0].lower()):
            grouped = self._apply_tree_mode()
            parent_node = self.get_or_create_category_header(res[0]) if grouped else ""
            row_key = (res[0], res[1].lower())
            if row_key in self.row_nodes and self.tree.exists(self.row_nodes[row_key]):
                node = self.row_nodes[row_key]
                tag = self.get_tag_for_result(res)
                keep = ("odd",) if "odd" in self.tree.item(node, "tags") else ()
                img = self._row_image(res[0], tag, grouped)
                kw = {"image": img} if img is not None else {}
                self.tree.item(node, values=(res[0], res[1], clean_status_text(res[3]), res[2]), tags=(tag,) + keep, **kw)
                self.row_results[node] = res
                return
            self._insert_row(parent_node, res, len(self.tree.get_children(parent_node)), grouped)
            self._update_empty_state()

    def apply_filter(self, event=None):
        self.category_nodes.clear()
        self.row_nodes.clear()
        self.row_results.clear()
        self.tree.delete(*self.tree.get_children())
        grouped = self._apply_tree_mode()
        min_score = self.get_filter_min_score()
        search_query = self.search_entry.get().strip().lower()
        show_nf = self.show_not_found_var.get()
        is_all_filter = (self.confidence_filter.current() == 0)

        pinned_list = list(self.pinned_results.values())
        normal_list = [r for r in self.last_results if (r[0], r[1].lower()) not in self.pinned_results]
        filtered = []
        for res in pinned_list + normal_list:
            score = get_conf_score(res)
            if not is_all_filter and score < 1:
                continue
            if is_all_filter and score == 0 and not show_nf:
                continue
            if score >= min_score and (not search_query or search_query in res[1].lower() or search_query in res[0].lower()):
                filtered.append(res)

        def sort_key(x):
            return (-1 if (x[0], x[1].lower()) in self.pinned_results else 0, -get_conf_score(x), x[1].lower())

        if grouped:
            groups = {}
            for r in filtered:
                groups.setdefault(r[0], []).append(r)
            # platforms with findings first, then alphabetical
            order = sorted(groups.items(), key=lambda kv: (-max(get_conf_score(r) for r in kv[1]), kv[0].lower()))
            for plat, items in order:
                p_node = self.get_or_create_category_header(plat)
                found = sum(1 for r in items if get_conf_score(r) > 0)
                self.tree.item(p_node, values=(plat, "", f"{found} / {len(items)}", ""))
                for i, res in enumerate(sorted(items, key=sort_key)):
                    self._insert_row(p_node, res, i, True)
        else:
            for i, res in enumerate(sorted(filtered, key=sort_key)):
                self._insert_row("", res, i, False)
        self._update_empty_state()

    def load_last_username(self):
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                row = conn.execute("SELECT target FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            if row:
                self.username_entry.insert(0, row[0])
        except sqlite3.Error:
            pass

    def start_scan_thread(self, refresh=False):
        username = self.username_entry.get().strip()
        if not username:
            messagebox.showwarning("XR OSINT", self.tr("warn_no_user"))
            return

        if not refresh or username.lower() != getattr(self, "last_target_username", "").lower():
            with self.state_lock:
                self.pinned_results.clear()
            self.auto_refresh_cycle_count = 0
            self.last_target_username = username

        preset = self.get_current_scope_preset()
        self.current_preset = preset
        if preset == "core_6":
            selected_platforms = [p for p, var in self.platform_vars.items() if var.get()]
            if not selected_platforms:
                messagebox.showwarning("XR OSINT", self.tr("warn_no_plat"))
                return
        else:
            selected_platforms = self.get_platforms_for_preset(preset)
            if not selected_platforms:
                messagebox.showwarning("XR OSINT", self.tr("warn_no_plat"))
                return

        if self.auto_refresh_job:
            try:
                self.root.after_cancel(self.auto_refresh_job)
            except Exception:
                pass
            self.auto_refresh_job = None

        self.cancel_event.set()
        self.cancel_event = threading.Event()
        self.scan_id += 1
        current_scan_id = self.scan_id
        self.scan_in_progress = True
        self.pacer = AdaptivePacer()

        self.tree.delete(*self.tree.get_children())
        self.category_nodes.clear()
        self.row_nodes.clear()
        self.toggle_inputs(tk.DISABLED)
        self.progress["value"] = 0

        self.scan_start_time = time.time()
        self.cooldowns = {}

        pinned_list = list(self.pinned_results.values())
        self.last_results = list(pinned_list)
        for p_res in pinned_list:
            self.insert_single_result(p_res)

        if preset != "core_6":
            status_template = self.tr("status_scanning_global")
        else:
            status_template = self.tr("status_refreshing") if refresh else self.tr("status_scanning")
        cycle_info = self.tr("cycle_info").format(self.auto_refresh_cycle_count + 1, self.max_auto_cycles) if self.auto_refresh_var.get() else ""
        self.status_label.config(text=status_template.format(username) + cycle_info, fg=self.palette["green"])
        self.card_total_lbl.config(text=str(len(pinned_list)))
        self.card_found_lbl.config(text=str(len(pinned_list)))
        self.card_nf_lbl.config(text="0")
        self.card_err_lbl.config(text="0")
        self.card_time_lbl.config(text=self.tr("state_scanning"), fg=self.palette["amber"])

        threading.Thread(
            target=self.run_scan,
            args=(username, selected_platforms, refresh, current_scan_id, preset),
            daemon=True
        ).start()

    def run_scan(self, base_username, target_platforms, refresh=False, current_scan_id=0, preset="core_6"):
        try:
            if preset == "core_6":
                budget = DEPTH_BUDGETS.get(self.scan_depth, 180)
                platform_usernames = {}
                for p in target_platforms:
                    already_scanned = {r[1].lower() for r in self.last_results if r[0] == p} if refresh else {k[1] for k in self.pinned_results if k[0] == p}
                    platform_usernames[p] = generate_variations(
                        base_username, platform=p, refresh_mode=refresh, exclude_set=already_scanned, budget=budget
                    )

                self.platform_stats = {p: {"total": len(platform_usernames[p]), "done": 0} for p in target_platforms}
                self.safe_after(0, self.update_platform_status)
                total_tasks = sum(stats["total"] for stats in self.platform_stats.values())
                completed = 0
                not_found_count = 0
                error_count = 0
                local_results = []

                platform_max_workers = {
                    "Roblox": 1, "Instagram": 2, "Steam": 2, "Twitter (X)": 3, "TikTok": 3, "YouTube": 4
                }
                executors = {
                    p: concurrent.futures.ThreadPoolExecutor(max_workers=platform_max_workers.get(p, 3))
                    for p in target_platforms
                }
                self.active_executors = list(executors.values())

                futures = {}
                self.active_futures = []

                for p in target_platforms:
                    if self.cancel_event.is_set() or current_scan_id != self.scan_id:
                        break
                    u_list = platform_usernames[p]
                    if p == "Roblox":
                        fut = executors[p].submit(check_roblox_bulk, (u_list, None, self.cancel_event, self.pacer))
                        futures[fut] = p
                        self.active_futures.append(fut)
                    elif p == "Instagram":
                        for user in u_list:
                            fut = executors[p].submit(check_instagram_profile, user, None, self.cancel_event, self.pacer)
                            futures[fut] = p
                            self.active_futures.append(fut)
                    elif p == "TikTok":
                        for user in u_list:
                            fut = executors[p].submit(check_tiktok_profile, user, None, self.cancel_event, self.pacer)
                            futures[fut] = p
                            self.active_futures.append(fut)
                    elif p == "Twitter (X)":
                        for user in u_list:
                            fut = executors[p].submit(check_twitter_profile, user, None, self.cancel_event, self.pacer, self.cooldowns, self.twitter_bearer_token)
                            futures[fut] = p
                            self.active_futures.append(fut)
                    elif p == "YouTube":
                        for user in u_list:
                            fut = executors[p].submit(check_youtube_profile, user, None, self.cancel_event, self.pacer)
                            futures[fut] = p
                            self.active_futures.append(fut)
                    elif p == "Steam":
                        for user in u_list:
                            fut = executors[p].submit(check_steam_profile, user, None, self.cancel_event, self.pacer)
                            futures[fut] = p
                            self.active_futures.append(fut)

                for future in concurrent.futures.as_completed(futures):
                    if self.cancel_event.is_set() or current_scan_id != self.scan_id:
                        break
                    platform = futures[future]
                    try:
                        res = future.result()
                    except Exception:
                        continue

                    if res:
                        items = res if platform == "Roblox" else [res]
                        for item in items:
                            if isinstance(item, ScanResult) and not item.candidate_reason:
                                item.candidate_reason = explain_candidate_derivation(base_username, item.username, self.current_lang)
                            local_results.append(item)
                            score = get_conf_score(item)
                            if score > 0:
                                p_key = (item[0], item[1].lower())
                                if isinstance(item, ScanResult):
                                    item.is_pinned = True
                                    with self.state_lock:
                                        self.pinned_results[p_key] = item
                                else:
                                    pinned_tuple = (item[0], item[1], item[2], f"📌 {item[3]}")
                                    with self.state_lock:
                                        self.pinned_results[p_key] = pinned_tuple
                                    item = pinned_tuple
                            elif score == 0:
                                not_found_count += 1
                            else:
                                error_count += 1

                            if current_scan_id == self.scan_id:
                                self.safe_after(0, self.insert_single_result, item)

                    inc = len(platform_usernames[platform]) if platform == "Roblox" else 1
                    self.platform_stats[platform]["done"] += inc
                    completed += inc
                    progress_pct = (completed / total_tasks) * 100 if total_tasks > 0 else 0
                    if current_scan_id == self.scan_id:
                        self.safe_after(0, self.update_dashboard_metrics, completed, len(self.pinned_results), not_found_count, error_count, progress_pct)
                        self.safe_after(0, self.update_platform_status)

                for ex in executors.values():
                    try:
                        ex.shutdown(wait=False, cancel_futures=True)
                    except Exception:
                        pass
            else:
                # ── Global Sherlock / Maigret Reconnaissance Execution ──
                u_targets = [base_username]
                if refresh:
                    vars_list = generate_variations(base_username, platform=None, refresh_mode=True, exclude_set={base_username.lower()}, budget=5)
                    if vars_list:
                        u_targets = [base_username] + [v for v in vars_list if v.lower() != base_username.lower()][:2]

                platform_targets = {p: u_targets for p in target_platforms}
                self.platform_stats = {p: {"total": len(u_targets), "done": 0} for p in target_platforms}
                self.safe_after(0, self.update_platform_status)

                total_tasks = sum(s["total"] for s in self.platform_stats.values())
                completed = 0
                not_found_count = 0
                error_count = 0
                local_results = []

                global_executor = concurrent.futures.ThreadPoolExecutor(max_workers=8)
                self.active_executors = [global_executor]

                futures = {}
                self.active_futures = []

                for p in target_platforms:
                    if self.cancel_event.is_set() or current_scan_id != self.scan_id:
                        break
                    for user in platform_targets[p]:
                        if p == "Roblox":
                            fut = global_executor.submit(check_roblox_bulk, ([user], None, self.cancel_event, self.pacer))
                        elif p == "Instagram":
                            fut = global_executor.submit(check_instagram_profile, user, None, self.cancel_event, self.pacer)
                        elif p == "TikTok":
                            fut = global_executor.submit(check_tiktok_profile, user, None, self.cancel_event, self.pacer)
                        elif p == "Twitter (X)":
                            fut = global_executor.submit(check_twitter_profile, user, None, self.cancel_event, self.pacer, self.cooldowns, self.twitter_bearer_token)
                        elif p == "YouTube":
                            fut = global_executor.submit(check_youtube_profile, user, None, self.cancel_event, self.pacer)
                        elif p == "Steam":
                            fut = global_executor.submit(check_steam_profile, user, None, self.cancel_event, self.pacer)
                        else:
                            site_meta = OSINT_SITE_CATALOG.get(p)
                            fut = global_executor.submit(probe_catalog_site, site_meta, user, None, self.cancel_event, self.pacer)
                        futures[fut] = (p, user)
                        self.active_futures.append(fut)

                for future in concurrent.futures.as_completed(futures):
                    if self.cancel_event.is_set() or current_scan_id != self.scan_id:
                        break
                    plat, user = futures[future]
                    try:
                        res = future.result()
                    except Exception:
                        continue

                    if res:
                        items = res if plat == "Roblox" else [res]
                        for item in items:
                            local_results.append(item)
                            score = get_conf_score(item)
                            if score > 0:
                                p_key = (item[0], item[1].lower())
                                if isinstance(item, ScanResult):
                                    item.is_pinned = True
                                    with self.state_lock:
                                        self.pinned_results[p_key] = item
                                else:
                                    pinned_tuple = (item[0], item[1], item[2], f"📌 {item[3]}")
                                    with self.state_lock:
                                        self.pinned_results[p_key] = pinned_tuple
                                    item = pinned_tuple
                            elif score == 0:
                                not_found_count += 1
                            else:
                                error_count += 1

                            if current_scan_id == self.scan_id:
                                self.safe_after(0, self.insert_single_result, item)

                    self.platform_stats[plat]["done"] += 1
                    completed += 1
                    progress_pct = (completed / total_tasks) * 100 if total_tasks > 0 else 0
                    if current_scan_id == self.scan_id:
                        self.safe_after(0, self.update_dashboard_metrics, completed, len(self.pinned_results), not_found_count, error_count, progress_pct)
                        self.safe_after(0, self.update_platform_status)

                try:
                    global_executor.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass

            # ── Second-chance Retry Round for Transient Failures (429, Timeout, Unverified) ──
            if not self.cancel_event.is_set() and current_scan_id == self.scan_id:
                transient_statuses = {ScanStatus.RATE_LIMITED, ScanStatus.TIMEOUT, ScanStatus.CONNECTION_ERROR, ScanStatus.UNVERIFIED}
                retry_targets = [r for r in local_results if isinstance(r, ScanResult) and r.status in transient_statuses]
                if retry_targets:
                    alt_uas = [
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) Gecko/20100101 Firefox/129.0",
                    ]
                    time.sleep(0.8)
                    for item in retry_targets:
                        if self.cancel_event.is_set() or current_scan_id != self.scan_id:
                            break
                        p_name = item.platform
                        u_name = item.username
                        site_m = OSINT_SITE_CATALOG.get(p_name)
                        if site_m:
                            try:
                                retry_meta = dict(site_m)
                                retry_meta["headers"] = {"User-Agent": random.choice(alt_uas), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
                                retried = probe_catalog_site(retry_meta, u_name, session=get_thread_session(), cancel_event=self.cancel_event, pacer=self.pacer, timeout=7.5)
                                if retried and retried.status not in transient_statuses:
                                    try:
                                        idx = local_results.index(item)
                                        local_results[idx] = retried
                                    except ValueError:
                                        local_results.append(retried)
                                    if get_conf_score(retried) > 0:
                                        with self.state_lock:
                                            self.pinned_results[(retried.platform, retried.username.lower())] = retried
                                        if current_scan_id == self.scan_id:
                                            self.safe_after(0, self.insert_single_result, retried)
                            except Exception:
                                pass

            if current_scan_id == self.scan_id and not self.cancel_event.is_set():
                save_scan_to_db(base_username, local_results)
                self.safe_after(0, self.finish_scan, local_results, current_scan_id)
            elif current_scan_id == self.scan_id:
                self.scan_in_progress = False
                self.safe_after(0, lambda: self.toggle_inputs(tk.NORMAL))
        except Exception as e:
            if current_scan_id == self.scan_id and not self.cancel_event.is_set():
                self.safe_after(0, self.handle_scan_error, str(e))
            else:
                self.scan_in_progress = False
                self.safe_after(0, lambda: self.toggle_inputs(tk.NORMAL))
        finally:
            close_all_active_sessions()

    def update_dashboard_metrics(self, completed, found, not_found, errors, progress_pct):
        self.progress["value"] = progress_pct
        self.card_total_lbl.config(text=str(completed))
        self.card_found_lbl.config(text=str(found))
        self.card_nf_lbl.config(text=str(not_found))
        self.card_err_lbl.config(text=str(errors))
        elapsed = time.time() - self.scan_start_time
        self.card_time_lbl.config(text=f"{elapsed:.1f} {self.tr('sec')}", fg=self.palette["amber"])
        if 0 < progress_pct < 100:
            remaining = elapsed * (100.0 - progress_pct) / progress_pct
            self.lbl_eta.config(text=self.tr("eta").format(int(remaining) + 1))
        else:
            self.lbl_eta.config(text="")

    def handle_scan_error(self, error_msg):
        self.scan_in_progress = False
        self.toggle_inputs(tk.NORMAL)
        self.status_label.config(text=self.tr("err_occurred"), fg=self.palette["red"])
        self.card_time_lbl.config(text=self.tr("err_title"), fg=self.palette["red"])
        self.lbl_eta.config(text="")
        messagebox.showerror(self.tr("err_title"), self.tr("err_bg_proc").format(error_msg), parent=self.root)

    def finish_scan(self, local_results=None, current_scan_id=0):
        if current_scan_id != self.scan_id or self.cancel_event.is_set():
            self.scan_in_progress = False
            self.toggle_inputs(tk.NORMAL)
            return

        self.scan_in_progress = False
        if local_results is not None:
            current_dict = {(r[0], r[1].lower()): r for r in self.last_results}
            for r in local_results:
                current_dict[(r[0], r[1].lower())] = r
            self.last_results = list(current_dict.values())

        self.toggle_inputs(tk.NORMAL)
        duration_str = f"{time.time() - self.scan_start_time:.1f} {self.tr('sec')}"

        found_count = len(self.pinned_results)
        not_found_count = sum(1 for r in self.last_results if get_conf_score(r) == 0)
        error_count = sum(1 for r in self.last_results if get_conf_score(r) < 0)

        self.card_total_lbl.config(text=str(len(self.last_results)))
        self.card_found_lbl.config(text=str(found_count))
        self.card_nf_lbl.config(text=str(not_found_count))
        self.card_err_lbl.config(text=str(error_count))
        self.card_time_lbl.config(text=self.tr("state_done").format(duration_str), fg=self.palette["green"])

        # Cross-platform persona correlation
        persona_map = {}
        for r in self.last_results:
            score = get_conf_score(r)
            if score > 0:
                raw_dn = ""
                if isinstance(r, ScanResult) and r.display_name:
                    raw_dn = r.display_name.strip()
                elif len(r) > 3:
                    m = re.search(r"\(([^)]+)\)", str(r[3]))
                    if m:
                        raw_dn = m.group(1).strip()
                if raw_dn:
                    dn_lower = raw_dn.lower()
                    guard_words = (
                        "şüpheli", "doğrulanmadı", "profile", "user", "account", "unknown",
                        "suspicious", "unverified", "takipçi", "followers", "подписчиков",
                        "kanal aktif", "active channel", "api v2"
                    )
                    if (
                        len(raw_dn) >= 3
                        and dn_lower != r[1].lower()
                        and dn_lower not in guard_words
                        and not any(g in dn_lower for g in ("404", "error", "login", "sign in", "id:"))
                    ):
                        if dn_lower not in persona_map:
                            persona_map[dn_lower] = {"name": raw_dn, "platforms": set(), "keys": []}
                        persona_map[dn_lower]["platforms"].add(r[0])
                        persona_map[dn_lower]["keys"].append((r[0], r[1].lower()))

        correlated = {k: v for k, v in persona_map.items() if len(v["platforms"]) >= 2}
        if correlated:
            correlated_keys = set()
            for v in correlated.values():
                for k in v["keys"]:
                    correlated_keys.add(k)

            new_last = []
            for r in self.last_results:
                r_key = (r[0], r[1].lower())
                if r_key in correlated_keys:
                    if isinstance(r, ScanResult):
                        r.is_correlated = True
                        new_conf = r.get_display_status(self.current_lang)
                    else:
                        new_conf = f"🔗 {r[3]}" if not str(r[3]).startswith("🔗") else r[3]
                        r = (r[0], r[1], r[2], new_conf)

                    if r_key in self.pinned_results:
                        self.pinned_results[r_key] = r
                    node_id = self.row_nodes.get(r_key)
                    if node_id and self.tree.exists(node_id):
                        self.tree.item(node_id, values=(r[0], r[1], new_conf, r[2]))
                new_last.append(r)
            self.last_results = new_last

            top_persona = max(correlated.values(), key=lambda x: len(x["platforms"]))
            p_name = top_persona["name"]
            p_count = len(top_persona["platforms"])
            corr_status = self.tr("corr_status").format(p_name, p_count) + self.tr("status_completed").format(duration_str)
            self.status_label.config(text=corr_status, fg=self.palette["cyan"])
        else:
            self.status_label.config(text=self.tr("status_completed").format(duration_str), fg=self.palette["green"])

        self.apply_filter()
        self._notify_scan_done(found_count)

        if not self.cancel_event.is_set() and self.auto_refresh_var.get():
            self.auto_refresh_cycle_count += 1
            if self.auto_refresh_cycle_count < self.max_auto_cycles:
                try:
                    wait_sec = max(10, int(get_db_setting("auto_refresh_interval", "60")))
                except (ValueError, TypeError):
                    wait_sec = 60
                self.status_label.config(
                    text=self.tr("status_auto_waiting").format(self.auto_refresh_cycle_count, wait_sec),
                    fg=self.palette["accent"]
                )
                self.auto_refresh_job = self.root.after(wait_sec * 1000, self.trigger_auto_refresh)
            else:
                self.auto_refresh_var.set(False)
                self.status_label.config(text=self.tr("status_auto_finished"), fg=self.palette["amber"])

    def trigger_auto_refresh(self):
        if self.auto_refresh_var.get() and not self.cancel_event.is_set():
            self.start_scan_thread(refresh=True)

    def export_report_dialog(self):
        if not self.last_results:
            messagebox.showinfo("XR OSINT", self.tr("export_none"))
            return

        file_types = [
            ("HTML Report (*.html)", "*.html"),
            ("Text Report (*.txt)", "*.txt"),
            ("JSON (*.json)", "*.json"),
            ("CSV (*.csv)", "*.csv")
        ]
        target_username = self.last_target_username or self.username_entry.get().strip() or "osint_target"
        default_file = f"XR_OSINT_{target_username}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"

        filepath = filedialog.asksaveasfilename(
            title=self.tr("export_title"),
            initialfile=default_file,
            filetypes=file_types,
            defaultextension=".html"
        )
        if not filepath:
            return

        try:
            fp_lower = filepath.lower()
            scan_time_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            scan_time_local = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            preset_name = getattr(self, "current_preset", "core_6")
            depth_val = getattr(self, "scan_depth", "standard")
            depth_budget = DEPTH_BUDGETS.get(depth_val, 60)

            found_items = [r for r in self.last_results if get_conf_score(r) > 0]
            nf_items = [r for r in self.last_results if get_conf_score(r) == 0]
            err_items = [r for r in self.last_results if get_conf_score(r) < 0]
            platforms_scanned = sorted(list({r[0] for r in self.last_results}))
            candidates_tested = sorted(list({r[1] for r in self.last_results}))

            audit_metadata = {
                "tool": "XR OSINT Suite v9.0 Pro",
                "target": target_username,
                "timestamp_local": scan_time_local,
                "timestamp_utc": scan_time_utc,
                "scope_preset": preset_name,
                "scan_depth": f"{depth_val} ({depth_budget} candidates)",
                "summary": {
                    "total_probes": len(self.last_results),
                    "found_count": len(found_items),
                    "not_found_count": len(nf_items),
                    "error_or_limited_count": len(err_items),
                    "platforms_count": len(platforms_scanned),
                    "candidates_count": len(candidates_tested)
                },
                "platforms_scanned": platforms_scanned,
                "disclaimer": "Heuristic research report. Findings must be corroborated with primary sources before making attribution claims."
            }

            if fp_lower.endswith(".json"):
                data = []
                for r in self.last_results:
                    reason = getattr(r, "candidate_reason", "") or explain_candidate_derivation(target_username, r[1], self.current_lang)
                    rationale_str = getattr(r, "rationale", "")
                    data.append({
                        "platform": r[0],
                        "username": r[1],
                        "confidence": str(r[3]),
                        "url": r[2],
                        "candidate_derivation": reason,
                        "rationale": rationale_str
                    })
                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump({"scan_audit": audit_metadata, "results": data}, f, ensure_ascii=False, indent=2)

            elif fp_lower.endswith(".csv"):
                with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.writer(f)
                    writer.writerow(["# XR OSINT Suite v9.0 Pro - Investigation Audit Export", f"Target: @{target_username}", f"Date: {scan_time_local}"])
                    writer.writerow(["Platform", "Username", "Candidate_Derivation", "Status", "URL", "Rationale"])
                    for r in self.last_results:
                        reason = getattr(r, "candidate_reason", "") or explain_candidate_derivation(target_username, r[1], self.current_lang)
                        rat = getattr(r, "rationale", "")
                        sanitized_cells = []
                        for cell in (r[0], r[1], reason, str(r[3]), r[2], rat):
                            c_str = str(cell)
                            if c_str.startswith(("=", "+", "-", "@", "\t", "\r")):
                                c_str = "'" + c_str
                            sanitized_cells.append(c_str)
                        writer.writerow(sanitized_cells)

            elif fp_lower.endswith(".txt"):
                lines = [
                    "=" * 76,
                    f"XR USERNAME OSINT REPORT - @{target_username}",
                    f"Tool: XR OSINT Suite v9.0 Pro | Generated: {scan_time_local}",
                    f"Preset: {preset_name} | Depth: {depth_val} ({depth_budget} candidates)",
                    f"Platforms ({len(platforms_scanned)}): {', '.join(platforms_scanned)}",
                    f"Candidates Tested ({len(candidates_tested)}): {', '.join(candidates_tested[:10])}{'...' if len(candidates_tested) > 10 else ''}",
                    f"Summary: Total {len(self.last_results)} | Found {len(found_items)} | Not Found {len(nf_items)} | Issues {len(err_items)}",
                    "Disclaimer: Heuristic intelligence report. Corroborate with primary sources.",
                    "=" * 76,
                    ""
                ]
                for r in found_items:
                    reason = getattr(r, "candidate_reason", "") or explain_candidate_derivation(target_username, r[1], self.current_lang)
                    lines.append(f"[{r[0]}] @{r[1]} -> {r[2]} ({r[3]}) [Gerekçe: {reason}]")
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines))

            else:
                rows_html = "".join(
                    f"<tr><td>{html.escape(r[0])}</td><td>{html.escape(r[1])}</td>"
                    f"<td><span class='badge'>{html.escape(getattr(r, 'candidate_reason', '') or explain_candidate_derivation(target_username, r[1], self.current_lang))}</span></td>"
                    f"<td>{html.escape(r[3])}</td>"
                    f"<td><a href='{html.escape(r[2])}' target='_blank'>{html.escape(r[2])}</a></td></tr>"
                    for r in self.last_results
                )
                html_doc = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
                <title>XR OSINT Audit Report - @{html.escape(target_username)}</title>
                <style>
                    body{{background:#090a0f;color:#f1f5f9;font-family:'Segoe UI',sans-serif;margin:0;padding:28px}}
                    .header{{background:#161925;border:1px solid #262b3d;border-radius:10px;padding:20px;margin-bottom:20px}}
                    .meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:14px}}
                    .meta-card{{background:#11131c;padding:10px;border-radius:6px;border:1px solid #1e293b}}
                    .meta-label{{font-size:11px;color:#94a3b8;text-transform:uppercase}}
                    .meta-val{{font-size:15px;font-weight:bold;color:#38bdf8;margin-top:2px}}
                    table{{width:100%;border-collapse:collapse;background:#11131c;border-radius:8px;overflow:hidden;border:1px solid #262b3d}}
                    th,td{{padding:11px 14px;border-bottom:1px solid #1e293b;text-align:left;font-size:13px}}
                    th{{background:#161925;color:#94a3b8;font-weight:600}}
                    tr:hover{{background:#1e293b55}}
                    a{{color:#38bdf8;text-decoration:none}}a:hover{{text-decoration:underline}}
                    .badge{{background:#1e293b;padding:3px 8px;border-radius:4px;font-size:11px;color:#cbd5e1}}
                    .disclaimer{{margin-top:18px;font-size:11px;color:#64748b;line-height:1.4}}
                </style></head><body>
                <div class="header">
                    <h2 style="margin:0 0 8px 0;color:#f8fafc">XR OSINT Investigation Audit Report</h2>
                    <div style="font-size:13px;color:#94a3b8">Target Handle: <strong style="color:#f1f5f9">@{html.escape(target_username)}</strong> | Suite Version: <strong>v9.0 Pro</strong></div>
                    <div class="meta-grid">
                        <div class="meta-card"><div class="meta-label">Tarih (Local / UTC)</div><div class="meta-val">{html.escape(scan_time_local)}</div></div>
                        <div class="meta-card"><div class="meta-label">Kapsam & Derinlik</div><div class="meta-val">{html.escape(preset_name)} ({depth_budget} aday)</div></div>
                        <div class="meta-card"><div class="meta-label">Taranan Platform</div><div class="meta-val">{len(platforms_scanned)} Servis</div></div>
                        <div class="meta-card"><div class="meta-label">Doğrulanan Hesaplar</div><div class="meta-val" style="color:#10b981">{len(found_items)}</div></div>
                    </div>
                </div>
                <table>
                    <thead><tr><th>Platform</th><th>Kullanıcı Adı</th><th>Aday Türetim Gerekçesi</th><th>Sonuç Durumu</th><th>Profil Bağlantısı</th></tr></thead>
                    <tbody>{rows_html}</tbody>
                </table>
                <div class="disclaimer">⚠️ <strong>OPSEC & Hukuki Uyarı:</strong> Bu rapor açık kaynak istihbaratı (OSINT) ve güvenlik araştırması amacıyla üretilmiştir. Sayfa başlıkları ve heuristik korelasyonlar olası bağlantı göstergeleridir; kesin şahıs atfı yapılmadan önce bağımsız birincil kaynaklarla teyit edilmelidir.</div>
                </body></html>"""
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(html_doc)

            messagebox.showinfo("XR OSINT", self.tr("export_success").format(filepath))
        except Exception as e:
            messagebox.showerror(self.tr("err_generic"), self.tr("export_err").format(str(e)))

    def _restore_geometry(self):
        S = UIKit.S
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.minsize(min(S(1100), int(sw * 0.9)), min(S(700), int(sh * 0.85)))
        saved = get_db_setting("window_geometry", "")
        state = get_db_setting("window_state", "zoomed")
        m = re.match(r"^(\d+)x(\d+)\+(-?\d+)\+(-?\d+)$", saved or "")
        if m:
            w, h, x, y = (int(v) for v in m.groups())
            if 400 < w <= sw and 300 < h <= sh and -50 < x < sw - 100 and -10 < y < sh - 100:
                self.root.geometry(saved)
            else:
                m = None
        if not m:
            w, h = min(S(1400), int(sw * 0.92)), min(S(880), int(sh * 0.88))
            self.root.geometry(f"{w}x{h}+{(sw - w) // 2}+{max(0, (sh - h) // 2 - S(20))}")
        if state == "zoomed":
            try:
                self.root.state("zoomed")
            except tk.TclError:
                pass

    def _on_close(self):
        try:
            state = self.root.state()
            set_db_setting("window_state", "zoomed" if state == "zoomed" else "normal")
            if state == "normal":
                set_db_setting("window_geometry", self.root.geometry())
        except tk.TclError:
            pass
        try:
            self.cancel_event.set()
            close_all_active_sessions()
        finally:
            self.root.destroy()

    def _flash_taskbar(self):
        """Pencere odakta değilse görev çubuğunda dikkat çeker (Windows)."""
        try:
            if self.root.focus_displayof() is None:
                hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()
                ctypes.windll.user32.FlashWindow(hwnd, True)
        except Exception:
            pass

    def _apply_roles(self, widget, roles):
        p = self.palette
        try:
            widget.configure(**{k: (v if str(v).startswith("#") else p.get(v, v)) for k, v in roles.items()})
        except tk.TclError:
            pass

    def _paint(self, widget, **roles):
        """Widget'ı tema kaydına ekler; tema değişince renkleri otomatik yenilenir."""
        self._themed.append((widget, roles))
        self._apply_roles(widget, roles)
        return widget

    def _frame(self, parent, bg="bg", **kw):
        return self._paint(tk.Frame(parent, bd=0, highlightthickness=0, **kw), bg=bg)

    def _card(self, parent, surface="bg", fill="card", pad=18, expand=False, radius=14, border=None, fit_width=False):
        card = RoundedCard(parent, surface=surface, fill=fill, pad=pad, expand=expand, radius=radius,
                           border=border, fit_width=fit_width)
        self._paint(card.body, bg=fill)
        return card

    def _label(self, parent, text="", bg="bg", fg="fg", size=10, weight="normal", font=None, **kw):
        lbl = tk.Label(parent, text=text, bd=0, font=font or UIKit.font(size, weight), **kw)
        return self._paint(lbl, bg=bg, fg=fg)

    def _combo(self, parent, values, width=24, size=10, surface="card"):
        c = Dropdown(parent, values, width_chars=width, surface=surface, font_size=size)
        self._combos.append(c)
        return c

    def _menu(self, parent):
        m = tk.Menu(parent, tearoff=0, bd=0, relief="flat", font=UIKit.font(10), activeborderwidth=0)
        return self._paint(m, bg="raised", fg="fg", activebackground="accent", activeforeground="#ffffff",
                           disabledforeground="dim")

    def _separator(self, parent, bg_key="border", pady=0, padx=0):
        sep = self._frame(parent, bg_key, height=1)
        sep.pack(fill=tk.X, pady=pady, padx=padx)
        return sep

    def _section_label(self, parent, text, bg="card"):
        return self._label(parent, text.upper(), bg=bg, fg="dim", size=8, weight="semibold", anchor="w")

    def _style_combo_popdowns(self):
        """Dropdown bileşeni kendi açılır listesini çizer; geriye dönük uyumluluk için boş."""
        return None

    def toast(self, message, kind="info", duration=2800):
        """Sağ altta yuvarlak köşeli kısa bildirim."""
        p = self.palette
        S = UIKit.S
        color = {"info": "accent", "success": "green", "warn": "amber", "error": "red"}.get(kind, "accent")
        icon = {"info": "info", "success": "accept", "warn": "warning", "error": "error"}.get(kind, "info")
        self._hide_toast()
        card = RoundedCard(self.root, surface="bg", fill="raised", pad=(14, 11, 18, 11), radius=12,
                           border="border", fit_width=True)
        body = card.body
        if UIKit.icon_family:
            tk.Label(body, text=UIKit.icon(icon), font=UIKit.icon_font(12), bg=p["raised"], fg=p[color]).pack(side=tk.LEFT, padx=(0, S(10)))
        tk.Label(body, text=message, bg=p["raised"], fg=p["fg"], font=UIKit.font(9, "semibold"),
                 wraplength=S(380), justify=tk.LEFT).pack(side=tk.LEFT)
        card.place(relx=1.0, rely=1.0, x=-S(28), y=-S(26), anchor="se")
        card.tk.call("raise", card._w)  # Canvas.lift = tag_raise; pencereyi öne al
        self._toast_widget = card
        self._toast_job = self.root.after(duration, self._hide_toast)

    def _hide_toast(self):
        if self._toast_job:
            try:
                self.root.after_cancel(self._toast_job)
            except tk.TclError:
                pass
            self._toast_job = None
        if self._toast_widget is not None:
            try:
                self._toast_widget.destroy()
            except tk.TclError:
                pass
            self._toast_widget = None

    def _bind_shortcuts(self):
        tabs = [self.tab_scan, self.tab_photo, self.tab_history, self.tab_settings]
        for i, tab in enumerate(tabs, 1):
            self.root.bind(f"<Control-Key-{i}>", lambda e, t=tab: self.notebook.select(t))
        self.root.bind("<Control-f>", self._focus_search)
        self.root.bind("<Control-F>", self._focus_search)
        self.root.bind("<Escape>", lambda e: self.cancel_scan() if self.scan_in_progress else self._hide_detail())
        self.root.bind("<F5>", lambda e: self.start_scan_thread(refresh=False) if not self.scan_in_progress else None)
        self.root.bind("<Control-o>", lambda e: (self.notebook.select(self.tab_photo), self.photo_osint_panel.select_image()) if PILLOW_SUPPORT else None)
        self.root.bind("<Control-e>", lambda e: self.export_report_dialog() if not self.scan_in_progress else None)

    def _focus_search(self, _e=None):
        sel = self.notebook.select()
        if sel == str(self.tab_scan):
            self.search_entry.focus_set()
        elif sel == str(self.tab_photo) and PILLOW_SUPPORT:
            self.photo_osint_panel.search_entry.focus_set()
        elif sel == str(self.tab_history):
            self.history_search_entry.focus_set()

    def setup_sidebar(self):
        S = UIKit.S
        self.sidebar = self._frame(self.shell, "panel", width=S(232))
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)

        brand = self._frame(self.sidebar, "panel")
        brand.pack(fill=tk.X, padx=S(20), pady=(S(22), S(26)))
        BrandMark(brand, surface="panel", size=40).pack(side=tk.LEFT, padx=(0, S(12)))
        col = self._frame(brand, "panel")
        col.pack(side=tk.LEFT, fill=tk.X)
        self.title_lbl = self._label(col, "XR Osint Pro", bg="panel", fg="accent_text", font=("Segoe Script", 13, "bold"))
        self.title_lbl.pack(anchor="w")
        self.subtitle_lbl = self._label(col, self.tr("app_tagline"), bg="panel", fg="dim", size=8)
        self.subtitle_lbl.pack(anchor="w")

        self.lbl_menu = self._label(self.sidebar, self.tr("menu_label"), bg="panel", fg="dim", size=8, weight="semibold")
        self.lbl_menu.pack(anchor="w", padx=S(30), pady=(0, S(8)))
        self.nav_items = {}
        for key, icon in (("scan", "people"), ("photo", "camera"), ("history", "history"), ("settings", "settings")):
            item = SidebarItem(self.sidebar, self.tr(f"nav_{key}"), icon,
                               command=lambda k=key: self.notebook.select(getattr(self, f"tab_{k}")), surface="panel")
            item.pack(fill=tk.X, pady=S(1))
            self.nav_items[key] = item

        bottom = self._frame(self.sidebar, "panel")
        bottom.pack(side=tk.BOTTOM, fill=tk.X, pady=(0, S(18)))
        self.lbl_prefs = self._label(bottom, self.tr("prefs_label"), bg="panel", fg="dim", size=8, weight="semibold")
        self.lbl_prefs.pack(anchor="w", padx=S(30), pady=(0, S(8)))
        self.theme_item = SidebarItem(bottom, "", "moon", command=self.toggle_quick_theme, surface="panel")
        self.theme_item.pack(fill=tk.X, pady=S(1))
        self.lang_item = SidebarItem(bottom, self.tr("lang_name"), "globe", command=self.show_language_menu, surface="panel")
        self.lang_item.pack(fill=tk.X, pady=S(1))
        self.lang_item.set_badge(self.current_lang)
        self._separator(bottom, "border", pady=(S(14), S(12)), padx=S(24))
        self.lbl_version = self._label(bottom, f"{APP_VERSION}  ·  OSINT Suite Pro", bg="panel", fg="dim", size=8)
        self.lbl_version.pack(anchor="w", padx=S(30))
        self._update_theme_item()

    def _update_theme_item(self):
        if hasattr(self, "theme_item"):
            dark = self.palette["is_dark"]
            self.theme_item.set_icon("sun" if dark else "moon")
            self.theme_item.set_text(self.tr("theme_to_light") if dark else self.tr("theme_to_dark"))

    def toggle_quick_theme(self):
        self.theme_mode = "light" if self.palette["is_dark"] else "dark"
        set_db_setting("theme_mode", self.theme_mode)
        if hasattr(self, "theme_combo"):
            self.theme_combo.set(self.tr("theme_options")[THEME_KEYS.index(self.theme_mode)])
        self.apply_runtime_theme()

    def show_language_menu(self):
        m = self._menu(self.root)
        for code, label in LANG_LABELS.items():
            mark = "✓  " if code == self.current_lang else "     "
            m.add_command(label=mark + label, command=lambda c=code: self.set_language(c))
        x = self.lang_item.winfo_rootx() + UIKit.S(24)
        y = self.lang_item.winfo_rooty() - UIKit.S(4) - len(LANG_LABELS) * UIKit.S(26)
        try:
            m.tk_popup(x, y)
        finally:
            m.grab_release()

    def set_language(self, code):
        if code not in TRANSLATIONS or code == self.current_lang:
            return
        self.current_lang = code
        set_db_setting("language", code)
        self.lang_combo.set(LANG_LABELS.get(code, LANG_LABELS["TR"]))
        self.apply_language_change()

    def _page_header(self, parent, title, subtitle):
        S = UIKit.S
        head = self._frame(parent, "bg")
        head.pack(fill=tk.X, pady=(0, S(16)))
        actions = self._frame(head, "bg")
        actions.pack(side=tk.RIGHT, padx=(S(16), 0))
        left = self._frame(head, "bg")
        left.pack(side=tk.LEFT, fill=tk.X, expand=True)
        t = self._label(left, title, bg="bg", fg="fg", size=18, weight="semibold", anchor="w")
        t.pack(anchor="w", fill=tk.X)
        s = self._label(left, subtitle, bg="bg", fg="muted", size=9, anchor="w")
        s.pack(anchor="w", fill=tk.X, pady=(S(3), 0))
        return t, s, actions

    def _stat_tile(self, parent, col, key, color, icon):
        S = UIKit.S
        card = self._card(parent, pad=(16, 12, 16, 12))
        card.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else S(7), S(7)))
        IconBadge(card.body, icon, color=color, surface="card", size=38, icon_size=13).pack(side=tk.LEFT, padx=(0, S(12)))
        txt = self._frame(card.body, "card")
        txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        t_lbl = self._section_label(txt, self.tr(key))
        t_lbl.pack(anchor="w")
        v_lbl = self._label(txt, "0", bg="card", fg="fg" if color == "dim" else color, size=18, weight="semibold", anchor="w")
        v_lbl.pack(anchor="w", fill=tk.X)
        self.metric_cards.append((card, t_lbl, v_lbl))
        return t_lbl, v_lbl

    def _build_detail_drawer(self, parent):
        S = UIKit.S
        self.detail_wrap = self._frame(parent, "card", width=S(340))
        self.detail_wrap.pack_propagate(False)
        self._frame(self.detail_wrap, "border", width=1).pack(side=tk.LEFT, fill=tk.Y)
        inner = self._frame(self.detail_wrap, "card")
        inner.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        top = self._frame(inner, "card")
        top.pack(fill=tk.X, padx=S(18), pady=(S(14), S(6)))
        self.lbl_detail_title = self._section_label(top, self.tr("detail_title"))
        self.lbl_detail_title.pack(side=tk.LEFT)
        ModernButton(top, icon="cancel", variant="ghost", size="sm", surface="card", command=self._hide_detail).pack(side=tk.RIGHT)
        self.detail_scroll = ScrollableFrame(inner, surface="card")
        self.detail_scroll.pack(fill=tk.BOTH, expand=True, padx=(S(18), S(6)))
        self.detail_body = self.detail_scroll.body
        self._detail_item = None

    def _selected_is_result(self, tree):
        sel = tree.selection()
        return bool(sel) and "category_header" not in tree.item(sel[0], "tags")

    def _on_tree_select(self, _e=None):
        sel = self.tree.selection()
        if not sel or "category_header" in self.tree.item(sel[0], "tags"):
            self._hide_detail()
            return
        res = self.row_results.get(sel[0])
        if res is not None:
            self._show_detail(res)

    def _hide_detail(self):
        if hasattr(self, "detail_wrap") and self.detail_wrap.winfo_ismapped():
            self.detail_wrap.pack_forget()

    def _show_detail(self, res):
        S = UIKit.S
        p = self.palette
        for w in self.detail_body.winfo_children():
            w.destroy()
        body = self.detail_body
        is_sr = isinstance(res, ScanResult)
        score = get_conf_score(res)
        tag = self._tag_for_score(score)
        color = STATUS_TAG_COLORS.get(tag, "accent")

        head = tk.Frame(body, bg=p["card"])
        head.pack(fill=tk.X, pady=(S(4), S(12)))
        badge = Badges.platform(res[0], S(40))
        if badge is not None:
            lb = tk.Label(head, image=badge, bg=p["card"])
            lb.image = badge
            lb.pack(side=tk.LEFT, padx=(0, S(12)))
        tcol = tk.Frame(head, bg=p["card"])
        tcol.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(tcol, text=res[0], bg=p["card"], fg=p["fg"], font=UIKit.font(12, "semibold"), anchor="w").pack(anchor="w")
        tk.Label(tcol, text=f"@{res[1]}", bg=p["card"], fg=p["muted"], font=UIKit.font(10), anchor="w").pack(anchor="w")

        status_txt = clean_status_text(res.get_display_status(self.current_lang) if is_sr else res[3])
        pill = tk.Label(body, text=status_txt, bg=mix_color(p["card"], p[color], 0.16), fg=p[color],
                        font=UIKit.font(9, "semibold"), padx=S(10), pady=S(5), wraplength=S(280), justify=tk.LEFT)
        pill.pack(anchor="w", pady=(0, S(14)))

        btns = FlowFrame(body, hgap=6, vgap=6, bg=p["card"])
        btns.pack(fill=tk.X, pady=(0, S(14)))
        url = str(res[2])
        btns.add(ModernButton(btns, text=self.tr("detail_open"), icon="open", variant="primary", size="sm", surface="card",
                              command=lambda: self.open_link(self.tree)))
        btns.add(ModernButton(btns, text=self.tr("detail_copy_url"), icon="copy", variant="secondary", size="sm", surface="card",
                              command=lambda: self.copy_link(self.tree)))
        btns.add(ModernButton(btns, text=self.tr("detail_copy_user"), icon="contact", variant="secondary", size="sm", surface="card",
                              command=lambda: self.copy_username(self.tree)))
        btns.add(ModernButton(btns, text=self.tr("detail_dork"), icon="search", variant="secondary", size="sm", surface="card",
                              icon_color="amber", command=lambda: self.search_google_dork(self.tree)))
        if res[0] == "Roblox":
            btns.add(ModernButton(btns, text=self.tr("detail_roblox"), icon="people", variant="secondary", size="sm",
                                  surface="card", icon_color="red", command=self.inspect_roblox_selected))

        def _field(key, value, mono=False, fg="fg"):
            if value in (None, "", 0):
                return
            tk.Label(body, text=self.tr(key), bg=p["card"], fg=p["dim"], font=UIKit.font(8, "semibold"), anchor="w").pack(anchor="w", pady=(S(6), 0))
            tk.Label(body, text=str(value), bg=p["card"], fg=p[fg], anchor="w", justify=tk.LEFT,
                     font=("Consolas", 9) if mono else UIKit.font(9), wraplength=S(290)).pack(anchor="w", fill=tk.X, pady=(S(2), S(4)))

        _field("detail_url", url, mono=True, fg="accent_text")
        if is_sr:
            _field("detail_display", res.display_name)
            _field("detail_http", res.http_status)
        _field("detail_score", f"{score}  ({tag.replace('_', ' ')})")
        if is_sr:
            _field("detail_rationale", res.rationale)
            reason = res.candidate_reason or explain_candidate_derivation(self.last_target_username or res.username, res.username, self.current_lang)
            _field("detail_reason", reason)
        if not self.detail_wrap.winfo_ismapped():
            self.detail_wrap.pack(side=tk.RIGHT, fill=tk.Y, before=self.tree_frame)
        self.detail_scroll.canvas.yview_moveto(0)

    def _update_empty_state(self):
        if not hasattr(self, "empty_state"):
            return
        if self.tree.get_children():
            self.empty_state.place_forget()
        else:
            self.empty_state.place(relx=0.5, rely=0.5, anchor="center")
            self._hide_detail()
        count = sum(1 for k in self.row_nodes if self.tree.exists(self.row_nodes[k]))
        self.lbl_result_count.config(text=str(count))

    def _sync_select_all(self):
        self.select_all_var.set(all(v.get() for v in self.platform_vars.values()))

    def _sync_platform_chip_state(self):
        core = self.get_current_scope_preset() == "core_6"
        st = tk.NORMAL if (core and not self.scan_in_progress) else tk.DISABLED
        self.select_all_cb.config(state=st)
        for cb in self.platform_cbs:
            cb.config(state=st)
        for w in [self.lbl_platforms, self.select_all_cb] + self.platform_cbs:
            w._flow_hidden = not core
        self.core_cbs_row.refresh()

    def _row_image(self, platform, tag, grouped):
        S = UIKit.S
        color = self.palette.get(STATUS_TAG_COLORS.get(tag, "accent"), self.palette["accent"])
        if grouped:
            return Badges.dot(color, S(20))
        return Badges.platform(platform, S(20), dot=color, ring=self.palette["card"])

    def _apply_tree_mode(self):
        grouped = self.group_by_platform_var.get()
        self.tree["displaycolumns"] = ("confidence", "url") if grouped else ("username", "confidence", "url")
        self.tree.heading("#0", text=(self.tr("col_target") if grouped else self.tr("col_platform")).upper(), anchor="w")
        return grouped

    def _insert_row(self, parent, res, index, grouped):
        tag = self.get_tag_for_result(res)
        tags = (tag,) + (("odd",) if index % 2 else ())
        disp = clean_status_text(res[3])
        img = self._row_image(res[0], tag, grouped)
        kw = {"image": img} if img is not None else {}
        text = f"  {res[1]}" if grouped else f"  {res[0]}"
        item_id = self.tree.insert(parent, tk.END, text=text, values=(res[0], res[1], disp, res[2]), tags=tags, **kw)
        key = (res[0], res[1].lower())
        self.row_nodes[key] = item_id
        self.row_results[item_id] = res
        return item_id

    def _notify_scan_done(self, found_count):
        self.lbl_eta.config(text="")
        self.progress["value"] = 100
        self.toast(self.tr("toast_scan_done").format(found_count), "success" if found_count else "info")
        self._flash_taskbar()
        self._refresh_history_badge()

    def copy_found_links(self):
        urls = [str(r[2]) for r in self.last_results if get_conf_score(r) > 0 and str(r[2]).startswith("http")]
        urls = list(dict.fromkeys(urls))
        if not urls:
            self.toast(self.tr("toast_no_found"), "warn")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(urls))
        self.toast(self.tr("toast_copied_found").format(len(urls)), "success")

    def _send_history_target(self):
        scan_id = self._selected_scan_id()
        if scan_id is None:
            return
        target = self.history_list.item(str(scan_id), "text").strip()
        if target:
            self.username_entry.delete(0, tk.END)
            self.username_entry.insert(0, target)
            self.notebook.select(self.tab_scan)

    def _refresh_history_badge(self):
        try:
            with contextlib.closing(sqlite3.connect(DB_PATH)) as conn:
                n = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        except sqlite3.Error:
            n = 0
        self.nav_items["history"].set_badge(str(n) if n else "")

    def _selected_scan_id(self):
        sel = self.history_list.selection()
        if not sel:
            return None
        try:
            return int(sel[0])
        except ValueError:
            return None

    def _settings_section(self, parent, row, col, title_key, sub_key, icon, color="accent"):
        S = UIKit.S
        card = self._card(parent, pad=(22, 20, 22, 20))
        card.grid(row=row, column=col, sticky="nsew", padx=(0 if col == 0 else S(7), S(7) if col == 0 else 0), pady=(0, S(14)))
        head = self._frame(card.body, "card")
        head.pack(fill=tk.X, pady=(0, S(10)))
        IconBadge(head, icon, color=color, surface="card", size=38, icon_size=13, shape="square").pack(side=tk.LEFT, padx=(0, S(12)))
        txt = self._frame(head, "card")
        txt.pack(side=tk.LEFT, fill=tk.X)
        t = self._label(txt, self.tr(title_key), bg="card", fg="fg", size=11, weight="semibold")
        t.pack(anchor="w")
        s = self._label(txt, self.tr(sub_key), bg="card", fg="muted", size=9)
        s.pack(anchor="w")
        self._settings_titles.append((t, title_key))
        self._settings_titles.append((s, sub_key))
        return card.body

    def _settings_row(self, parent, label_key):
        S = UIKit.S
        row = self._frame(parent, "card")
        row.pack(fill=tk.X, pady=(S(8), S(2)))
        lbl = self._label(row, self.tr(label_key).rstrip(":"), bg="card", fg="fg", size=9, weight="semibold", anchor="w")
        lbl.pack(anchor="w", pady=(0, S(6)))
        return row, lbl

    def _settings_hint(self, parent, key):
        lbl = self._label(parent, self.tr(key), bg="card", fg="dim", size=8, anchor="w", justify=tk.LEFT,
                          wraplength=UIKit.S(460))
        lbl.pack(anchor="w", fill=tk.X, pady=(UIKit.S(5), 0))
        return lbl

    def _open_data_folder(self):
        try:
            os.startfile(APP_DATA_DIR)
        except (OSError, AttributeError) as e:
            messagebox.showerror(self.tr("err_generic"), str(e), parent=self.root)

    @staticmethod
    def _tag_for_score(score):
        return {3: "high_conf", 2: "med_conf", 1: "low_conf", 0: "not_found", -4: "unverified_status",
                -1: "rate_limited", -3: "blocked_status"}.get(score, "error_status" if score < 0 else "high_conf")


if __name__ == "__main__":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass

    try:
        # Show the app under its own identity/icon in the taskbar instead of python.exe
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("XR.OsintSuite.Pro")
    except Exception:
        pass

    root = tk.Tk()
    _base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    for _icon_path in (os.path.join(_base, "xr_osint.ico"), os.path.join(_base, "assets", "xr_osint.ico")):
        if os.path.exists(_icon_path):
            try:
                root.iconbitmap(default=_icon_path)  # applies to every window and dialog
            except tk.TclError:
                pass
            break
    app = OSINTApp(root)
    root.mainloop()