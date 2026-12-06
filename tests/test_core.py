"""Offline unit tests for XR Osint's pure logic (no network, no window).

Run:  python -m pytest -q tests
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import pathlib
import sys

import pytest

APP = pathlib.Path(__file__).resolve().parents[1] / "xr_osint.pyw"


@pytest.fixture(scope="session")
def xr():
    loader = importlib.machinery.SourceFileLoader("xr_osint_app", str(APP))
    spec = importlib.util.spec_from_loader("xr_osint_app", loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules["xr_osint_app"] = module
    loader.exec_module(module)
    return module


# ── e-mail ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw, expected", [
    ("Ana.Test@Example.COM", "Ana.Test@example.com"),
    ("  <x+tag@mail.co>  ", "x+tag@mail.co"),
    ("mailto:a@b.io", "a@b.io"),
    ("not-an-email", None),
    ("a@@b.com", None),
    ("a@b", None),
])
def test_normalize_email(xr, raw, expected):
    assert xr.normalize_email(raw) == expected


def test_canonical_email_gmail_dots_and_tags(xr):
    assert xr.canonical_email("J.o.h.n+news@googlemail.com") == "john@gmail.com"
    assert xr.canonical_email("Ana+x@outlook.com") == "ana@outlook.com"


def test_domain_classification(xr):
    assert xr.classify_email_domain("gmail.com") == "free"
    assert xr.classify_email_domain("yopmail.com") == "disposable"
    assert xr.classify_email_domain("linux-foundation.org") == "custom"


@pytest.mark.parametrize("raw, kind", [
    ("a@b.co", "email"), ("+90 532 123 45 67", "phone"), ("0 (212) 444-04-44", "phone"),
    ("hello", "invalid"), ("12", "invalid"), ("user123", "invalid"),
])
def test_detect_contact_kind(xr, raw, kind):
    assert xr.detect_contact_kind(raw) == kind


def test_email_pivots_are_unique_and_scan_safe(xr):
    report = {
        "local": "ana.test+promo",
        "gravatar": {"username": "AnaT", "accounts": [{"username": "@anat"}, {"username": "bad name!"}]},
        "github": {"accounts": [{"login": "anat"}, {"login": "ana-dev"}]},
    }
    assert xr.email_pivot_usernames(report) == ["ana.test", "AnaT", "ana-dev"]


def test_invalid_email_report_has_no_network_sections(xr):
    report = xr.email_intel("broken@@x")
    assert report == {"kind": "email", "valid": False, "input": "broken@@x"}


# ── phone (libphonenumber metadata is offline) ─────────────────────────────
def test_phone_turkish_mobile(xr):
    pytest.importorskip("phonenumbers")
    r = xr.phone_intel("0532 123 45 67", "TR", "EN")
    assert r["valid"] and r["e164"] == "+905321234567"
    assert r["region"] == "TR" and r["type"] == "MOBILE"
    assert r["timezones"] == ["Europe/Istanbul"]
    assert ("WhatsApp", "https://wa.me/905321234567") in r["links"]


def test_phone_international_prefix_and_invalid(xr):
    pytest.importorskip("phonenumbers")
    assert xr.phone_intel("00447911123456", "TR", "EN")["e164"] == "+447911123456"
    assert xr.phone_intel("+90 12", "TR", "EN")["valid"] is False
    assert xr.phone_intel("abc", "TR", "EN").get("error") == "parse"


# ── GitHub intelligence helpers ─────────────────────────────────────────────
def test_pgp_user_ids_old_and_new_packet_format(xr):
    uid1, uid2 = b"Ana Test <ana@example.com>", b"Second <b@ex.org>"
    pkt = (bytes([0x80 | (6 << 2), 4]) + b"\x04abc" + bytes([0x80 | (13 << 2), len(uid1)]) + uid1
           + bytes([0xC0 | 13, len(uid2)]) + uid2)
    b64 = base64.b64encode(pkt).decode()
    armored = (f"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n\n{b64[:20]}\n{b64[20:]}\n=AbCd\n"
               "-----END PGP PUBLIC KEY BLOCK-----\n")
    assert xr._pgp_user_ids(armored) == ["Ana Test <ana@example.com>", "Second <b@ex.org>"]


def test_ssh_fingerprint_matches_ssh_keygen_format(xr):
    blob = b"\x00\x00\x00\x0bssh-ed25519" + b"\x00" * 36
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    keys = xr._ssh_key_summary("ssh-ed25519 " + base64.b64encode(blob).decode() + "\ngarbage line\n")
    assert keys == [{"type": "ssh-ed25519", "fp": expected}]


@pytest.mark.parametrize("name", ["Ahmet Yılmaz", "john.doe_92", "torvalds", "x"])
def test_github_variations_are_valid_logins(xr, name):
    candidates = xr.generate_variations(name, platform="GitHub", budget=60)
    assert candidates
    assert all(xr.GITHUB_LOGIN_RE.match(c) for c in candidates)


def test_github_reserved_and_invalid_names_never_hit_the_network(xr):
    assert xr.check_github_profile("about").status == xr.check_github_profile("-bad").status
    assert "GitHub" in xr.SUPPORTED_PLATFORMS


# ── site database ───────────────────────────────────────────────────────────
def test_site_bundle_tiers(xr):
    reg = xr.SITE_REGISTRY
    reg.ensure_loaded()
    sherlock, mega, maximum = reg.tier("sherlock"), reg.tier("mega"), reg.tier("max")
    assert len(sherlock) > 150
    assert len(sherlock) <= len(mega) <= len(maximum)
    assert len(maximum) > 5000


# ── face comparison verdict bands ───────────────────────────────────────────
def test_face_threshold_is_opencv_reference(xr):
    assert xr.FACE_COSINE_MATCH == pytest.approx(0.363)
    for fname, url, sha, size in xr.FACE_MODELS.values():
        assert fname.endswith(".onnx") and url.startswith("https://github.com/opencv/opencv_zoo/")
        assert len(sha) == 64 and size > 100_000
