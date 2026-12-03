import pytest
from sip_grok_mcp.masking import REDACTED, LineMasker, mask_obj, mask_phone, mask_text


@pytest.mark.parametrize("raw,expected", [
    ("+919876501234", "+91******1234"), ("9876501234", "******1234"),
    ("08046001234", "*******1234"), ("+1 (415) 555-2671", "+1******2671"), ("1234", "1234"),
])
def test_mask_phone(raw, expected):
    assert mask_phone(raw) == expected


def test_phone_in_sip_log_line_keeps_last_four():
    out = mask_text("INVITE sip:+919876501234@10.0.0.1 from 08046001234")
    assert "+91******1234" in out and "*******1234" in out and "98765" not in out and "0804600" not in out


def test_timestamps_ips_ids_untouched():
    s = ("2026-12-03T15:16:53.877323+05:30 10 UAT_360[3680510]: callid=5fo2nd52en3avfvaaj2460 "
         "IP: 115.99.224.153 uid 1764747123.45 epoch 1764747123 ms 1764747123456 [2026-12-03 15:08:58,123]")
    assert mask_text(s) == s


@pytest.mark.parametrize("raw,secret", [
    ("Authorization: Digest username=\"u\", response=\"cafebabe1234\"", "cafebabe1234"),
    ("Proxy-Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("proxy-authorization: Digest nonce=\"abc\"", "abc"),
    ("Contact: x nonce=\"n0nc3value\" cnonce=\"c0nc3\" response=\"r3sp0nse\"", "n0nc3value"),
    ("cnonce=\"c0nc3value\"", "c0nc3value"),
    ("response=deadbeefcafe00", "deadbeefcafe00"),
    ("password=hunter2", "hunter2"), ("secret: s3cr3tvalue", "s3cr3tvalue"),
    ("token=abc.def-ghi", "abc.def-ghi"), ('{"api_key":"sk-live-1"}', "sk-live-1"),
    ("api_key=KEY123456", "KEY123456"),
    ("curl -H 'Bearer abcdef0123456789'", "abcdef0123456789"),
    ("Cookie: PHPSESSID=abc123; x=1", "abc123"), ("Set-Cookie: sid=zzz999", "zzz999"),
    ("jwt eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSMeKKF2QT4", "eyJhbGciOiJI"),
    ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("-----BEGIN RSA PRIVATE KEY-----MIIEvQIBADANBg-----END RSA PRIVATE KEY-----", "MIIEvQIBADANBg"),
])
def test_secrets_redacted(raw, secret):
    out = mask_text(raw)
    assert secret not in out and REDACTED in out


def test_emails_masked():
    assert mask_text("from bob@example.com;") == "from b***@example.com;"
    assert "@" not in mask_text("password=me@corp.com")


def test_multiline_private_key_blanked():
    m = LineMasker()
    lines = ["before", "-----BEGIN PRIVATE KEY-----", "MIIEvAIBADANBgkqhkiG9w0BAQEFAASC", "abcDEF123==",
             "-----END PRIVATE KEY-----", "after"]
    out = [m(x) for x in lines]
    assert out[0] == "before" and out[-1] == "after"
    assert all(o == REDACTED for o in out[1:5])


def test_mask_obj_key_hints():
    o = mask_obj({"from_number": "+919876501234", "client_id": 7, "password": "x", "email": "a@b.com",
                  "n": {"agent_number": "9123456789"}})
    assert o["from_number"] == "+91******1234" and o["client_id"] == 7 and o["password"] == REDACTED
    assert o["email"] == "a***@b.com" and o["n"]["agent_number"] == "******6789"
