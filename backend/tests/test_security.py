"""Attacks that worked, or nearly did, during the security review."""
import time

import pytest

from app import worker
from app.models import JobRun, Setting
from app.security import _fernet, get_setting, set_setting
from app.services import darkweb, groups, ransomware


@pytest.mark.parametrize("attack", [
    lambda: darkweb.mask_pii("a" * 300_000, ""), lambda: darkweb.mask_pii("a." * 150_000 + "@", ""), lambda: darkweb.mask_pii("a@" + "b." * 150_000, ""),
    lambda: groups.iocs_from_text("a." * 150_000), lambda: ransomware._tidy("[" * 300_000), lambda: ransomware._tidy("(Citation: " * 30_000),
    lambda: ransomware._tidy("[a](https://" * 30_000), lambda: groups.iocs_from_yara("hash" * 75_000)])
def test_crafted_text_cannot_freeze_the_worker(attack):
    start = time.monotonic()
    attack()
    assert time.monotonic() - start < 3


@pytest.mark.parametrize("ip", ["64:ff9b::7f00:1", "64:ff9b::a00:1", "::7f00:1", "::1", "2002:7f00:1::", "::ffff:10.0.0.1", "100.64.0.1", "fd00::1"])
def test_hidden_private_addresses(ip):
    with pytest.raises(darkweb.FetchError):
        darkweb._check_ip(ip)


def test_public_addresses_still_work():
    for ip in ("1.1.1.1", "2606:4700:4700::1111", "64:ff9b::101:101"):
        darkweb._check_ip(ip)


def test_large_requests_are_refused(make_user, client_for):
    c = client_for(make_user("a@example.com"))
    assert c.post("/api/login", content=b"x" * 1_000_001).status_code == 413
    assert c.post("/api/login", content=iter([b"x"])).status_code == 413  # no length given


def test_slow_page_is_given_up(monkeypatch):
    import httpx
    clock = iter(range(0, 10_000, 40))
    monkeypatch.setattr(darkweb.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(darkweb, "check_url", lambda u: None)
    monkeypatch.setattr(darkweb, "is_onion", lambda u: True)

    class Drip(httpx.SyncByteStream):
        def __iter__(self):
            while True:
                yield b"x"
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Drip()))))
    with pytest.raises(darkweb.FetchError, match="too long"):
        darkweb._get("http://x.onion/")


def test_secrets_never_reach_messages_or_logs(db, monkeypatch, caplog):
    set_setting(db, "ransomware_live_key", "topsecret-key")
    set_setting(db, "smtp_password", "hunter22")
    db.commit()

    def broken(db):
        raise ValueError("Illegal header value b' topsecret-key' hunter22")
    monkeypatch.setitem(worker.JOBS, "groups", (broken, None))
    worker.execute("groups")
    message = db.get(JobRun, "groups").message
    assert message == "ValueError: Illegal header value b' [hidden]' [hidden]"
    assert "job groups failed" in caplog.text and "topsecret" not in caplog.text and "hunter22" not in caplog.text


def test_key_pasted_with_spaces(db, make_user, client_for):
    c = client_for(make_user("a@example.com", "admin"))
    assert c.put("/api/settings", json={"hibp_key": "two words"}).status_code == 422
    assert c.put("/api/settings", json={"hibp_key": " abc-123 \n"}).status_code == 200
    assert get_setting(db, "hibp_key") == "abc-123"
    db.merge(Setting(key="ransomware_live_key", value=_fernet().encrypt(b" old-key ").decode()))  # saved before this was checked
    db.commit()
    assert get_setting(db, "ransomware_live_key") == "old-key"


def test_password_reset_ends_old_logins(db, make_user, client_for, capsys):
    from types import SimpleNamespace

    from app import manage
    c = client_for(make_user("a@example.com", "admin"))
    assert c.get("/api/me").status_code == 200
    manage.create_admin(SimpleNamespace(email="a@example.com"))
    assert c.get("/api/me").status_code == 401
