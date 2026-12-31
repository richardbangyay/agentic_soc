from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from aegis.config import Settings
from aegis.web import create_app

from .conftest import make_soc

PAGES = ["/", "/cases", "/approvals", "/alerts", "/hunts", "/detections", "/reports", "/audit", "/lab", "/login"]


def _client(settings, tmp_path, **kw):
    s = replace(settings, lab_control_dir=str(tmp_path / "ctl"), lab_admins={"alice"}, **kw)
    soc, _ = make_soc(s, lambda req: None)
    return TestClient(create_app(s, soc))


def test_default_product_is_aegisiq_with_its_logo(settings, tmp_path):
    page = _client(settings, tmp_path).get("/", auth=("alice", "pw")).text
    assert "<title>AegisIQ</title>" in page and 'class="mark"' in page and "image/svg+xml" in page


@pytest.mark.parametrize("path", PAGES)
def test_another_product_name_replaces_aegisiq_everywhere(settings, tmp_path, path):
    c = _client(settings, tmp_path, product_name="ExampleIQ", banner="ExampleIQ lab")
    page = c.get(path, auth=("alice", "pw")).text
    assert "ExampleIQ" in page and 'Example<span class="iq">IQ</span>' in page
    assert "AegisIQ" not in page and "ΛEGIS" not in page and 'class="mark"' not in page


def test_product_name_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_BANNER", "{product} laptop lab")
    monkeypatch.setenv("AEGIS_PRODUCT_NAME", "")
    assert Settings.from_env(tmp_path / "none").banner == "AegisIQ laptop lab"
    monkeypatch.setenv("AEGIS_PRODUCT_NAME", "ExampleIQ")
    s = Settings.from_env(tmp_path / "none")
    assert (s.product_name, s.banner) == ("ExampleIQ", "ExampleIQ laptop lab")


def test_lab_page_shows_the_code_version(settings, tmp_path):
    c = _client(settings, tmp_path, build_version="abc1234 (2026-12-25, laptop-poc)")
    assert "Version: abc1234 (2026-12-25, laptop-poc)" in c.get("/lab", auth=("alice", "pw")).text
