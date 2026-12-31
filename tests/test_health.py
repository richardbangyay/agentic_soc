from __future__ import annotations

from fastapi.testclient import TestClient

from aegis.web import create_app

from .conftest import make_soc


def test_healthz_checks_the_case_database(settings):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    assert c.get("/healthz").json() == {"status": "ok"}
    soc.store.db.close()
    assert c.get("/healthz").status_code == 503


def test_open_filter_includes_cases_under_investigation(settings):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    cid = soc.store.create_case(title="web-01 backdoor", severity="critical", actor="system")
    soc.store.update_case(cid, "system", status="investigating")
    assert "web-01 backdoor" in c.get("/cases?status=open", auth=("alice", "pw")).text
    assert "web-01 backdoor" not in c.get("/cases?status=closed", auth=("alice", "pw")).text
