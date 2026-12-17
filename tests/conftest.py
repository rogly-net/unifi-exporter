import os
from pathlib import Path

import pytest

import report

APP = Path(__file__).resolve().parent.parent / "container"
RESULTS = []  # fixture tests
OTHERS = []  # every other test


@pytest.fixture
def app(monkeypatch):
    """The application's main module and exporter class, set up to run from the source tree."""
    monkeypatch.chdir(APP)  # the app loads its config with relative paths
    monkeypatch.syspath_prepend(str(APP))
    monkeypatch.setenv("LOKI_URL", "http://loki:3100")
    monkeypatch.delenv("GEOIP_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOIP_LICENSE_KEY", raising=False)
    import main
    from src.core import LokiExporter

    monkeypatch.setattr(LokiExporter, "pending", [])
    return main, LokiExporter


@pytest.fixture
def result():
    """The test fills this in; it ends up in the report whether the test passes or not."""
    return {"message": "", "expected": {}, "sent": []}


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    done = outcome.get_result()
    # The call phase, or a setup that failed before the test could run.
    if done.when != "call" and not (done.failed and done.when == "setup"):
        return
    if "result" not in getattr(item, "funcargs", {}):
        OTHERS.append({"name": item.name, "passed": done.passed, "error": "" if done.passed else str(call.excinfo.value)})
    else:
        name = item.callspec.params["path"].stem
        RESULTS.append({**item.funcargs["result"], "name": name, "passed": done.passed,
                        "error": "" if done.passed else str(call.excinfo.value)})


def pytest_sessionfinish(session):
    target = os.environ.get("TEST_REPORT")
    if target:
        Path(target).write_text(report.render(RESULTS, os.environ.get("TEST_COMMIT", ""), OTHERS), encoding="utf-8")
