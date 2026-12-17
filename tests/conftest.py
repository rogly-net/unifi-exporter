import os
from pathlib import Path

import pytest

import report

RESULTS = []


@pytest.fixture
def result():
    """The test fills this in; it ends up in the report whether the test passes or not."""
    return {"message": "", "expected": {}, "sent": []}


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    done = outcome.get_result()
    # The call phase, or a setup that failed before the test could run.
    if "result" in getattr(item, "funcargs", {}) and (done.when == "call" or done.failed and done.when == "setup"):
        name = item.callspec.params["path"].stem
        RESULTS.append({**item.funcargs["result"], "name": name, "passed": done.passed,
                        "error": "" if done.passed else str(call.excinfo.value)})


def pytest_sessionfinish(session):
    target = os.environ.get("TEST_REPORT")
    if target:
        Path(target).write_text(report.render(RESULTS, os.environ.get("TEST_COMMIT", "")), encoding="utf-8")
