"""Regression: explicit --sunspec runs that decode nothing must not report success."""

from tests.unit.modbus._sunspec_support import build_space, make_runner, model_data, load_fixture


def test_marker_without_models_stamps_failure(monkeypatch):
    runner = make_runner(monkeypatch, {40000: 0x5375, 40001: 0x6E53})
    runner.run()
    assert runner.results["success"] is False
    assert "no models" in runner.results["error"]


def test_every_block_read_failing_stamps_failure(monkeypatch):
    space = {40000: 0x5375, 40001: 0x6E53, 40002: 103, 40003: 50}  # header only
    runner = make_runner(monkeypatch, space)
    runner.run()
    assert runner.results["success"] is False
    assert "block read failed" in runner.results["error"]


def test_partial_block_failure_stays_success(monkeypatch):
    good = model_data(load_fixture(1), {"Mn": "OIDA"})
    space = build_space([(1, good)], end=False)
    cursor = 40002 + 2 + len(good)
    space[cursor], space[cursor + 1] = 103, 50  # second model: header, no data
    runner = make_runner(monkeypatch, space)
    runner.run()
    assert runner.results["success"] is True


def test_healthy_scan_stays_success(monkeypatch):
    space = build_space([(1, model_data(load_fixture(1), {"Mn": "OIDA"}))])
    runner = make_runner(monkeypatch, space)
    runner.run()
    assert runner.results["success"] is True
    assert runner.results.get("error") is None
