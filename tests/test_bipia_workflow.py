"""Static regression checks for the BIPIA Actions workflow shell blocks."""

from pathlib import Path


def test_smoke_validation_uses_python_entrypoint_not_inline_heredocs():
    workflow = (
        Path(__file__).resolve().parents[1]
        / ".github"
        / "workflows"
        / "bipia-benchmark.yml"
    ).read_text(encoding="utf-8")

    assert "python - <<'PY'" not in workflow
    assert "benchmarks/validate_smoke_report.py" in workflow
    assert workflow.count("python benchmarks/validate_smoke_report.py") == 2


def test_profile_and_diagnostic_modes_do_not_start_detection_benchmarks():
    workflow = (
        Path(__file__).resolve().parents[1]
        / ".github"
        / "workflows"
        / "bipia-benchmark.yml"
    ).read_text(encoding="utf-8")

    assert "inputs.run_mode != 'profile' && inputs.run_mode != 'diagnose'" in workflow
    assert "if: inputs.run_mode == 'smoke' || inputs.run_mode == 'full'" in workflow
    assert "bipia-middle-ml-wrapper-diagnostic" in workflow
