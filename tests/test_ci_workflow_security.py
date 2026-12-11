"""Regression tests for security-sensitive GitHub Actions workflow patterns."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def test_pull_request_refs_are_never_interpolated_into_shell():
    workflow = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")

    assert "${{ github.event.pull_request.head.ref }}" not in workflow
    assert "${{ github.event.pull_request.base.ref }}" not in workflow
    assert "PR_NUMBER: ${{ github.event.pull_request.number }}" in workflow
    assert '"+refs/pull/$PR_NUMBER/head:refs/remotes/pull/$PR_NUMBER/head"' in workflow
    assert '[[ ! "$PR_NUMBER" =~ ^[0-9]+$ ]]' in workflow


def test_backup_retention_input_is_validated_before_cli_use():
    workflow = (WORKFLOWS / "backup.yml").read_text(encoding="utf-8")

    assert "KEEP_COUNT: ${{ inputs.keep || '30' }}" in workflow
    assert '[[ ! "$KEEP_COUNT" =~ ^[0-9]+$ ]]' in workflow
    assert 'python scripts/backup_db.py --dir backups --keep "$KEEP_COUNT"' in workflow
    assert "--keep ${{ github.event.inputs.keep" not in workflow


def test_container_publish_permissions_are_job_scoped_and_ref_restricted():
    workflow = (WORKFLOWS / "publish-container.yml").read_text(encoding="utf-8")

    assert "permissions:\n  contents: read\n\nconcurrency:" in workflow
    assert (
        "if: github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v')"
        in workflow
    )
    assert "      packages: write" in workflow


def test_release_write_permission_is_job_scoped():
    workflow = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")

    assert "permissions:\n  contents: read\n\njobs:" in workflow
    assert "    permissions:\n      contents: write" in workflow
    assert "persist-credentials: false" in workflow
