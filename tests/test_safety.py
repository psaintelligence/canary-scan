"""Test safety (read-only mount) checks."""

from unittest.mock import MagicMock, patch

from canary_scan.lib import safety


@patch("canary_scan.lib.safety.subprocess.run")
def test_readonly_passes(mock_run, capsys):
    mock_run.return_value = MagicMock(returncode=0, stdout="ro,relatime\n", stderr="")
    safety.check_readonly_mount("/mnt/datasource/subdir")
    mock_run.assert_called_once_with(
        ["findmnt", "-no", "OPTIONS", "-T", "/mnt/datasource/subdir"],
        capture_output=True,
        text=True,
        check=False,
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


@patch("canary_scan.lib.safety.subprocess.run")
def test_writable_warning(mock_run, capsys):
    mock_run.return_value = MagicMock(returncode=0, stdout="rw,relatime\n", stderr="")
    safety.check_readonly_mount("/mnt/datasource")
    mock_run.assert_called_once_with(
        ["findmnt", "-no", "OPTIONS", "-T", "/mnt/datasource"],
        capture_output=True,
        text=True,
        check=False,
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Writable Mount Detected" in captured.err


@patch("canary_scan.lib.safety.subprocess.run")
def test_findmnt_error_warning(mock_run, capsys):
    mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="not found\n")
    safety.check_readonly_mount("/mnt/datasource")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Could not determine mount status" in captured.err


@patch("canary_scan.lib.safety.subprocess.run", side_effect=FileNotFoundError)
def test_findmnt_missing_warning(mock_run, capsys):
    safety.check_readonly_mount("/mnt/datasource")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "'findmnt' tool not found" in captured.err
