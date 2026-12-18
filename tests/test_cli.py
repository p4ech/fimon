import json
import sqlite3

import pytest

from fimon.cli import main


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A watched folder with two files and a config file; the working dir is tmp_path."""
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "app.conf").write_text("setting=1")
    (watched / "tool.exe").write_text("binary")
    (tmp_path / "fimon.toml").write_text(
        f'[fimon]\ndatabase = "fimon.db"\npaths = ["{watched.as_posix()}"]\n'
        'exclude = ["*.log"]\ncritical = ["*.exe"]\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FIMON_KEY", raising=False)
    return watched


def test_init_then_check_without_changes(lab, capsys):
    assert main(["init"]) == 0
    assert main(["check"]) == 0
    assert "Changes (0)" in capsys.readouterr().out


def test_check_reports_changes_with_exit_code_1(lab, capsys):
    main(["init"])
    (lab / "app.conf").write_text("setting=2")
    (lab / "tool.exe").unlink()
    (lab / "new.txt").write_text("n")
    capsys.readouterr()
    assert main(["check", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    kinds = {(c["kind"], c["path"].rsplit("/", 1)[1], c["severity"]) for c in report["changes"]}
    assert kinds == {("modified", "app.conf", "MEDIUM"), ("deleted", "tool.exe", "HIGH"),
                     ("added", "new.txt", "MEDIUM")}


def test_excluded_file_is_not_reported(lab):
    main(["init"])
    (lab / "debug.log").write_text("noise")
    assert main(["check"]) == 0


def test_init_refuses_to_overwrite_without_force(lab, capsys):
    main(["init"])
    assert main(["init"]) == 2
    assert "already exists" in capsys.readouterr().err
    assert main(["init", "--force"]) == 0


def test_check_update_accepts_changes(lab):
    main(["init"])
    (lab / "app.conf").write_text("setting=2")
    assert main(["check", "--update"]) == 1
    assert main(["check"]) == 0


def test_check_without_baseline_is_an_error(lab, capsys):
    assert main(["check"]) == 2
    assert "run 'fimon init'" in capsys.readouterr().err


def test_signed_baseline_detects_database_tampering(lab, monkeypatch, capsys):
    monkeypatch.setenv("FIMON_KEY", "lab-secret")
    main(["init"])
    # attacker modifies a file and then rewrites its hash in the database to hide it
    (lab / "app.conf").write_text("backdoor")
    con = sqlite3.connect("fimon.db")
    con.execute("UPDATE files SET sha256 = ? WHERE path LIKE '%app.conf'", ("0" * 64,))
    con.commit()
    con.close()
    capsys.readouterr()
    assert main(["check"]) == 2
    assert "signature does not match" in capsys.readouterr().err


def test_signed_baseline_needs_the_key(lab, monkeypatch, capsys):
    monkeypatch.setenv("FIMON_KEY", "lab-secret")
    main(["init"])
    monkeypatch.delenv("FIMON_KEY")
    assert main(["check"]) == 2
    assert "FIMON_KEY is not set" in capsys.readouterr().err


def test_watch_reports_each_change_once(lab, capsys):
    main(["init"])
    (lab / "app.conf").write_text("setting=2")
    capsys.readouterr()
    assert main(["watch", "--interval", "0", "--count", "3"]) == 1
    out = capsys.readouterr().out
    assert out.count("MODIFIED") == 1


def test_unknown_config_option_is_an_error(lab, capsys):
    (lab.parent / "fimon.toml").write_text('[fimon]\npaths = ["x"]\ntypo = 1\n')
    assert main(["init"]) == 2
    assert "unknown option" in capsys.readouterr().err
