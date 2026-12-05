"""The built-in demo is the quickest check that the gate works on a machine, so it has to keep working everywhere."""
import os
import subprocess
import sys

from mcpdefense import demo


def run_demo(home):
    return subprocess.run([sys.executable, "-m", "mcpdefense", "demo"], capture_output=True, text=True, timeout=120,
                          env={**os.environ, "MCPDEFENSE_HOME": str(home)})


def test_demo_passes_and_shows_every_light(tmp_path):
    r = run_demo(tmp_path / "home")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "checks passed: the gate works on this machine" in r.stdout
    assert all(word in r.stdout for word in ("GREEN", "YELLOW", "RED", "never saw it"))
    assert "\x1b[" not in r.stdout                                  # piped output carries no color codes


def test_demo_leaves_the_users_own_state_alone(tmp_path):
    run_demo(tmp_path / "home")
    assert not (tmp_path / "home").exists()                         # it used a temporary directory of its own


def test_demo_fails_loudly_when_the_gate_behaves_differently(monkeypatch, capsys):
    monkeypatch.setattr(demo, "STEPS", [("reads notes.txt", "read_file", {"path": "notes.txt"}, "red", True)])
    assert demo.main([]) == 1
    assert "EXPECTED RED" in capsys.readouterr().out
