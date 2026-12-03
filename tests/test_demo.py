from cti import demo


def test_demo_runs_end_to_end(tmp_path, capsys):
    demo.main(tmp_path)
    out = capsys.readouterr().out
    for act in range(1, 8):
        assert f"ACT {act}" in out
    assert "refused: the pipeline cannot approve its own drafts" in out
    assert "STALE" in out
    assert "fail-closed" in out
    assert "decision log hash chain intact: True" in out
    assert (tmp_path / "demo" / "snapshots" / "act4-lagebild.md").exists()
