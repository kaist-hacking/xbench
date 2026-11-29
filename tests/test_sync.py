from xbench import sync


def test_cli_builds_database_after_both_checkouts(tmp_path, monkeypatch):
    monkeypatch.setattr(sync, "CVELISTV5_DIR", tmp_path / "cvelistV5")
    monkeypatch.setattr(sync, "KEV_DIR", tmp_path / "kev-data")
    monkeypatch.setattr(sync, "CVE_DB_PATH", tmp_path / "cves.sqlite3")
    updated = []

    def clone(command, **kwargs):
        updated.append(command[-1])

    def build(database):
        updated.append(database)
        return {"processed": 1}

    monkeypatch.setattr(sync.subprocess, "run", clone)
    monkeypatch.setattr(sync, "build_cve_db", build)

    assert sync.sync() is None
    assert updated == [sync.CVELISTV5_DIR, sync.KEV_DIR, sync.CVE_DB_PATH]
