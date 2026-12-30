from __future__ import annotations

from pathlib import Path

from blacklisturl.config import ENV_VARS, Keys, load_keys


def test_env_overrides_everything(tmp_path: Path) -> None:
    legacy = tmp_path / "apikeys.txt"
    legacy.write_text("[API Keys]\ngooglesafebrowsing_api_key = legacy-key\n")
    cfg = tmp_path / "config.toml"
    cfg.write_text('[safebrowsing]\nkey = "toml-key"\n[urlhaus]\nkey = "u"\n')
    keys = load_keys(cfg, env={ENV_VARS["safebrowsing"]: "env-key"}, cwd=tmp_path)
    assert keys == Keys(safebrowsing="env-key", urlhaus="u")


def test_toml_beats_legacy_and_legacy_still_works(tmp_path: Path) -> None:
    (tmp_path / "apikeys.txt").write_text(
        "[API Keys]\ngooglesafebrowsing_api_key = legacy-sb\nvirustotal_api_key = legacy-vt\n"
    )
    cfg = tmp_path / "config.toml"
    cfg.write_text('[safebrowsing]\nkey = "toml-sb"\n')
    keys = load_keys(cfg, env={}, cwd=tmp_path)
    assert keys == Keys(safebrowsing="toml-sb", virustotal="legacy-vt")


def test_placeholders_are_ignored(tmp_path: Path) -> None:
    cfg = tmp_path / "config.toml"
    cfg.write_text('[safebrowsing]\nkey = "..."\n[virustotal]\nkey = "<API-Key>"\n')
    assert load_keys(cfg, env={}, cwd=tmp_path) == Keys()


def test_missing_files_are_fine(tmp_path: Path) -> None:
    assert load_keys(tmp_path / "nope.toml", env={}, cwd=tmp_path) == Keys()
    bad = tmp_path / "bad.toml"
    bad.write_text("this is not = [valid toml")
    assert load_keys(bad, env={}, cwd=tmp_path) == Keys()


def test_any_configured() -> None:
    assert not Keys().any_configured()
    assert Keys(urlhaus="k").any_configured()
    assert Keys(urlhaus="k").as_dict()["urlhaus"] == "k"
