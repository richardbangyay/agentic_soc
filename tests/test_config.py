import os

from aegis.config import Settings


def test_dotenv_last_line_wins_and_shell_wins(tmp_path):
    saved = {k: os.environ.pop(k, None) for k in ("AEGIS_DEMO", "AEGIS_MODEL")}
    try:
        env = tmp_path / ".env"
        env.write_text("AEGIS_DEMO=0\nAEGIS_MODEL=claude-opus-5-5\nAEGIS_DEMO=1\n")
        assert Settings.from_env(env).demo is True
        os.environ["AEGIS_DEMO"] = "0"
        assert Settings.from_env(env).demo is False
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v
