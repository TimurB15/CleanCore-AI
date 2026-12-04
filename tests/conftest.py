import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own CleanCore data directory."""
    home = tmp_path / "cleancore_home"
    monkeypatch.setenv("CLEANCORE_HOME", str(home))
    return home


@pytest.fixture
def settings(tmp_path):
    from cleancore.core.config import Settings

    return Settings(output_dir=str(tmp_path / "out"), ai_mode="off", enable_clamav=False)
