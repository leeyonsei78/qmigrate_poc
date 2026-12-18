import sys
from pathlib import Path

import pytest

POC_DIR = Path(__file__).resolve().parents[1]
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))


@pytest.fixture(scope="session")
def poc_dir() -> Path:
    return POC_DIR


@pytest.fixture(scope="session")
def fixtures_dir(poc_dir: Path) -> Path:
    return poc_dir / "fixtures"


@pytest.fixture(scope="session")
def cbom(fixtures_dir: Path) -> dict:
    from src import scanner

    return scanner.scan_fixtures(fixtures_dir)


@pytest.fixture(scope="session")
def records(fixtures_dir: Path) -> list[dict]:
    from src import prioritizer

    return prioritizer.load_records_from_fixtures(fixtures_dir)
