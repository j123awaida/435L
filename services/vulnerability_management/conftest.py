"""Make the repository's shared ``app`` package importable and load the shared fixtures."""
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
if str(REPOSITORY) not in sys.path:
    sys.path.insert(0, str(REPOSITORY))

from services.testing_support import database, make_client  # noqa: E402,F401  (pytest fixtures)
