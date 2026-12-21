"""Put the deployable scripts, and the sample, on the import path."""
import sys
from pathlib import Path

sys.dont_write_bytecode = True   # keep __pycache__ out of dist/

SCRIPTS = Path(__file__).resolve().parents[1] / "dist" / ".github" / "recheck"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).parent))
