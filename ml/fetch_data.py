"""Download the NSL-KDD files used by train.py into ml/data/."""
import time
from pathlib import Path
from urllib.request import urlopen
BASE = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
D = Path(__file__).resolve().parent / "data"; D.mkdir(exist_ok=True)
for name, rows in (("KDDTrain+.txt", 125973), ("KDDTest+.txt", 22544)):
    for attempt in range(5):                       # the host is sometimes busy for a moment
        try: text = urlopen(BASE + name, timeout=120).read(); break
        except OSError:
            if attempt == 4: raise
            time.sleep(5 * (attempt + 1))
    n = len(text.splitlines())
    assert n == rows, f"{name}: expected {rows} rows, got {n}"
    (D / name).write_bytes(text); print(name, n, "rows")
