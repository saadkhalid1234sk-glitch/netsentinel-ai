"""Download the NSL-KDD files used by train.py into ml/data/."""
from pathlib import Path
from urllib.request import urlopen
BASE = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
D = Path(__file__).resolve().parent / "data"; D.mkdir(exist_ok=True)
for name, rows in (("KDDTrain+.txt", 125973), ("KDDTest+.txt", 22544)):
    text = urlopen(BASE + name, timeout=120).read()
    n = len(text.splitlines())
    assert n == rows, f"{name}: expected {rows} rows, got {n}"
    (D / name).write_bytes(text); print(name, n, "rows")
