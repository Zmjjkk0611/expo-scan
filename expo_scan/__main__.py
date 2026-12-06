"""允许 `python -m expo_scan` 运行。"""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
