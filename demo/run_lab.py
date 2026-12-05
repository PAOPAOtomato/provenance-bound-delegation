"""Start the Delegation Lab: an interactive, browser-based demo for presenting the project.

    python demo/run_lab.py                     # opens http://127.0.0.1:8765
    python demo/run_lab.py --model gpt-6-luna  # model for the Live agents tab
    python demo/run_lab.py --no-browser --port 9000

The Attack lab and Results tabs work offline. The Live agents tab needs OPENAI_API_KEY.
See demo/LAB.md for a presenter's walkthrough.
"""

from __future__ import annotations

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--model", default="gpt-4o-mini", help="Model for both agents in the Live agents tab.")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser window.")
    parser.add_argument("--no-log", action="store_true", help="Do not record the session to demo/output/.")
    args = parser.parse_args()

    import uvicorn

    from demo.lab.runlog import RunLog
    from demo.lab.server import create_app

    runlog = None if args.no_log else RunLog()
    app = create_app(model=args.model, runlog=runlog)
    url = f"http://{args.host}:{args.port}/"
    print(f"Delegation Lab on {url}  (live model: {args.model}; Ctrl+C to stop)", flush=True)
    if runlog:
        print(f"Recording this session to {runlog.directory}", flush=True)
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
