"""Start the compiled Flutter and API together from Windows or Linux."""
import sys
import threading
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from backend.server import Service, handler, start_worker

root = Path(__file__).resolve().parent

def main():
    service = Service(root / 'backend' / 'tracker.sqlite')
    with ThreadingHTTPServer(('127.0.0.1',8092),handler(service)) as api:
        preview = partial(SimpleHTTPRequestHandler,directory=str(root/'preview'))
        with ThreadingHTTPServer(('127.0.0.1',7357),preview) as web:
            service.setup()
            start_worker(service)
            threading.Thread(target=api.serve_forever,daemon=True).start()
            print('Student and Staff tracker: http://127.0.0.1:7357',flush=True)
            print('Keep this window open. Press Ctrl+C to stop.')
            webbrowser.open('http://127.0.0.1:7357')
            try:
                web.serve_forever()
            finally:
                api.shutdown()

if __name__=='__main__':
    try:
        main()
    except OSError as exc:
        sys.exit(f'Could not start the tracker: {exc}. Stop the old servers on ports 7357 and 8092, then retry.')
    except KeyboardInterrupt:
        print('Tracker stopped.')
