"""The servers of the lab that no real program plays: one that is silent, and some web pages."""

import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGES = {
    "docs.winkel.nl": b"<p><strong>There isn't a GitHub Pages site here.</strong></p>",
    "app.winkel.nl": b'<iframe src="//www.herokucdn.com/error-pages/no-such-app.html"></iframe>',
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # the library calls it like this
        page = PAGES.get(self.headers.get("Host", ""))
        self.send_response(404 if page else 200)
        self.end_headers()
        self.wfile.write(page or b"hello")


def listen_and_say_nothing(address: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as opened:
        opened.bind((address, 53))
        while True:
            opened.recv(4096)


if __name__ == "__main__":
    silent, web = sys.argv[1:]
    threading.Thread(target=listen_and_say_nothing, args=(silent,), daemon=True).start()
    ThreadingHTTPServer((web, 80), Handler).serve_forever()
