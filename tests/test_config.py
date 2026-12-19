"""Configuration errors must be diagnosed before opening any listener."""

import pathlib
import subprocess
import tempfile
import unittest

from harness import BINARY, ROOT


class Config(unittest.TestCase):
    def check(self, text, valid=False):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "test.conf"
            path.write_text(text)
            result = subprocess.run([BINARY, "-t", "-c", path], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
        if not valid:
            self.assertRegex(result.stderr, rb"line [1-9][0-9]*: ", result.stderr)

    def test_numeric_overflow(self):
        for directive in (
            "client_body_timeout 999999999999999h",
            "send_timeout 999999999999999m",
            "client_max_body_size 999999999999999m",
        ):
            with self.subTest(directive=directive):
                self.check("http { server { listen 8080; %s; } }" % directive)

    def test_duplicate_options(self):
        for option in ("weight=2", "max_fails=1", "fail_timeout=1s", "backup", "down"):
            with self.subTest(option=option):
                self.check("http { upstream u { server 127.0.0.1:80 %s %s; } server { listen 8080; } }" % (option, option))
        for option in ("reuseport", "default_server"):
            with self.subTest(option=option):
                self.check("http { server { listen 8080 %s %s; } }" % (option, option))
        self.check("events {} events {} http { server { listen 8080; } }")

    def test_limits_apply_to_the_complete_configuration(self):
        servers = ["server { listen %d; }" % (8080 + i) for i in range(17)]
        self.check("http { server { listen 010.0.0.1:8080; } }")
        self.check("http { upstream u { server 127.00.0.1:80; } server { listen 8080; } }")
        self.check("http { %s }" % " ".join(servers[:-1]), valid=True)
        self.check("http { %s }" % " ".join(servers))
        # Virtual hosts sharing the same socket count as a single listener.
        self.check("http { %s }" % (servers[0] * 17), valid=True)
        self.check('http { upstream "" { server 127.0.0.1; } server { listen 8080; } }')
        self.check('http { upstream %s { server 127.0.0.1; } server { listen 8080; } }' % ("x" * 256))

    def test_proxy_owns_message_framing(self):
        for directive in (
            "proxy_set_header Content-Length 1",
            "proxy_set_header TRANSFER-ENCODING chunked",
            "proxy_set_header Upgrade x",
            "proxy_set_header Host [abc]",
            "proxy_set_header Host example.test:65536",
            "proxy_set_header Host a; proxy_set_header hOsT b",
            'proxy_set_header Host "two words"',
            "proxy_set_header Host $proxy_add_x_forwarded_for",
            "add_header Content-Length 42",
            "add_header transfer-Encoding chunked",
            "add_header Connection keep-alive",
            "add_header Trailer x",
        ):
            with self.subTest(directive=directive):
                self.check("http { server { listen 8080; location / { proxy_pass http://127.0.0.1; %s; } } }" % directive)
        self.check("http { server { listen 8080; add_header Transfer-Encoding chunked; } }")

    def test_locations_use_normalized_paths(self):
        for path in ("/x/../admin", "/a//b", "/.", "/a/./", "/..", "/a/..", "/a?b", "/a#b",
                     "/a%2fb", "/a\\\\b", "/a\\rb", "/" + "a" * 8192):
            for prefix in ("", "= "):
                with self.subTest(path=path[:32], prefix=prefix):
                    self.check('http { server { listen 8080; location %s"%s" { return 403; } } }' % (prefix, path))
        for path in ("/", "/admin/", "/a/.b/.../x", "/" + "a" * 8191):
            self.check('http { server { listen 8080; location "%s" { return 200; } } }' % path, valid=True)

    def test_unsendable_local_replies(self):
        for directive in (
            'return 200 "%s";' % ("x" * 32768),
            'add_header X-Large "%s"; return 200;' % ("x" * 32768),
            'return 204 "has a body";',
            'return 205 "has a body";',
            'return 304 "has a body";',
            'return 302 "a\\r\\nb";',
            'return 301 "";',
        ):
            with self.subTest(directive=directive[:30]):
                self.check("http { server { listen 8080; location / { %s } } }" % directive)

    def test_supported_configuration(self):
        self.check((ROOT / "conf" / "http1.conf").read_text(), valid=True)
        self.check("""
            events { worker_connections 16; }
            http {
                upstream app { server [::1]:8000 weight=255 max_fails=0 fail_timeout=24h; }
                server {
                    listen [::1]:8001 default_server reuseport;
                    client_max_body_size 0;
                    location / {
                        proxy_pass http://app;
                        proxy_set_header Host $http_host;
                        proxy_set_header Connection "";
                        proxy_set_header X-Foo "";
                        add_header Set-Cookie a;
                        add_header Set-Cookie b;
                    }
                }
            }
        """, valid=True)
