"""Contract tests that exercise the real httpx request and response machinery.

The rest of the suite injects hand-rolled fakes for the `post` callable, so it
passes even against an httpx that cannot make a request. These tests drive a real
`httpx.Client` through `httpx.MockTransport`, which runs httpx's own URL building,
form-body serialisation, header handling, JSON encoding, `raise_for_status`
and `.json()` decoding without touching the network. A breaking change in any of
those surfaces fails here rather than in production.
"""

import io
import json
import unittest
from datetime import UTC, datetime
from unittest import mock
from urllib.parse import parse_qsl

import httpx

import main

CONFIG_ENV = {
    "CLOUDFLARE_ZONE_ID": "zone",
    "CLOUDFLARE_EMAIL": "user@example.com",
    "CLOUDFLARE_API_KEY": "cloudflare-key",
    "ABUSEIPDB_API_KEY": "abuse-key",
    "PEPPER": "pepper",
    "IGNORED_IP_ADDRESSES": "",
}

NOW = datetime(2026, 7, 30, 12, 15, 0, tzinfo=UTC)
RANGE_FROM = datetime(2026, 7, 30, 10, 0, 0, tzinfo=UTC)
RANGE_UNTIL = datetime(2026, 7, 30, 12, 0, 0, tzinfo=UTC)


def config():
    return main.Config.from_env(dict(CONFIG_ENV))


def event(**overrides):
    data = {
        "source": "firewallmanaged",
        "clientAsn": 64500,
        "clientASNDescription": "Example Network",
        "clientIP": "203.0.113.9",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestHTTPProtocol": "HTTP/2",
        "clientRequestPath": "/",
        "clientRequestQuery": "",
        "datetime": "2026-07-30T10:00:00Z",
        "ruleId": "rule",
        "userAgent": "Mozilla/5.0",
    }
    data.update(overrides)
    return data


def cloudflare_payload(events=()):
    return {
        "data": {"viewer": {"zones": [{"firewallEventsAdaptive": list(events)}]}}
    }


def client_post(handler):
    """A real httpx.Client.post bound to a mock transport.

    Returns the same callable shape main.py expects for its `post` parameter, so
    the production call site is exercised verbatim.
    """
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return client.post


class CloudflareHttpxContractTest(unittest.TestCase):
    def test_request_is_built_by_real_httpx(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["method"] = request.method
            seen["url"] = str(request.url)
            seen["headers"] = request.headers
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json=cloudflare_payload())

        main.get_blocked_ip(
            config(), RANGE_FROM, RANGE_UNTIL, post=client_post(handler)
        )

        # main.py passes the URL positionally with headers= and json=; if httpx
        # renames or reorders those parameters this call raises instead.
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["url"], main.CLOUDFLARE_GRAPHQL_URL)
        self.assertEqual(seen["headers"]["x-auth-key"], "cloudflare-key")
        self.assertEqual(seen["headers"]["x-auth-email"], "user@example.com")
        self.assertEqual(seen["headers"]["content-type"], "application/json")
        # Real httpx serialised the dict body to JSON bytes.
        self.assertIn("query", seen["body"])
        self.assertEqual(seen["body"]["variables"]["zoneTag"], "zone")

    def test_real_raise_for_status_is_converted_to_api_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="upstream exploded")

        with self.assertRaises(main.ApiError) as caught:
            main.get_blocked_ip(
                config(), RANGE_FROM, RANGE_UNTIL, post=client_post(handler)
            )

        # httpx.HTTPStatusError must remain a subclass of httpx.HTTPError for
        # main.py's except clause to catch it.
        self.assertIn("Failed to connect to Cloudflare API", str(caught.exception))

    def test_real_json_decoding_of_a_malformed_body_is_converted(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="{not json")

        with self.assertRaises(main.ApiError) as caught:
            main.get_blocked_ip(
                config(), RANGE_FROM, RANGE_UNTIL, post=client_post(handler)
            )

        self.assertIn("Failed to decode JSON", str(caught.exception))

    def test_transport_level_failure_is_converted(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no route to host", request=request)

        with self.assertRaises(main.ApiError) as caught:
            main.get_blocked_ip(
                config(), RANGE_FROM, RANGE_UNTIL, post=client_post(handler)
            )

        self.assertIn("Failed to connect to Cloudflare API", str(caught.exception))


class AbuseIpdbHttpxContractTest(unittest.TestCase):
    def test_report_is_sent_as_form_data_without_a_query_string(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["method"] = request.method
            seen["path"] = request.url.path
            seen["query"] = request.url.query
            seen["body"] = request.content
            seen["headers"] = request.headers
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 42}})

        target = event(userAgent="Example + café & test")
        main.report_bad_ip(
            target,
            config(),
            post=client_post(handler),
            output=io.StringIO(),
            now=NOW,
        )

        # main.py passes url= as a keyword here, unlike the Cloudflare call site.
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["headers"]["key"], "abuse-key")
        self.assertEqual(seen["headers"]["accept"], "application/json")
        self.assertEqual(seen["query"], b"")
        self.assertEqual(seen["headers"]["content-type"], "application/x-www-form-urlencoded")
        fields = parse_qsl(
            seen["body"].decode("ascii"), keep_blank_values=True, strict_parsing=True
        )
        self.assertCountEqual(fields, main.abuseipdb_params(target).items())

    def test_non_200_status_is_read_from_a_real_response(self):
        def handler(request: httpx.Request) -> httpx.Response:
            # Lowercase, as HTTP/2 sends it: main.py relies on httpx ignoring the case.
            return httpx.Response(
                429,
                headers={"retry-after": "3600"},
                json={"errors": [{"detail": "slow down"}]},
            )

        # status_code is read off a real httpx.Response, not a hand-rolled fake.
        with self.assertRaises(main.ApiError) as caught:
            main.report_bad_ip(
                event(),
                config(),
                post=client_post(handler),
                output=io.StringIO(),
                now=NOW,
            )

        self.assertIn("HTTP 429", str(caught.exception))
        self.assertNotIsInstance(caught.exception, main.ReportRejectedError)

    def test_successful_report_decodes_a_real_json_body(self):
        output = io.StringIO()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 42}})

        main.report_bad_ip(
            event(),
            config(),
            post=client_post(handler),
            output=output,
            now=NOW,
        )

        # decode_response_json ran against a real httpx.Response.
        self.assertIn("abuseConfidenceScore", output.getvalue())
        self.assertIn("42", output.getvalue())


class HttpxSymbolContractTest(unittest.TestCase):
    """Pin the httpx surface main.py depends on, so a removal fails loudly."""

    def test_exception_hierarchy(self):
        self.assertTrue(issubclass(httpx.HTTPStatusError, httpx.HTTPError))
        self.assertTrue(issubclass(httpx.RequestError, httpx.HTTPError))
        self.assertTrue(issubclass(httpx.ConnectError, httpx.RequestError))
        self.assertTrue(issubclass(httpx.TimeoutException, httpx.RequestError))

    def test_client_construction_timeout_and_post(self):
        self.assertIsInstance(main.HTTP_TIMEOUT, httpx.Timeout)
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, str(request.url)))
            return httpx.Response(200, json={"ok": True})

        with httpx.Client(
            timeout=main.HTTP_TIMEOUT,
            transport=httpx.MockTransport(handler),
        ) as client:
            self.assertEqual(client.timeout, main.HTTP_TIMEOUT)
            self.assertTrue(callable(client.post))
            response = client.post(main.CLOUDFLARE_GRAPHQL_URL, json={"query": "{}"})
            self.assertEqual(response.status_code, 200)
            self.assertFalse(client.is_closed)

        self.assertTrue(client.is_closed)
        self.assertEqual(seen, [("POST", main.CLOUDFLARE_GRAPHQL_URL)])

    def test_run_reuses_real_httpx_client_across_requests(self):
        created_clients = []
        seen_urls = []
        real_client_cls = httpx.Client

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            if str(request.url) == main.CLOUDFLARE_GRAPHQL_URL:
                return httpx.Response(
                    200,
                    json=cloudflare_payload(
                        [event(clientIP="203.0.113.9"), event(clientIP="198.51.100.11")]
                    ),
                )
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 42}})

        def make_client(*, timeout):
            client = real_client_cls(
                timeout=timeout,
                transport=httpx.MockTransport(handler),
            )
            created_clients.append(client)
            return client

        with mock.patch("main.httpx.Client", side_effect=make_client):
            reported = main.run(config(), now=NOW, output=io.StringIO())

        self.assertEqual(reported, 2)
        self.assertEqual(len(created_clients), 1)
        self.assertEqual(created_clients[0].timeout, main.HTTP_TIMEOUT)
        self.assertTrue(created_clients[0].is_closed)
        self.assertEqual(len(seen_urls), 3)
        self.assertEqual(seen_urls[0], main.CLOUDFLARE_GRAPHQL_URL)
        self.assertTrue(all(url.startswith(main.ABUSEIPDB_REPORT_URL) for url in seen_urls[1:]))


if __name__ == "__main__":
    unittest.main()
