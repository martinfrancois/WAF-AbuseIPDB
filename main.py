import contextlib
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TextIO

import httpx

CLOUDFLARE_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql/"
ABUSEIPDB_REPORT_URL = "https://api.abuseipdb.com/api/v2/report"
HTTP_TIMEOUT = httpx.Timeout(30.0)
REPORT_LOOKBACK = timedelta(hours=2, minutes=30)
# AbuseIPDB accepts at most 1024 and does not say whether it counts characters or bytes.
# Counting bytes satisfies both.
MAX_COMMENT_BYTES = 1024

IPV4_PATTERN = r"(?:\d{1,3}\.){3}\d{1,3}"
# Also matches clock times such as 10:00:00, so every match needs a check.
IPV6_CANDIDATE_PATTERN = rf"[0-9a-f]*:[0-9a-f:]*:(?:{IPV4_PATTERN}|[0-9a-f]*)"

PRIVATE_EVENT_FIELDS = (
    "clientASNDescription",
    "clientIP",
    "clientRequestHTTPHost",
    "clientRequestPath",
    "clientRequestQuery",
    "rayName",
    "userAgent",
)

CLOUDFLARE_QUERY = """
query ListFirewallEvents(
    $zoneTag: String!
    $filter: FirewallEventsAdaptiveFilter_InputObject!
) {
    viewer {
        zones(filter: { zoneTag: $zoneTag }) {
            firewallEventsAdaptive(
                filter: $filter
                limit: 2500
                orderBy: [datetime_DESC]
            ) {
                action
                clientASNDescription
                clientAsn
                clientCountryName
                clientIP
                clientRequestHTTPHost
                clientRequestHTTPMethodName
                clientRequestHTTPProtocol
                clientRequestPath
                clientRequestQuery
                datetime
                rayName
                ruleId
                source
                userAgent
            }
        }
    }
}"""

EXCLUDED_ACTIONS = (
    "allow",
    "skip",
    "challenge_solved",
    "challenge_failed",
    "challenge_bypassed",
    "jschallenge_solved",
    "jschallenge_failed",
    "jschallenge_bypassed",
    "managed_challenge_skipped",
    "managed_challenge_non_interactive_solved",
    "managed_challenge_interactive_solved",
    "managed_challenge_bypassed",
)

EXCEPTED_RULE_IDS = ("fa01280809254f82978e827892db4e46",)

ABUSEIPDB_CATEGORY = {
    "DDOS_ATTACK": "4",
    "HACKING": "15",
    "SQL_INJECTION": "16",
    "BRUTE_FORCE": "18",
    "BAD_WEB_BOT": "19",
    "WEB_APP_ATTACK": "21",
}

SQL_INJECTION_PATTERNS = (
    r"\bunion\s+(?:all\s+)?select\b",
    r"\binformation_schema\b",
    r"\bsleep\s*\(",
    r"\bbenchmark\s*\(",
    r"(?:'|%27|\")\s*(?:or|and)\s+(?:'?\w+'?\s*=\s*'?\w+'?|[0-9]+\s*=\s*[0-9]+)",
)

WEB_APP_PROBE_MARKERS = (
    ".env",
    "/.git/",
    "wp-config",
    "wp-login.php",
    "xmlrpc.php",
    "wp-json",
    "wp-admin",
    "wp-content",
    "/wp/",
    "/wordpress/",
    "/cms/",
    "/blog/",
    "/site/",
    "rest_route=/",
    "phpmyadmin",
    "/admin",
    "/administrator",
    "/control",
    "/settings",
    "/server/",
    "/config",
    "/backup",
    "/debug",
    "/vendor/phpunit",
    "etc/passwd",
    "../",
    "%2e%2e%2f",
)

LOGIN_PATH_MARKERS = (
    "login",
    "signin",
    "sign-in",
    "auth",
    "session",
    "wp-login.php",
    "xmlrpc.php",
)

BOT_USER_AGENT_MARKERS = (
    "scrapy",
    "curl",
    "wget",
    "python-requests",
    "python-httpx",
    "go-http-client",
    "masscan",
    "nikto",
    "sqlmap",
)

KNOWN_CRAWLER_USER_AGENT_MARKERS = (
    "bingbot",
    "googlebot",
    "gptbot",
    "chatgpt-user",
    "xai-searchbot",
)


class ConfigError(ValueError):
    pass


class ApiError(RuntimeError):
    pass


class ReportRejectedError(ApiError):
    """AbuseIPDB refused one report. Reports for other addresses can still succeed."""


@dataclass(frozen=True)
class Config:
    cloudflare_zone_id: str
    cloudflare_email: str
    cloudflare_api_key: str
    abuseipdb_api_key: str
    pepper: str = ""
    ignored_ip_addresses: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> Config:
        values = os.environ if environ is None else environ
        required = {
            "CLOUDFLARE_ZONE_ID": values.get("CLOUDFLARE_ZONE_ID"),
            "CLOUDFLARE_EMAIL": values.get("CLOUDFLARE_EMAIL"),
            "CLOUDFLARE_API_KEY": values.get("CLOUDFLARE_API_KEY"),
            "ABUSEIPDB_API_KEY": values.get("ABUSEIPDB_API_KEY"),
        }
        missing = [name for name, value in required.items() if not value]
        if missing:
            raise ConfigError(
                f"Missing essential environment variables: {', '.join(missing)}"
            )

        return cls(
            cloudflare_zone_id=required["CLOUDFLARE_ZONE_ID"] or "",
            cloudflare_email=required["CLOUDFLARE_EMAIL"] or "",
            cloudflare_api_key=required["CLOUDFLARE_API_KEY"] or "",
            abuseipdb_api_key=required["ABUSEIPDB_API_KEY"] or "",
            pepper=values.get("PEPPER", ""),
            ignored_ip_addresses=tuple(
                array_from_string(values.get("IGNORED_IP_ADDRESSES", ""))
            ),
        )


def array_from_string(input_string: str) -> list[str]:
    return [value.strip() for value in input_string.split(",") if value.strip()]


def utc_time_window(now: datetime | None = None) -> tuple[datetime, datetime]:
    until = now or datetime.now(UTC)
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    return until - REPORT_LOOKBACK, until


def cloudflare_datetime(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_cloudflare_payload(
    config: Config, range_from: datetime, range_until: datetime
) -> dict[str, Any]:
    return {
        "query": CLOUDFLARE_QUERY,
        "variables": {
            "zoneTag": config.cloudflare_zone_id,
            "filter": {
                "datetime_geq": cloudflare_datetime(range_from),
                "datetime_leq": cloudflare_datetime(range_until),
                "AND": [{"action_neq": action} for action in EXCLUDED_ACTIONS],
            },
        },
    }


def cloudflare_headers(config: Config) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "X-Auth-Key": config.cloudflare_api_key,
        "X-Auth-Email": config.cloudflare_email,
    }


def validate_cloudflare_response(response_json: Any) -> dict[str, Any]:
    if not response_json:
        raise ApiError("Empty response received from Cloudflare API.")
    if not isinstance(response_json, dict):
        raise ApiError("Cloudflare API returned a non-object JSON response.")
    if response_json.get("errors"):
        raise ApiError(
            "Cloudflare API returned errors: "
            + json.dumps(response_json["errors"], indent=4)
        )
    if "data" not in response_json:
        raise ApiError(
            "'data' key not found in Cloudflare API response: "
            + json.dumps(response_json, indent=4)
        )
    return response_json


@contextlib.contextmanager
def _http_post(
    post: Callable[..., httpx.Response] | None,
) -> Iterator[Callable[..., httpx.Response]]:
    if post is not None:
        yield post
        return
    with httpx.Client(timeout=HTTP_TIMEOUT) as client:
        yield client.post


def get_blocked_ip(
    config: Config,
    range_from: datetime,
    range_until: datetime,
    post: Callable[..., httpx.Response] | None = None,
) -> dict[str, Any]:
    try:
        with _http_post(post) as send_post:
            response = send_post(
                CLOUDFLARE_GRAPHQL_URL,
                headers=cloudflare_headers(config),
                json=build_cloudflare_payload(config, range_from, range_until),
            )
        response.raise_for_status()
        return validate_cloudflare_response(response.json())
    except httpx.HTTPError as exc:
        raise ApiError(f"Failed to connect to Cloudflare API: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ApiError("Failed to decode JSON response from Cloudflare API.") from exc


def extract_firewall_events(response_json: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        events = response_json["data"]["viewer"]["zones"][0]["firewallEventsAdaptive"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ApiError(f"Missing expected key in Cloudflare API response: {exc}") from exc
    if not isinstance(events, list):
        raise ApiError("Cloudflare firewall events response is not a list.")
    return events


def get_service_label(source: str | None) -> str:
    if not source:
        return "Unknown service"

    mapping = {
        "firewallmanaged": "Managed rules",
        "firewallcustom": "Custom rules",
        "firewallrules": "Custom rules",
        "bic": "Browser Integrity Check",
        "ratelimit": "Rate limiting",
        "waf": "WAF (legacy managed rules)",
        "botmanagement": "Bot Management",
        "botfight": "Bot Fight Mode",
        "apishield": "API Shield",
        "apishieldschemavalidation": "API Shield schema validation",
        "apishieldtokenvalidation": "API Shield token validation",
        "apishieldsequencemitigation": "API Shield sequence mitigation",
        "l7ddos": "HTTP DDoS protection",
        "validation": "HTTP request validation",
        "uablock": "User Agent Blocking",
        "securitylevel": "Security Level",
        "zonelockdown": "Zone Lockdown",
        "asn": "IP Access rules (ASN)",
        "country": "IP Access rules (Country)",
        "ip": "IP Access rules (IP)",
        "iprange": "IP Access rules (IP range)",
        "hot": "HOT",
    }
    return mapping.get(source.strip().lower(), source.strip().replace("_", " ").title())


def get_comment(event: dict[str, Any]) -> str:
    service = get_service_label(event.get("source"))
    source_code = (event.get("source") or "").lower()
    robots_hint = (
        "; requester ignored robots.txt"
        if source_code in ("firewallcustom", "firewallrules")
        else ""
    )
    return (
        f"Unauthorized {event.get('clientRequestHTTPProtocol', '')} "
        f"{event.get('clientRequestHTTPMethodName', '')} "
        f"{event.get('clientRequestPath', '')} blocked by {service}{robots_hint}: "
        f"(ASN: {event.get('clientAsn', '')}) "
        f"(Network: {event.get('clientASNDescription', '')}) "
        f"(Method: {event.get('clientRequestHTTPMethodName', '')}) "
        f"(Path: {event.get('clientRequestPath', '')}) "
        f"(Query: {event.get('clientRequestQuery', '')}) "
        f"(User Agent: {event.get('userAgent', '')})"
    )


def _event_text(event: dict[str, Any]) -> str:
    return " ".join(
        str(event.get(field) or "")
        for field in ("clientRequestPath", "clientRequestQuery", "userAgent")
    ).lower()


def _matches_any_regex(patterns: tuple[str, ...], text: str) -> bool:
    return any(re.search(pattern, text) for pattern in patterns)


def _contains_any(markers: tuple[str, ...], text: str) -> bool:
    return any(marker in text for marker in markers)


def _is_known_crawler(user_agent: str) -> bool:
    return _contains_any(KNOWN_CRAWLER_USER_AGENT_MARKERS, user_agent)


def get_categories(event: dict[str, Any]) -> str:
    source = (event.get("source") or "").strip().lower()
    method = (event.get("clientRequestHTTPMethodName") or "").strip().upper()
    path = (event.get("clientRequestPath") or "").lower()
    user_agent = (event.get("userAgent") or "").lower()
    text = _event_text(event)

    categories = set()

    if source == "l7ddos":
        categories.add(ABUSEIPDB_CATEGORY["DDOS_ATTACK"])

    if source in {"botmanagement", "botfight", "bic", "uablock"} or (
        not _is_known_crawler(user_agent)
        and _contains_any(BOT_USER_AGENT_MARKERS, user_agent)
    ):
        categories.add(ABUSEIPDB_CATEGORY["BAD_WEB_BOT"])

    if source in {
        "apishield",
        "apishieldschemavalidation",
        "apishieldtokenvalidation",
        "apishieldsequencemitigation",
        "firewallmanaged",
        "validation",
        "waf",
    }:
        categories.add(ABUSEIPDB_CATEGORY["WEB_APP_ATTACK"])

    if _matches_any_regex(SQL_INJECTION_PATTERNS, text):
        categories.add(ABUSEIPDB_CATEGORY["SQL_INJECTION"])
        categories.add(ABUSEIPDB_CATEGORY["WEB_APP_ATTACK"])

    if _contains_any(WEB_APP_PROBE_MARKERS, text):
        categories.add(ABUSEIPDB_CATEGORY["WEB_APP_ATTACK"])

    if method == "POST" and _contains_any(LOGIN_PATH_MARKERS, path):
        categories.add(ABUSEIPDB_CATEGORY["BRUTE_FORCE"])
        categories.add(ABUSEIPDB_CATEGORY["WEB_APP_ATTACK"])

    if not categories:
        categories.add(ABUSEIPDB_CATEGORY["HACKING"])

    return ",".join(sorted(categories, key=int))


def hash_ip(ip: str, pepper: str = "", now: datetime | None = None) -> str:
    timestamp = now or datetime.now(UTC)
    salt = timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H")
    return hashlib.sha3_256(f"{ip}{salt}{pepper}".encode()).hexdigest()


def abuseipdb_headers(config: Config) -> dict[str, str]:
    return {"Accept": "application/json", "Key": config.abuseipdb_api_key}


def limit_comment(comment: str) -> str:
    """Return valid UTF-8 text within the length AbuseIPDB accepts."""
    return comment.encode("utf-8", "replace")[:MAX_COMMENT_BYTES].decode("utf-8", "ignore")


def abuseipdb_params(event: dict[str, Any]) -> dict[str, str]:
    return {
        "ip": event["clientIP"],
        "categories": get_categories(event),
        "comment": limit_comment(get_comment(event)),
        "timestamp": event["datetime"],
    }


def decode_response_json(response: httpx.Response, service: str) -> dict[str, Any]:
    try:
        decoded = response.json()
    except json.JSONDecodeError as exc:
        raise ApiError(f"Failed to decode JSON response from {service}.") from exc
    if not isinstance(decoded, dict):
        raise ApiError(f"{service} returned a non-object JSON response.")
    return decoded


def is_single_report_rejection(response: httpx.Response) -> bool:
    # AbuseIPDB also answers 429 when the same address was reported in the last 15 minutes.
    # Only the 429 for the daily limit, which stops every report, carries Retry-After.
    return response.status_code == 422 or (
        response.status_code == 429 and "Retry-After" not in response.headers
    )


def _redact_ipv6(candidate: re.Match[str]) -> str:
    # The rest of an address that contained a private value.
    if candidate.string.endswith("[redacted]", 0, candidate.start()) or (
        candidate.string.startswith("[redacted]", candidate.end())
    ):
        return "[redacted]"
    groups = candidate[0].split(":")
    # A label or punctuation can touch the address, as in "value:2001:db8::1:", so check every
    # run of up to 8 groups.
    for start in range(len(groups)):
        for end in range(start + 3, start + 9):
            with contextlib.suppress(ValueError):
                ipaddress.IPv6Address(":".join(groups[start:end]))
                return "[redacted]"
    return candidate[0]


def redact(text: str, event: dict[str, Any], config: Config) -> str:
    """Remove addresses, request data and credentials, because the run log is public."""
    private_values = {
        *(str(event.get(field) or "") for field in PRIVATE_EVENT_FIELDS),
        limit_comment(get_comment(event)),
        config.cloudflare_zone_id,
        config.cloudflare_email,
        config.cloudflare_api_key,
        config.abuseipdb_api_key,
        config.pepper,
        *config.ignored_ip_addresses,
    }
    # Longest first, so a value inside a longer one cannot leave the rest behind. A single
    # character such as the path "/" identifies nothing.
    for value in sorted(private_values, key=len, reverse=True):
        if len(value) > 1:
            text = re.sub(re.escape(value), "[redacted]", text, flags=re.IGNORECASE)
    # Any other IPv4 or IPv6 address. IPv6 first, because it can end in an IPv4 address.
    text = re.sub(IPV6_CANDIDATE_PATTERN, _redact_ipv6, text, flags=re.IGNORECASE)
    return re.sub(IPV4_PATTERN, "[redacted]", text)


def describe_errors(
    decoded: dict[str, Any], event: dict[str, Any], config: Config
) -> list[dict[str, Any]]:
    """Keep the documented error fields except source.value, which repeats what was sent."""
    errors = decoded.get("errors")
    described = []
    for error in errors if isinstance(errors, list) else []:
        if not isinstance(error, dict):
            continue
        source = error.get("source")
        parameter = source.get("parameter") if isinstance(source, dict) else None
        described.append(
            {
                "detail": redact(str(error.get("detail")), event, config),
                "parameter": redact(str(parameter), event, config),
                "status": redact(str(error.get("status")), event, config),
            }
        )
    return described


def report_bad_ip(
    event: dict[str, Any],
    config: Config,
    post: Callable[..., httpx.Response] | None = None,
    output: TextIO = sys.stdout,
    now: datetime | None = None,
) -> dict[str, Any]:
    try:
        with _http_post(post) as send_post:
            response = send_post(
                url=ABUSEIPDB_REPORT_URL,
                headers=abuseipdb_headers(config),
                data=abuseipdb_params(event),
            )
    except httpx.RequestError as exc:
        detail = redact(str(exc), event, config)
        raise ApiError(f"Failed to connect to AbuseIPDB API: {detail}") from None

    hashed_ip = hash_ip(event["clientIP"], config.pepper, now)
    if response.status_code == 200:
        decoded = decode_response_json(response, "AbuseIPDB")
        response_data = decoded.get("data", {})
        print(f"reported: {hashed_ip}", file=output)
        print(f"categories: {get_categories(event)}", file=output)
        print(
            json.dumps(
                {
                    "abuseConfidenceScore": response_data.get(
                        "abuseConfidenceScore", "N/A"
                    ),
                    "ipAddress": hashed_ip,
                },
                indent=4,
            ),
            file=output,
        )
        return response_data

    error_type = ReportRejectedError if is_single_report_rejection(response) else ApiError
    print(f"not reported: {hashed_ip}", file=output)
    print(f"error: {response.status_code}", file=output)
    try:
        decoded = decode_response_json(response, "AbuseIPDB")
    except ApiError as exc:
        print(f"error: {exc}", file=output)
        raise error_type(str(exc)) from exc
    print(json.dumps(describe_errors(decoded, event, config), indent=4), file=output)
    raise error_type(f"AbuseIPDB report failed with HTTP {response.status_code}.")


def should_report_event(
    event: dict[str, Any], attempted_ips: set[str], config: Config
) -> bool:
    client_ip = event.get("clientIP")
    return (
        bool(client_ip)
        and event.get("ruleId") not in EXCEPTED_RULE_IDS
        and client_ip not in attempted_ips
        and client_ip not in config.ignored_ip_addresses
    )


def process_events(
    events: list[dict[str, Any]],
    config: Config,
    post: Callable[..., httpx.Response] | None = None,
    output: TextIO = sys.stdout,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Return how many addresses were reported and how many AbuseIPDB rejected."""
    # A rejected address gets no second attempt with another of its events. A scan can cause
    # thousands of events, and trying each one could use up the daily limit.
    attempted_ips: set[str] = set()
    rejected_count = 0
    with _http_post(post) as send_post:
        for event in events:
            if should_report_event(event, attempted_ips, config):
                attempted_ips.add(event["clientIP"])
                try:
                    report_bad_ip(
                        event, config, post=send_post, output=output, now=now
                    )
                except ReportRejectedError:
                    rejected_count += 1
    return len(attempted_ips) - rejected_count, rejected_count


def run(
    config: Config,
    now: datetime | None = None,
    post: Callable[..., httpx.Response] | None = None,
    output: TextIO = sys.stdout,
) -> int:
    range_from, range_until = utc_time_window(now)
    print("==================== Start ====================", file=output)
    print(f"Events from:  {cloudflare_datetime(range_from)}", file=output)
    print(f"Events until: {cloudflare_datetime(range_until)}", file=output)

    with _http_post(post) as send_post:
        response_json = get_blocked_ip(
            config, range_from, range_until, post=send_post
        )
        events = extract_firewall_events(response_json)
        print(f"Number of firewall events fetched: {len(events)}", file=output)
        reported_count, rejected_count = process_events(
            events, config, post=send_post, output=output, now=now
        )
    print(f"Number of IPs reported to AbuseIPDB: {reported_count}", file=output)
    print(f"Number of IPs rejected by AbuseIPDB: {rejected_count}", file=output)
    print("==================== End ====================", file=output)
    if rejected_count:
        raise ApiError(f"AbuseIPDB rejected the reports for {rejected_count} IPs.")
    return reported_count


def main(environ: dict[str, str] | None = None) -> int:
    try:
        run(Config.from_env(environ))
        return 0
    except (ConfigError, ApiError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
