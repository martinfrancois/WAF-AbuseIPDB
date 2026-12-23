# Cloudflare WAF to AbuseIPDB

## Summary

This is a Python script that queries Cloudflare's firewall event logs and reports any potentially malicious IP addresses to AbuseIPDB, a database that tracks IPs associated with malicious activities.

The script first imports several libraries: `json`, `httpx`, `time`, `os`, `hashlib`, and `datetime`.

`json` is used for encoding and decoding JSON data, which is used by the Cloudflare and AbuseIPDB APIs.

`httpx` is used to make HTTP requests to the Cloudflare and AbuseIPDB APIs.

`time` is used to get the current time and format it for use in the query payload.

`os` is used to load configuration data from environment variables.

The script reads six environment variables: `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_EMAIL`, `CLOUDFLARE_API_KEY`, `ABUSEIPDB_API_KEY`, `PEPPER` and `IGNORED_IP_ADDRESSES`.
The first four are mandatory, while `PEPPER` and `IGNORED_IP_ADDRESSES` are optional and initialized to an empty string by default.
However, it is recommended to define `PEPPER` as a long, random string that is rotated periodically for maximum security.

The script then constructs a payload containing a GraphQL query that filters Cloudflare's firewall event logs for potentially malicious events that occurred within the last 2.5 hours. The payload includes Cloudflare's `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_EMAIL`, and `CLOUDFLARE_API_KEY` for authentication. The payload is sent as JSON to the Cloudflare API.

The script defines a function `get_blocked_ip` that sends the payload to the Cloudflare API and returns the firewall events response.

The script defines a function `get_comment` that takes a dictionary containing information about a potentially malicious IP address and returns a string that describes the IP address and associated details for reporting to AbuseIPDB.

The script defines a function `hash_ip` that takes an ip address, concatenates it with the current date and hour (in 24h format) as a salt and the value assigned to the environment variable of `PEPPER`.
Then it hashes that with SHA3-256 and returns the hash in hexadecimal format as a string.
This avoids having IP addresses in plaintext in the logs, while still allowing to trace the ip addresses for debugging purposes.

The script defines a function `report_bad_ip` that takes a dictionary containing information about a potentially malicious IP address, selects AbuseIPDB categories from the Cloudflare event source, request path, query, method, and user agent, constructs a payload containing the IP address and associated details, and sends the payload to the AbuseIPDB API to report the IP address as potentially malicious. It cuts the comment to 1024 bytes to stay within AbuseIPDB's limit.

If AbuseIPDB rejects a single report, the script logs the reason, reports the remaining IP addresses and exits with status 1 at the end. It stops immediately on errors that affect every report: a rejected API key, a suspended account, the daily limit, a server error or a failed connection. The logged reason leaves out IP addresses, request data and credentials, because everyone can read the workflow logs of a public repository.

The script prints a message indicating that it has started, the current time and the earliest time it considers events from. It then calls the `get_blocked_ip` function to retrieve a list of potentially malicious IP addresses from Cloudflare's firewall event logs. If the function returns a non-empty list, the script calls the `report_bad_ip` function for each IP address in the list, excluding any IP addresses associated with a specific rule ID or ignored by `IGNORED_IP_ADDRESSES`. The script prints a message indicating the number of potentially malicious IP addresses found in the event logs.

## Development checks

Install the development dependencies and run the same checks as CI:

```bash
pip install -r requirements-dev.txt
ruff check .
coverage run -m unittest discover -v
coverage report
```

The CI workflow enforces linting and 100% line coverage. The reporting workflow is kept separate so pull requests and normal pushes can run quality checks without needing Cloudflare or AbuseIPDB secrets.

## How to use for yourself

Don't fork this repo - that's not how this is designed to be used.
Instead, select "Use this template", then "Create new repository".

# First, Enable and Configure GitHub Actions：

If you don't configure these, you'll stare at errors for eternity wondering what you are doing wrong.
After you create a new repository through "Use This Template", go into the repository settings, then go to "Secrets" and "Github Actions", then add the following as repository secrets with the following names and the corresponding values:

- `CLOUDFLARE_ZONE_ID`: Cloudflare ZONE ID
- `CLOUDFLARE_API_KEY`: Cloudflare API Key
- `CLOUDFLARE_EMAIL`: Cloudflare Email
- `ABUSEIPDB_API_KEY`: AbuseIPDB API Key
- `PEPPER`: Pepper for hashing the IP address (optional)
- `IGNORED_IP_ADDRESSES`: Comma delimited string containing ip addresses not to report (optional)

  After this, modify the name of your `report.yml` workflow to make the repository name match YOUR repository name. 

**PLEASE READ THIS:** Before you enable this for the first time and allow it to start reporting, REVIEW YOUR WAF SETTINGS. This worker will report your firewall events overall, so if you have a configuration that causes requests to generate logs for no reason, OR a specific security setting that issues Managed Challenges regardless of condition, then you'll equally start reporting random IP's for no reason. If you do this, your AbuseIPDB key will be revoked, and your account could be locked and/or terminated. 

DO NOT TURN THIS ON IN IT'S DEFAULT EXISTANCE IF YOUR WAF CONFIG IS OBNOXIOUS
YOU WILL RUIN IT FOR EVERYONE AND CAUSE GENERAL TECHNICAL MAYHEM.

## Related

[AbuseIPDB-to-Cloudflare-WAF](https://github.com/MHG-LAB/AbuseIPDB-to-Cloudflare-WAF)

## Support

[AbuseIPDB](https://www.abuseipdb.com/) : AbuseIPDB is an IP address blacklist for webmasters and sysadmins to report IP addresses engaging in abusive behavior on their networks

[Cloudflare](https://www.cloudflare.com/)

[Cloudflare Block Bad Bot Ruleset](https://github.com/XMD0718/cloudflare-block-bad-bot-ruleset)

## License

[MIT](https://github.com/MHG-LAB/Cloudflare-WAF-to-AbuseIPDB/blob/main/LICENSE)
