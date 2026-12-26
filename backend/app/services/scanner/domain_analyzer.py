import dns.exception
import dns.resolver


DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")


def analyze_domain(hostname: str) -> dict:
    """
    Collect DNS intelligence for a hostname.

    This function performs DNS lookups only.
    It does not make HTTP requests to the target website.
    """

    hostname = hostname.rstrip(".").lower()

    results = {
        "hostname": hostname,
        "records": {},
        "errors": {},
    }

    for record_type in DNS_RECORD_TYPES:
        try:
            answers = dns.resolver.resolve(
                hostname,
                record_type,
                lifetime=3.0,
            )

            if record_type == "MX":
                records = [
                    f"{answer.preference} {answer.exchange.to_text()}"
                    for answer in answers
                ]
            else:
                records = [answer.to_text() for answer in answers]

            results["records"][record_type] = records

        except dns.resolver.NoAnswer:
            results["records"][record_type] = []

        except dns.resolver.NXDOMAIN:
            results["records"][record_type] = []
            results["errors"][record_type] = "Domain does not exist."

        except dns.exception.DNSException:
            results["records"][record_type] = []
            results["errors"][record_type] = "DNS lookup failed."

        except OSError:
            results["records"][record_type] = []
            results["errors"][record_type] = "Network lookup failed."

    return results