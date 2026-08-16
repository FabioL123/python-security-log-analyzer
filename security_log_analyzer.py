import re
import csv
from collections import Counter


LOG_FILE = "security.log"
REPORT_FILE = "security_report.csv"


def read_log_file(filename):
    """Read the security log file."""

    try:
        with open(filename, "r") as file:
            return file.readlines()

    except FileNotFoundError:
        print(f"ERROR: Could not find {filename}")
        return []


def analyze_logs(lines):
    """Analyze log entries for suspicious activity."""

    failed_logins = 0
    successful_logins = 0
    suspicious_ips = Counter()
    ip_addresses = Counter()

    for line in lines:

        # Extract IP addresses
        ip_match = re.search(r"IP=(\d+\.\d+\.\d+\.\d+)", line)

        if ip_match:
            ip = ip_match.group(1)
            ip_addresses[ip] += 1
        else:
            ip = "Unknown"

        # Detect failed login attempts
        if "FAILED_LOGIN" in line:
            failed_logins += 1
            suspicious_ips[ip] += 1

        # Detect successful login attempts
        elif "SUCCESS_LOGIN" in line:
            successful_logins += 1

    return (
        failed_logins,
        successful_logins,
        suspicious_ips,
        ip_addresses
    )


def generate_report(
    failed_logins,
    successful_logins,
    suspicious_ips,
    filename
):
    """Generate a CSV security report."""

    with open(filename, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow(["Security Log Analysis Report"])
        writer.writerow([])

        writer.writerow(["Metric", "Count"])
        writer.writerow(
            ["Failed Login Attempts", failed_logins]
        )
        writer.writerow(
            ["Successful Login Attempts", successful_logins]
        )

        writer.writerow([])
        writer.writerow(
            ["Suspicious IP Address", "Failed Attempts"]
        )

        for ip, count in suspicious_ips.most_common():
            writer.writerow([ip, count])


def display_results(
    failed_logins,
    successful_logins,
    suspicious_ips
):
    """Display analysis results."""

    print("\n" + "=" * 50)
    print("       SECURITY LOG ANALYZER")
    print("=" * 50)

    print(f"\nSuccessful logins: {successful_logins}")
    print(f"Failed logins:     {failed_logins}")

    print("\nSuspicious IP Addresses:")

    if suspicious_ips:
        for ip, count in suspicious_ips.most_common():
            status = "HIGH RISK" if count >= 5 else "MONITOR"
            print(f"{ip:<18} {count} failed attempts - {status}")
    else:
        print("No suspicious activity detected.")

    print("\nAnalysis complete.")


def main():
    """Main program."""

    print("Starting security log analysis...")

    lines = read_log_file(LOG_FILE)

    if not lines:
        return

    (
        failed_logins,
        successful_logins,
        suspicious_ips,
        ip_addresses
    ) = analyze_logs(lines)

    generate_report(
        failed_logins,
        successful_logins,
        suspicious_ips,
        REPORT_FILE
    )

    display_results(
        failed_logins,
        successful_logins,
        suspicious_ips
    )

    print(f"\nReport saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
