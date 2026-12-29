
#!/usr/bin/env python3

import os
import json
import html
import socket
import ipaddress
import requests
import dns.resolver

from datetime import datetime
from getpass import getpass

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table as PDFTable, TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet


# =========================================================
# CONFIGURATION
# =========================================================

console = Console()

VERSION = "5"
CREATOR = "SHIVANI SINGH"

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "").strip()
LAST_ANALYSIS = {}


# =========================================================
# MATRIX BANNER
# =========================================================

def banner():
    console.clear()

    matrix_art = r"""
███╗   ███╗ █████╗ ████████╗██████╗ ██╗██╗  ██╗
████╗ ████║██╔══██╗╚══██╔══╝██╔══██╗██║╚██╗██╔╝
██╔████╔██║███████║   ██║   ██████╔╝██║ ╚███╔╝
██║╚██╔╝██║██╔══██╗   ██║   ██╔══██╗██║ ██╔██╗
██║ ╚═╝ ██║██║  ██║   ██║   ██║  ██║██║██╔╝ ██╗
╚═╝     ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝
"""

    console.print(
        Panel(
            f"[bold bright_green]{matrix_art}[/bold bright_green]\n"
            "[bold bright_cyan]M A T R I X - I P[/bold bright_cyan]\n"
            "[bold white]ADVANCED IP INTELLIGENCE TOOL[/bold white]\n"
            "[bright_green]SHODAN | GEOLOCATION | DNS | CVE ANALYSIS[/bright_green]\n\n"
            f"[yellow]VERSION {VERSION}[/yellow]\n"
            f"[bold bright_white]CREATED BY {CREATOR}[/bold bright_white]",
            border_style="bright_green",
            box=box.DOUBLE,
            expand=False
        )
    )


# =========================================================
# COMMON FUNCTIONS
# =========================================================

def pause():
    input("\nPress Enter to continue...")


def request_json(url, params=None, timeout=20):
    response = requests.get(
        url,
        params=params,
        timeout=timeout,
        headers={"User-Agent": f"MATRIX-IP/{VERSION}"}
    )
    response.raise_for_status()
    return response.json()


def validate_ip(ip):
    try:
        address = ipaddress.ip_address(ip.strip())

        if not address.is_global:
            return None, "Only public, globally routable IP addresses are supported."

        return str(address), None

    except ValueError:
        return None, "Invalid IP address format."


def enter_ip():
    ip = input("\n[?] Enter Target IP: ").strip()
    valid_ip, error = validate_ip(ip)

    if error:
        console.print(f"\n[bold red][!] {error}[/bold red]")
        return None

    return valid_ip


def display_dict(data):
    table = Table(box=box.ROUNDED, border_style="green")
    table.add_column("Field", style="bright_cyan")
    table.add_column("Information", style="white")

    for key, value in data.items():
        if isinstance(value, (list, dict)):
            value = json.dumps(value, ensure_ascii=False)

        table.add_row(str(key), str(value))

    console.print(table)


# =========================================================
# GEOLOCATION
# =========================================================

def get_geolocation(ip):
    try:
        data = request_json(f"https://ipwho.is/{ip}")

        if not data.get("success", False):
            return {
                "status": "Unavailable",
                "reason": data.get("message", "Geolocation unavailable")
            }

        connection = data.get("connection") or {}
        timezone = data.get("timezone") or {}

        return {
            "status": "Available",
            "country": data.get("country") or "Not Available",
            "country_code": data.get("country_code") or "Not Available",
            "region": data.get("region") or "Not Available",
            "city": data.get("city") or "Not Available",
            "latitude": data.get("latitude", "Not Available"),
            "longitude": data.get("longitude", "Not Available"),
            "timezone": timezone.get("id", "Not Available"),
            "isp": connection.get("isp") or "Not Available",
            "organization": connection.get("org") or "Not Available",
            "asn": connection.get("asn") or "Not Available"
        }

    except requests.exceptions.Timeout:
        return {"status": "Failed", "reason": "Geolocation request timed out."}

    except requests.exceptions.RequestException as error:
        return {"status": "Failed", "reason": str(error)}

    except Exception as error:
        return {"status": "Failed", "reason": str(error)}


# =========================================================
# DNS LOOKUP
# =========================================================

def dns_lookup(ip):
    result = {
        "reverse_dns": [],
        "A_records": [],
        "AAAA_records": []
    }

    try:
        reverse_name = ipaddress.ip_address(ip).reverse_pointer

        try:
            answers = dns.resolver.resolve(reverse_name, "PTR", lifetime=5)
            result["reverse_dns"] = [
                str(answer).rstrip(".") for answer in answers
            ]
        except Exception:
            pass

        for hostname in result["reverse_dns"]:
            for record_type in ("A", "AAAA"):
                try:
                    answers = dns.resolver.resolve(
                        hostname, record_type, lifetime=5
                    )
                    result[record_type + "_records"].extend(
                        str(answer) for answer in answers
                    )
                except Exception:
                    pass

    except Exception as error:
        result["error"] = str(error)

    return result


# =========================================================
# SHODAN INTERNETDB
# =========================================================

def shodan_internetdb(ip):
    try:
        data = request_json(
            f"https://internetdb.shodan.io/{ip}"
        )

        return {
            "status": "Connected",
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "domains": data.get("domains", []),
            "vulns": data.get("vulns", []),
            "tags": data.get("tags", [])
        }

    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "Unknown"
        return {
            "status": "Failed",
            "reason": f"Shodan HTTP Error: {status}"
        }

    except requests.exceptions.Timeout:
        return {"status": "Timeout", "reason": "Shodan request timed out."}

    except requests.exceptions.ConnectionError:
        return {
            "status": "Disconnected",
            "reason": "Check internet connection or DNS."
        }

    except Exception as error:
        return {"status": "Failed", "reason": str(error)}


# =========================================================
# SERVICE IDENTIFICATION
# =========================================================

def identify_service(port):
    services = {
        20: "FTP Data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        8080: "HTTP Proxy",
        8443: "HTTPS Alternative"
    }

    return services.get(port, "Unknown Service")


# =========================================================
# SHODAN API KEY CONFIGURATION
# =========================================================

def verify_shodan_key(key):
    try:
        data = request_json(
            "https://api.shodan.io/api-info",
            params={"key": key},
            timeout=20
        )

        return True, data

    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "Unknown"

        if status in (401, 403):
            return False, "Invalid API key or API access is not permitted."

        return False, f"Shodan API HTTP Error: {status}"

    except requests.exceptions.Timeout:
        return False, "Shodan API verification timed out."

    except requests.exceptions.ConnectionError:
        return False, "Internet or DNS connection error."

    except Exception as error:
        return False, str(error)


def configure_api():
    global SHODAN_API_KEY

    console.print(
        "\n[bold bright_green]MATRIX-IP | SHODAN API CONFIGURATION[/bold bright_green]"
    )

    key = getpass("\n[?] Enter Shodan API Key (hidden): ").strip()

    if not key:
        console.print("[yellow][!] No API key entered.[/yellow]")
        return

    console.print("\n[+] Verifying API key...")

    valid, result = verify_shodan_key(key)

    if not valid:
        console.print(f"[bold red][!] {result}[/bold red]")
        return

    SHODAN_API_KEY = key

    console.print("[bold green][+] Shodan API key verified successfully.[/bold green]")

    if isinstance(result, dict):
        account_info = {
            "Plan": result.get("plan", "Not Available"),
            "Query Credits": result.get("query_credits", "Not Available"),
            "Scan Credits": result.get("scan_credits", "Not Available"),
            "Unlocked": result.get("unlocked", "Not Available")
        }
        display_dict(account_info)


# =========================================================
# SHODAN FULL API LOOKUP - OPTION 5
# =========================================================

def shodan_full_lookup():
    global SHODAN_API_KEY

    console.print(
        "\n[bold bright_green]MATRIX-IP | SHODAN FULL API LOOKUP[/bold bright_green]"
    )

    # Ask for API key if not configured
    if not SHODAN_API_KEY:
        key = getpass("\n[?] Enter Shodan API Key (hidden): ").strip()

        if not key:
            console.print("[bold red][!] API key is required.[/bold red]")
            return

        console.print("\n[+] Verifying Shodan API key...")

        valid, result = verify_shodan_key(key)

        if not valid:
            console.print(f"[bold red][!] {result}[/bold red]")
            return

        SHODAN_API_KEY = key
        console.print("[bold green][+] API key verified successfully.[/bold green]")

    # Ask for API key again if user wants to replace it
    replace_key = input("\n[?] Use another API key? (y/N): ").strip().lower()

    if replace_key == "y":
        key = getpass("[?] Enter New Shodan API Key (hidden): ").strip()

        if not key:
            console.print("[red][!] Empty API key.[/red]")
            return

        valid, result = verify_shodan_key(key)

        if not valid:
            console.print(f"[bold red][!] {result}[/bold red]")
            return

        SHODAN_API_KEY = key
        console.print("[green][+] New API key verified.[/green]")

    ip = enter_ip()

    if not ip:
        return

    console.print("\n[bright_green][+] Connecting to Shodan Full API...[/bright_green]")

    try:
        data = request_json(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": SHODAN_API_KEY},
            timeout=30
        )

        information = {
            "Target IP": data.get("ip_str", ip),
            "Organization": data.get("org") or "Not Available",
            "ISP": data.get("isp") or "Not Available",
            "ASN": data.get("asn") or "Not Available",
            "Country": data.get("country_name") or "Not Available",
            "Country Code": data.get("country_code") or "Not Available",
            "City": data.get("city") or "Not Available",
            "Region": data.get("region_code") or "Not Available",
            "Latitude": data.get("latitude", "Not Available"),
            "Longitude": data.get("longitude", "Not Available"),
            "Hostnames": ", ".join(data.get("hostnames", [])) or "Not Available",
            "Domains": ", ".join(data.get("domains", [])) or "Not Available",
            "Open Ports": ", ".join(map(str, data.get("ports", []))) or "Not Available",
            "Last Update": data.get("last_update") or "Not Available",
            "Tags": ", ".join(data.get("tags", [])) or "Not Available"
        }

        console.print(
            "\n[bold bright_green]SHODAN HOST INFORMATION[/bold bright_green]"
        )
        display_dict(information)

        services = data.get("data", [])

        if services:
            console.print(
                "\n[bold bright_cyan]PORT / SERVICE DETAILS[/bold bright_cyan]"
            )

            table = Table(box=box.ROUNDED, border_style="green")
            table.add_column("Port", style="bright_green")
            table.add_column("Transport", style="cyan")
            table.add_column("Product", style="white")
            table.add_column("Version", style="yellow")

            for item in services:
                shodan_info = item.get("_shodan") or {}

                table.add_row(
                    str(item.get("port", "Unknown")),
                    str(item.get("transport", "Unknown")),
                    str(
                        item.get("product")
                        or shodan_info.get("module")
                        or "Unknown"
                    ),
                    str(item.get("version") or "Not Available")
                )

            console.print(table)

        else:
            console.print(
                "[yellow][!] No service banners were returned by Shodan.[/yellow]"
            )

        console.print(
            "\n[bold green][+] Shodan Full API lookup completed.[/bold green]"
        )

    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "Unknown"

        messages = {
            401: "Invalid API key or authentication failed.",
            403: "API access forbidden. Check your Shodan plan and permissions.",
            404: "No Shodan host information found for this IP.",
            429: "Shodan API rate limit exceeded."
        }

        console.print(
            f"\n[bold red][!] Shodan HTTP Error: {status}[/bold red]"
        )
        console.print(
            f"[yellow]Reason: {messages.get(status, str(error))}[/yellow]"
        )

    except requests.exceptions.Timeout:
        console.print("[bold red][!] Shodan API request timed out.[/bold red]")

    except requests.exceptions.ConnectionError:
        console.print("[bold red][!] Internet or DNS connection error.[/bold red]")

    except Exception as error:
        console.print(f"[bold red][!] Unexpected Error: {error}[/bold red]")


# =========================================================
# ADVANCED ANALYSIS - OPTION 6
# =========================================================

def advanced_analysis():
    global LAST_ANALYSIS

    ip = enter_ip()

    if not ip:
        return

    console.print("\n[bold bright_green][+] Starting Advanced Analysis...[/bold bright_green]")

    geo = get_geolocation(ip)
    shodan = shodan_internetdb(ip)

    ports = shodan.get("ports", [])
    hostnames = shodan.get("hostnames", [])
    cves = shodan.get("vulns", [])

    organization = geo.get("organization", "Not Available")
    isp = geo.get("isp", "Not Available")
    country = geo.get("country", "Not Available")

    shodan_status = shodan.get("status", "Unknown")

    if shodan_status == "Connected":
        analysis_status = "Successful"
        reason = "Shodan InternetDB lookup completed."

        if not ports and not hostnames and not cves:
            analysis_status = "Partial"
            reason = "Lookup completed, but no ports, hostnames or CVE records were returned."
    else:
        analysis_status = "Partial"
        reason = shodan.get("reason", "Shodan lookup failed.")

    if geo.get("status") != "Available":
        reason += " Geolocation: " + geo.get("reason", "Unavailable")

    if geo.get("status") != "Available" and shodan_status != "Connected":
        analysis_status = "Failed"

    port_text = ", ".join(map(str, ports)) if ports else "Not Available"
    hostname_text = ", ".join(hostnames) if hostnames else "Not Available"
    cve_text = ", ".join(cves) if cves else "Not Available"

    print("\n╔══════════════════════════════════════╗")
    print("║       MATRIX-IP ADVANCED ANALYSIS    ║")
    print("╚══════════════════════════════════════╝\n")

    print(f"[+] Target IP       : {ip}")
    print("[+] IP Status       : Valid")
    print(f"[+] Shodan Status   : {shodan_status}")
    print(f"[+] Organization    : {organization}")
    print(f"[+] ISP             : {isp}")
    print(f"[+] Country         : {country}")
    print(f"[+] Open Ports      : {port_text}")
    print(f"[+] Hostnames       : {hostname_text}")
    print(f"[+] CVE Records     : {cve_text}")

    print(f"\n[!] Analysis Status: {analysis_status}")
    print(f"[!] Reason: {reason}\n")

    if ports:
        table = Table(
            title="PORT / SERVICE DETAILS",
            box=box.ROUNDED,
            border_style="green"
        )
        table.add_column("Port", style="bright_green")
        table.add_column("Service", style="white")

        for port in sorted(set(ports)):
            table.add_row(str(port), identify_service(port))

        console.print(table)

    LAST_ANALYSIS = {
        "tool": "MATRIX-IP",
        "version": VERSION,
        "created_by": CREATOR,
        "timestamp": datetime.now().isoformat(),
        "target_ip": ip,
        "ip_status": "Valid",
        "shodan_status": shodan_status,
        "analysis_status": analysis_status,
        "reason": reason,
        "geolocation": geo,
        "organization": organization,
        "isp": isp,
        "country": country,
        "ports": ports,
        "services": {
            str(port): identify_service(port) for port in ports
        },
        "hostnames": hostnames,
        "domains": shodan.get("domains", []),
        "cve_records": cves,
        "tags": shodan.get("tags", [])
    }


# =========================================================
# OPTION 1 - IP VALIDATION
# =========================================================

def ip_validation():
    ip = input("\n[?] Enter IP Address: ").strip()

    try:
        address = ipaddress.ip_address(ip)

        data = {
            "IP Address": str(address),
            "IP Version": f"IPv{address.version}",
            "Public": address.is_global,
            "Private": address.is_private,
            "Loopback": address.is_loopback,
            "Multicast": address.is_multicast
        }

        display_dict(data)

    except ValueError:
        console.print("[bold red][!] Invalid IP Address.[/bold red]")


# =========================================================
# OPTION 2 - GEOLOCATION
# =========================================================

def geolocation_menu():
    ip = enter_ip()

    if not ip:
        return

    console.print("\n[+] Fetching IP geolocation...")

    data = get_geolocation(ip)
    display_dict(data)

    console.print(
        "\n[yellow]Note: IP geolocation is approximate, not an exact device location.[/yellow]"
    )


# =========================================================
# OPTION 3 - DNS LOOKUP
# =========================================================

def dns_menu():
    ip = enter_ip()

    if not ip:
        return

    console.print("\n[+] Performing DNS lookup...")

    data = dns_lookup(ip)
    display_dict(data)


# =========================================================
# OPTION 4 - INTERNETDB
# =========================================================

def internetdb_menu():
    ip = enter_ip()

    if not ip:
        return

    console.print("\n[+] Connecting to Shodan InternetDB...")

    data = shodan_internetdb(ip)
    display_dict(data)


# =========================================================
# REPORT CENTER
# =========================================================

def report_ready():
    if not LAST_ANALYSIS:
        console.print(
            "[yellow][!] No Advanced Analysis report available. Run option 6 first.[/yellow]"
        )
        return False

    return True


def report_json():
    if not report_ready():
        return

    filename = f"MATRIX-IP_{LAST_ANALYSIS['target_ip']}.json"

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(LAST_ANALYSIS, file, indent=4, ensure_ascii=False)

    console.print(f"[green][+] JSON report saved: {filename}[/green]")


def report_html():
    if not report_ready():
        return

    filename = f"MATRIX-IP_{LAST_ANALYSIS['target_ip']}.html"

    rows = ""

    for key, value in LAST_ANALYSIS.items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)

        rows += (
            "<tr><th>" + html.escape(str(key)) +
            "</th><td>" + html.escape(str(value)) + "</td></tr>"
        )

    page = f"""
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="UTF-8">
    <title>MATRIX-IP Report</title>
    <style>
    body {{
        background: #07110a;
        color: #00ff66;
        font-family: monospace;
        padding: 25px;
    }}
    h1 {{ color: #00ff66; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{
        border: 1px solid #00aa44;
        padding: 10px;
        text-align: left;
        overflow-wrap: anywhere;
    }}
    th {{ color: #00ffff; }}
    </style>
    </head>
    <body>
    <h1>MATRIX-IP ADVANCED REPORT</h1>
    <p>Created by {html.escape(CREATOR)}</p>
    <table>{rows}</table>
    </body>
    </html>
    """

    with open(filename, "w", encoding="utf-8") as file:
        file.write(page)

    console.print(f"[green][+] HTML report saved: {filename}[/green]")


def report_pdf():
    if not report_ready():
        return

    filename = f"MATRIX-IP_{LAST_ANALYSIS['target_ip']}.pdf"

    styles = getSampleStyleSheet()
    story = []

    story.append(
        Paragraph("<b>MATRIX-IP ADVANCED ANALYSIS REPORT</b>", styles["Title"])
    )
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"Created by: {html.escape(CREATOR)}", styles["Normal"]))
    story.append(Spacer(1, 15))

    rows = [["Field", "Information"]]

    for key, value in LAST_ANALYSIS.items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)

        rows.append([
            Paragraph(html.escape(str(key)), styles["BodyText"]),
            Paragraph(html.escape(str(value)), styles["BodyText"])
        ])

    table = PDFTable(rows, colWidths=[130, 370], repeatRows=1)

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkgreen),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke)
    ]))

    story.append(table)

    document = SimpleDocTemplate(
        filename,
        pagesize=A4,
        rightMargin=30,
        leftMargin=30,
        topMargin=30,
        bottomMargin=30
    )

    document.build(story)

    console.print(f"[green][+] PDF report saved: {filename}[/green]")


# =========================================================
# OPTION 7 - REPORT MENU
# =========================================================

def report_menu():
    while True:
        console.print("\n[bold bright_green]MATRIX-IP REPORT CENTER[/bold bright_green]")

        console.print("""
[1] Export JSON Report
[2] Export HTML Report
[3] Export PDF Report
[4] Back to Main Menu
""")

        choice = input("[?] Select Option: ").strip()

        if choice == "1":
            report_json()
        elif choice == "2":
            report_html()
        elif choice == "3":
            report_pdf()
        elif choice == "4":
            break
        else:
            console.print("[red][!] Invalid option.[/red]")


# =========================================================
# MAIN MENU
# =========================================================

def main_menu():
    while True:
        banner()

        console.print("""
[bold bright_green]  [1][/bold bright_green] IP Address Validation
[bold bright_green]  [2][/bold bright_green] IP Geolocation
[bold bright_green]  [3][/bold bright_green] DNS / Reverse DNS Lookup
[bold bright_green]  [4][/bold bright_green] Shodan InternetDB Lookup
[bold bright_green]  [5][/bold bright_green] Shodan Full API Lookup
[bold bright_green]  [6][/bold bright_green] Advanced IP Analysis
[bold bright_green]  [7][/bold bright_green] Generate Reports
[bold bright_green]  [8][/bold bright_green] Configure Shodan API Key
[bold bright_green]  [9][/bold bright_green] Exit
""")

        choice = input("[?] MATRIX-IP Select Option: ").strip()

        if choice == "1":
            ip_validation()
            pause()

        elif choice == "2":
            geolocation_menu()
            pause()

        elif choice == "3":
            dns_menu()
            pause()

        elif choice == "4":
            internetdb_menu()
            pause()

        elif choice == "5":
            shodan_full_lookup()
            pause()

        elif choice == "6":
            advanced_analysis()
            pause()

        elif choice == "7":
            report_menu()

        elif choice == "8":
            configure_api()
            pause()

        elif choice == "9":
            console.print(
                "\n[bold bright_green]MATRIX-IP shutting down. Goodbye![/bold bright_green]"
            )
            break

        else:
            console.print("[bold red][!] Invalid selection. Try again.[/bold red]")
            pause()


# =========================================================
# START PROGRAM
# =========================================================

if __name__ == "__main__":
    try:
        main_menu()

    except KeyboardInterrupt:
        console.print(
            "\n[bold yellow][!] MATRIX-IP stopped by user.[/bold yellow]"
        )

    except Exception as error:
        console.print(
            f"\n[bold red][!] Unexpected Error: {error}[/bold red]"
        )
