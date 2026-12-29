# MATRIX-IP

**MATRIX-IP** is a Python-based command-line IP intelligence tool for Linux. It combines public IP validation, approximate geolocation, reverse DNS lookups, Shodan InternetDB results, optional Shodan API lookups, and report generation in one interactive terminal interface.

> Version: 5  
> Author shown in the application: Shivani Singh

## Features

* **IP address validation** — identifies IP version and address categories.
* **IP geolocation** — retrieves approximate country, region, city, coordinates, timezone, ISP, organization, and ASN information.
* **DNS / reverse DNS lookup** — checks PTR records and resolves available A and AAAA records.
* **Shodan InternetDB** — retrieves available ports, hostnames, domains, vulnerability identifiers, and tags without requiring a Shodan API key.
* **Shodan Full API lookup** — optional authenticated host lookup with service/banner details.
* **Advanced IP analysis** — combines geolocation and Shodan InternetDB information.
* **Report Center** — exports the latest advanced analysis as JSON, HTML, or PDF.
* **Terminal interface** — uses Rich for formatted menus, panels, and tables.

## Requirements

* Linux (Kali Linux, Ubuntu, Debian, or another Python 3 environment)
* Python 3.9 or later recommended
* Internet connection
* Optional: Shodan API key for the Full API lookup feature

## Installation on Linux

### 1\. Clone the repository

```bash
git clone https://github.com/ShivaniSingh-byte/MATRIX-IP.git
cd MATRIX-IP
```

Replace `YOUR-USERNAME` with your GitHub username and `MATRIX-IP` with your repository name.

### 2\. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

If `venv` is unavailable on Debian/Ubuntu/Kali, install the package first:

```bash
sudo apt update
sudo apt install python3-venv
```

### 3\. Install dependencies

```bash
pip install -r requirements.txt
```

### 4\. Run the tool

```bash
python3 ip-tracker.py
```

## Usage

After starting the program, choose an option from the interactive menu:

|Option|Function|
|-|-|
|1|IP Address Validation|
|2|IP Geolocation|
|3|DNS / Reverse DNS Lookup|
|4|Shodan InternetDB Lookup|
|5|Shodan Full API Lookup|
|6|Advanced IP Analysis|
|7|Generate JSON, HTML, or PDF reports|
|8|Configure Shodan API Key|
|9|Exit|

Enter a **public IP address** when prompted by the geolocation, DNS, InternetDB, Full API, or advanced-analysis options. The tool rejects non-global/private addresses in those workflows.

## Shodan API key (optional)

Options 4 and 6 use Shodan InternetDB and do not require a Shodan API key. Option 5 uses the authenticated Shodan host API and requires a valid API key. Option 8 lets you enter and verify a key interactively; the input is hidden.

You can also set the environment variable before launching the program:

```bash
export SHODAN\_API\_KEY="YOUR\_SHODAN\_API\_KEY"
python3 ip-tracker.py
```

Do not paste API keys into source code, screenshots, issue reports, or public commits. If a key is accidentally published, revoke or rotate it.

## Reports

After running **Option 6 (Advanced IP Analysis)**, select **Option 7 (Generate Reports)** to export the most recent analysis in:

* JSON (`.json`)
* HTML (`.html`)
* PDF (`.pdf`)

Reports are created in the current working directory. They may contain target IP and network intelligence; review and sanitize them before sharing.

## Data sources and limitations

* Geolocation: [ipwho.is](https://ipwho.is/)
* InternetDB: [Shodan InternetDB](https://internetdb.shodan.io/)
* Full host lookup: [Shodan API](https://developer.shodan.io/api)

Geolocation is approximate and does **not** identify an exact device or person location. Results depend on the external services, their coverage, rate limits, and network availability. A missing port, hostname, or vulnerability result does not prove that a host is secure.

## Responsible use

Use MATRIX-IP only for public-IP intelligence gathering that you are authorized to perform and for legitimate educational, defensive, or security-research purposes. Follow the terms and usage limits of the external services. Do not use results to target systems without permission.

## Project structure

```text
MATRIX-IP/
├── ip-tracker.py
├── README.md
├── requirements.txt
├── .gitignore
└── SECURITY.md
```

## Contributing

Bug reports and improvements are welcome. Before opening a pull request:

1. Describe the change and why it is useful.
2. Test the affected menu option.
3. Never include API keys, personal data, or unredacted target reports.
4. Keep changes focused and update this README when behavior changes.

## Author

**Shivani Singh**

GitHub: https://github.com/ShivaniSingh-byte

\---

If you find this project useful, consider giving the repository a ⭐ on GitHub.

