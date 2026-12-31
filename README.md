<div align="center">

# 🛡️ SOC — Overview

**Cyber Security Operations Center: one web platform to detect, triage, investigate and close security incidents.**

![tests](https://github.com/Yassinewex/SOC/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-ready-4169E1?logo=postgresql&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E)

<img src="captures/demo.gif" alt="Animated tour: sign-in page, opening animation, dashboard, triage, alerts, incidents and investigation graph" width="860">

[Try it](#-try-it-in-2-minutes) · [Screenshots](#-screenshots) · [How it works](#%EF%B8%8F-how-it-works) · [Guide en français](docs/GUIDE_FR.md)

</div>

---

## 📌 Overview
**SOC** is a platform for a security team. It collects logs, detects attacks, and follows each alert until the incident is closed and the report is ready. It is built to connect to **Wazuh**, **Suricata**, **MISP** and **MITRE ATT&CK**, and it also works without them by importing files, even on a network with no Internet access.

This is a full rework of the first version of the project: new design, detection engine, team workflow and security fixes. See [what changed](docs/NOUVEAUTES.md) (French). The interface is in French.

---

## 🚀 Try it in 2 minutes

**Windows:** install [Python 3.10 or later](https://www.python.org/downloads/), download this repository (**Code → Download ZIP**), extract it, then double-click **`lancer.bat`**. The first start needs Internet access. The browser opens by itself.

**Linux / macOS:**
```bash
git clone https://github.com/Yassinewex/SOC.git
cd SOC
pip install -r requirements.txt
python seed.py          # demo accounts
python seed_demo.py     # 14 days of fictional data
python run.py           # http://localhost:5000
```

**Sign in** at `http://localhost:5000` with a demo account. The password is `Soc@2026` for all of them.

| Account | Role | What to look at |
|---|---|---|
| `l1` | L1 analyst | Sort the queue in **Triage** with the keyboard: `J`, `K`, `P`, `Enter` |
| `l2` | L2 analyst | Open the critical incident « Poste comptabilité », then its **Graphe** tab |
| `manager` | SOC manager | Read the **Rapports** page and export the PDF, validate NIST actions |
| `admin` | Administrator | Manage accounts and equipment |

> [!WARNING]
> These accounts are public. For real use, follow [Mise en service réelle](docs/GUIDE_FR.md#mise-en-service-réelle), which creates a single administrator with a random password.

---

## 📸 Screenshots

### Dashboard
What needs attention now: alerts to sort, missed deadlines, open incidents and team workload.

![Dashboard](captures/02-tableau-de-bord.png)

### From alert to incident
| Triage queue | Incident file |
|---|---|
| [![Triage](captures/03-triage.png)](captures/03-triage.png) | [![Incident](captures/06-incident.png)](captures/06-incident.png) |
| Most severe first, with the time left to respond | Alerts, evidence, tickets, progress and deadline in one place |

| Investigation graph | NIST response plan |
|---|---|
| [![Graph](captures/07-graphe-investigation.png)](captures/07-graphe-investigation.png) | [![NIST plan](captures/08-plan-nist.png)](captures/08-plan-nist.png) |
| Machines, accounts, addresses and indicators linked together | Playbook actions, proof required, manager approval |

### Detection and investigation
| Correlation rules | MITRE ATT&CK matrix |
|---|---|
| [![Rules](captures/11-regles.png)](captures/11-regles.png) | [![ATT&CK](captures/12-matrice-attack.png)](captures/12-matrice-attack.png) |
| 8 adjustable rules, with a simulation before enabling | Techniques covered by rules and techniques observed |

| IP investigation | Network analysis |
|---|---|
| [![IP investigation](captures/10-enquete-ip.png)](captures/10-enquete-ip.png) | [![Network](captures/13-analyse-reseau.png)](captures/13-analyse-reseau.png) |
| Everything known about one address | PCAP files read without Wireshark |

### Reports, light theme and mobile
| Activity report | Light theme | Mobile |
|---|---|---|
| [![Report](captures/16-rapports.png)](captures/16-rapports.png) | [![Light theme](captures/18-theme-clair.png)](captures/18-theme-clair.png) | [<img src="captures/19-mobile.png" alt="Mobile" width="180">](captures/19-mobile.png) |

[All screenshots](captures) · [Video, 21 s](captures/demo.mp4)

---

## ✨ Key Features
* 🚨 **Detection:** 8 correlation rules, including brute force, password spraying, sign-in after brute force, erased audit log and contact with a known indicator.
* ⏱️ **Triage:** response deadlines by severity, bulk actions, live notifications and transfer to L2.
* 🧩 **Incidents:** timeline, investigation graph, evidence with SHA-256 fingerprint, 6 playbooks, NIST plan and PDF report.
* 🕵️ **Investigation:** global search with `Ctrl+K`, full page for any IP address, Linux and Windows logs, PCAP files.
* 🌐 **Threat intelligence:** indicators (IOC), MISP search and automatic matching with alerts.
* 👥 **Team work:** four roles, tickets, shift handover and audit log.
* 📊 **Reporting:** response times, false positives, results by analyst, PDF and CSV exports.
* 🔒 **Security:** two-factor sign-in, hashed API tokens, CSRF protection, strict CSP and sign-in rate limit.

---

## ⚙️ How It Works
```mermaid
flowchart LR
    A["Wazuh<br>Suricata<br>Log files<br>PCAP<br>REST API"] --> B["Collection<br>without duplicates"]
    B --> C["Correlation rules"]
    M["MISP<br>IOC"] --> C
    C --> D["Alerts"]
    D --> E["L1 triage"]
    E -->|false positive| F["Closed with a reason"]
    E -->|confirmed| G["Incident<br>L2 investigation"]
    G --> H["NIST plan<br>manager approval"]
    H --> I["Closed incident<br>PDF report"]
```

---

## 🗂️ Project Structure
```text
├── lancer.bat               # Windows: install and start with a double-click
├── run.py / config.py       # Entry point and settings
├── seed.py / seed_demo.py   # Accounts and demo data
├── sync_wazuh.py            # Scheduled Wazuh synchronization
├── app/
│   ├── detection.py         # Correlation engine
│   ├── triage.py  alertes.py  incidents.py  workflow.py
│   ├── nist.py  playbooks.py  sla.py  passation.py
│   ├── collecte.py  winlogs.py  pcap_analyzer.py
│   ├── wazuh_client.py  misp_client.py  ids.py  mitre.py
│   ├── security.py  totp.py # Sign-in protection, 2FA, HTTP headers
│   ├── templates/           # Pages
│   └── static/              # CSS, JavaScript and SVG charts, no CDN
├── tests/                   # 82 automated tests
├── samples/                 # Sample logs, PCAP and alerts
├── docs/                    # French guide, architecture, scenarios, lab
└── Dockerfile / docker-compose.yaml
```

---

## 🐳 Docker
```bash
cp .env.example .env         # then set POSTGRES_PASSWORD
docker compose up -d --build
docker compose exec soc python seed.py --production   # shows the administrator password once
```

## 🧪 Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -n auto
```
The suite was run on SQLite and on PostgreSQL 16.

---

## 📚 Documentation (French)
| Document | Content |
|---|---|
| [Guide](docs/GUIDE_FR.md) | Installation, modules, API, real deployment |
| [Scenarios](docs/SCENARIOS.md) | 4 guided exercises: SSH brute force, suspicious network, IOC, full incident |
| [Architecture](docs/ARCHITECTURE.md) | Technical choices |
| [Lab](docs/LABO.md) | Connecting Wazuh, Suricata and MISP |

---

## 🧩 With my other projects

<img src="docs/images/chain.svg" alt="A phishing email gives a list of sites to Cloud-SOC and rules to Detection-Lab. Cloud-SOC reads the logs of Azure and of the Windows servers. Every project sends its alerts to the SOC" width="900">

| Project | Its part |
|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | Attacks a web app like a hacker before launch and gives a ship / don't-ship verdict (DAST) |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | Reads a suspicious email, says why it is phishing, and writes the rules to find who clicked |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | Runs these rules, and its own, on Windows events, and proves that attacks are detected |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | Watches Azure and Microsoft 365 with Microsoft Sentinel, together with the servers of the office |
| 🛡️ **SOC** | Receives the alerts, for triage and investigation |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | Attacks a lab Active Directory and measures which of these rules catch it |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | Finds the open doors in the cloud and fixes them before an attack (CSPM) |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | Blocks vulnerable code before it ships: SAST, deps, containers (DevSecOps) |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | The Windows network to protect |

Phishing-Analyzer, Detection-Lab and Cloud-SOC send their alerts here through the API: create a token in the platform, put it in the `SOC_TOKEN` variable, and add `--soc http://localhost:5000` to their command.

---

## ⚠️ Limitations
* The Wazuh, MISP and Suricata connections were tested with sample files, not with live servers.
* All data shown in the screenshots is fictional.
