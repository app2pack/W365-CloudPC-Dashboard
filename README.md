# Windows 365 Cloud PC Dashboard

A single-file, read-only dashboard for your **Windows 365 Cloud PCs**. It pulls live data from Microsoft Graph and serves a local web page in your browser, with search, filters, KPI drill-downs, colour-graded Excel exports and a built-in report assistant.

- **One file, no installs.** Python 3.8+ and the standard library only. Nothing to `pip install`.
- **Read-only.** It only reads data. It never changes a Cloud PC.
- **Private.** The page is served on `127.0.0.1` only. Nothing is written to disk, and credentials are never stored in the script.

Created by **Vigneshwaran** - **Windows 365 MVP**

![Dashboard overview](docs/overview.gif)

---

## What's inside

| Tab | What it shows |
|---|---|
| **Overview** | KPI cards (total, provisioned, in grace period, failed, not used, never signed in), charts by status / last sign-in / plan / policy, and the Cloud PC table below. Click a KPI or chart bar to filter the table. |
| **Cloud PCs** | Every Cloud PC with search, status, plan, policy, provisioning-type and last-sign-in filters. |
| **Not Used XXd+** | Cloud PCs with no sign-in for 20 / 30 / 45 / 60 / 90 days or any custom number of days. Includes Cloud PCs that never signed in. |
| **Grace Period** | Cloud PCs in the grace period, with the date each one will be removed and how many days are left. |
| **Connection Health** | Per-Cloud-PC round-trip time, bandwidth and sign-in time, rated Good / Average / Poor. |
| **Inaccessible Cloud PCs** | Cloud PCs Windows 365 considers unavailable: failed health checks, failed connections, system status. |
| **Right-sizing** | Usage category (Rightsized / Underutilized / Oversized / Undersized) and the recommended size. |
| **Actions** | Cloud PC device actions and bulk batches (restart, resize, reprovision, restore...), with a status bar like the Intune page. |
| **Frontline Licences** | Frontline / shared-use licences owned versus claimed per plan, with utilization. |
| **Cloud Apps** | Apps published from Cloud PCs for app-only sessions (Frontline shared): publish status, whether users can open each app, and the provisioning policy it belongs to. |
| **Resilience (DR)** | Cross-region disaster recovery health, backup status and outages. |
| **Configuration** | Provisioning policies, on-premises network connections (with health checks) and device images (with expiry). |
| **Audit Log** | Who changed what in the last 30 days. |
| **API check** (header button) | Tests every Microsoft endpoint the dashboard uses and shows which ones work, with old and new report paths side by side. |
| **Report assistant** (chat button) | Type or click a request such as *"not used for 45 days"*, *"failed actions"* or *"poor connection quality"*. It shows a preview and offers a colour-graded Excel or CSV download. Rule-based, no AI model, runs locally. |

Every table has search, filters, sortable columns, and **Excel / CSV export**. The file name reflects the active filters, for example `W365_NotUsed_60d-plus_2026-12-13.xlsx`. In Excel, cells are colour graded (green / amber / red) and a "Colour key" sheet is included.

---

## Requirements

- **Python 3.8 or newer**
  - Windows: install from [python.org](https://www.python.org/downloads/) (tick "Add python.exe to PATH") or the Microsoft Store.
  - macOS: install from [python.org](https://www.python.org/downloads/macos/) or run `xcode-select --install`, then use `python3`.
  - Linux: usually already installed (`python3`).
- A modern browser.
- Microsoft Graph access to Cloud PC data (see [Sign-in options](#sign-in-options)).

Check your version:

```bash
python3 --version     # macOS / Linux
python --version      # Windows (or: py --version)
```

---

## Quick start

## Download

[![Latest release](https://img.shields.io/github/v/release/app2pack/W365-CloudPC-Dashboard?color=2E7D32&label=release)](https://github.com/app2pack/W365-CloudPC-Dashboard/releases/latest)

Get the script from the [latest release](https://github.com/app2pack/W365-CloudPC-Dashboard/releases/latest), or the [v1.0.0 release](https://github.com/app2pack/W365-CloudPC-Dashboard/releases/tag/v1.0.0) directly.

open a terminal in the folder that contains it, and run it.

### macOS (Terminal)

```bash
cd ~/Downloads
python3 W365-CloudPC-Dashboard-v1.0.py
```

### Windows PowerShell

```powershell
cd $HOME\Downloads
python .\W365-CloudPC-Dashboard-v1.0.py
# or, if "python" is not found:
py .\W365-CloudPC-Dashboard-v1.0.py
```

### Windows Command Prompt (cmd)

```bat
cd %USERPROFILE%\Downloads
python W365-CloudPC-Dashboard-v1.0.py
```

### Linux

```bash
python3 W365-CloudPC-Dashboard-v1.0.py
```

The script shows a short menu. Pick a sign-in method, and your browser opens **http://localhost:8085**. Press **Ctrl+C** in the terminal to stop it.

> **Just want to look around?** Choose option **3 (Demo mode)**. It runs on built-in fictional sample data, needs no sign-in, and nothing leaves your computer.

---

## Sign-in options

```
[1] App Registration (Client ID + Secret)
[2] Browser Sign-In (opens Microsoft login) - no App Reg needed
[3] Demo mode (sample data, no sign-in)
```

### Option 1: App registration (client secret)

Best for a shared or repeatable setup. One-time setup in the Azure portal:

1. **Microsoft Entra admin center > App registrations > New registration.** Any name, single tenant.
2. **API permissions > Add a permission > Microsoft Graph > Application permissions** and add **`CloudPC.Read.All`**.
3. Click **Grant admin consent**.
4. **Certificates & secrets > New client secret.** Copy the secret **value**.
5. Note the **Directory (tenant) ID** and **Application (client) ID** from the Overview page.

Run the script, choose `1`, and enter the three values. The secret is typed hidden and is never echoed or saved.

**Skip the prompts with environment variables:**

macOS / Linux:
```bash
export TENANT_ID="your-tenant-id"
export CLIENT_ID="your-client-id"
export CLIENT_SECRET="your-secret"
python3 W365-CloudPC-Dashboard-v1.0.py
```

PowerShell:
```powershell
$env:TENANT_ID="your-tenant-id"
$env:CLIENT_ID="your-client-id"
$env:CLIENT_SECRET="your-secret"
python .\W365-CloudPC-Dashboard-v1.0.py
```

cmd:
```bat
set TENANT_ID=your-tenant-id
set CLIENT_ID=your-client-id
set CLIENT_SECRET=your-secret
python W365-CloudPC-Dashboard-v1.0.py
```

When all three variables are set, option 1 is chosen automatically. The variables only live in that terminal window. Avoid putting a real secret in a shell profile or in a shared script.

### Option 2: Browser sign-in (no app registration)

Choose `2` (it is the default if you just press Enter). Your browser opens the Microsoft login page and you sign in with your own account.

- Uses the standard Microsoft Graph Explorer public client with a secure PKCE flow, delegated to your account.
- Your account needs consent for `CloudPC.Read.All` and an Intune / Windows 365 role that can read Cloud PCs and reports.
- Tenant ID is optional: press Enter to use `organizations`, or type your tenant ID or domain.
- If your organisation blocks this client with Conditional Access or requires admin consent, use option 1 instead.

### Option 3: Demo mode

Choose `3`. Sample data only, no network access to Microsoft.

### Non-interactive

```bash
AUTH_METHOD=3 python3 W365-CloudPC-Dashboard-v1.0.py    # macOS / Linux: demo, no menu
```
```powershell
$env:AUTH_METHOD="3"; python .\W365-CloudPC-Dashboard-v1.0.py   # PowerShell
```

---

## Settings (environment variables)

| Variable | Purpose | Default |
|---|---|---|
| `PORT` | Local port for the dashboard | `8085` |
| `AUTH_METHOD` | `1` app registration, `2` browser sign-in, `3` demo | asks |
| `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET` | App registration values (option 1), or tenant for option 2 | asks |
| `AUTHORITY_HOST` / `GRAPH_HOST` | Sovereign clouds (for example US Government or China) | public cloud |
| `ALLOW_INSECURE_SSL=1` | Last resort: turns TLS certificate checking **off** | off |
| `SSL_CERT_FILE` | Path to an extra CA certificate bundle (`.pem`) | not set |

Example: `PORT=9000 python3 W365-CloudPC-Dashboard-v1.0.py`

---

## Using the dashboard

- **Click a KPI card** to filter (or sort) the table below it. Click it again to clear. This works on every tab.
- **Click a chart bar** to open those Cloud PCs in the Cloud PCs tab, or to filter a report table.
- **Not Used tab:** pick 20 / 30 / 45 / 60 / 90 days or type a custom value.
- **Reports load on demand.** Each report tab fetches its data the first time you open it. Use **Refresh** in the header to reload everything.
- **Export:** every table has **Excel** (colour graded) and **CSV** buttons. Exports contain exactly what the filters show.
- **Report assistant:** click the chat button, pick an option or type a request. Examples: `not used for 45 days`, `grace period within 7 days excel`, `cloud pcs for ava`, `by plan`, `failed actions`, `right sizing`, `licence usage excel`, `cloud apps`.
- **API check:** shows which Microsoft report endpoints answer for your tenant. Share this table when something shows "report not available".
- **Theme:** green light theme with a dark mode toggle.

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` / "unable to get local issuer certificate" | Common on company networks that re-sign HTTPS traffic. The script already trusts the macOS keychain certificates. If it still fails, ask IT for the proxy root certificate and run with `SSL_CERT_FILE=/path/to/proxy.pem`. As a last resort only, `ALLOW_INSECURE_SSL=1` turns certificate checking off. |
| `python` is not recognised (Windows) | Use `py W365-CloudPC-Dashboard-v1.0.py`, or reinstall Python with "Add to PATH" ticked. |
| `python3: command not found` (macOS) | Run `xcode-select --install`, or install Python from python.org. |
| HTTP 401 / 403 | Missing consent or role. Option 1 needs the `CloudPC.Read.All` **application** permission with admin consent. Option 2 needs the signed-in account to have a role that can read Cloud PCs. |
| A tab says "report not available" | That report may not be enabled or licensed in your tenant, or Microsoft changed its path. Open **API check** to see old and new path results, then press **Retry** on the tab. |
| Port already in use | Start with another port: `PORT=9000 python3 ...` |
| Browser did not open | Open `http://localhost:8085` (or your `PORT`) manually. |

---

## Security and privacy

- Read-only: only Graph `GET` calls and report queries that read data.
- Served on `127.0.0.1` only, with host-header checking, no cross-origin access and a content-security-policy header.
- TLS certificate verification is **on** by default.
- No credentials in the file. App registration values are typed at start-up (secret hidden) or read from environment variables, and are never logged.
- Nothing is written to disk. Data lives in memory until you stop the script.
- The report assistant is rule-based and runs entirely in your browser. No data is sent to any AI service.

## Notes

- **Do not test in your production environment directly. Test with care.**
- Uses Microsoft Graph **beta** endpoints for Cloud PC reports (`/beta/deviceManagement/virtualEndpoint/`). Beta endpoints can change without notice.
- Microsoft is moving Windows 365 reports from `cloudPcReports` (`/reports/`) to `cloudPcReport` (`/report/`); the old path is deprecated from 31 December 2026. The dashboard tries both paths automatically, and the **API check** shows you which one your tenant uses.
- Report column names follow Microsoft's documentation; the tables adapt to whatever columns your tenant returns.
- This is an unofficial community tool and is not affiliated with Microsoft.

---

## Repo layout

```
.
├── W365-CloudPC-Dashboard-v1.0.py   # the whole app
├── README.md
└── docs/
    └── overview.gif                 # tour of every tab
```
