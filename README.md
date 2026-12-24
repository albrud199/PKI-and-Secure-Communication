# Dhrubotara Diagnostics: PKI and Secure Communication Lab

This is an educational project that demonstrates how a small organization can use digital
certificates to secure its services. It includes a fictional medical portal, a certificate
system, and tools for testing secure connections and signed reports.

The project runs locally with Python. You do not need Docker or virtual machines.

> **Safety:** This is a demonstration lab, not a production medical or security system. It uses
> fictional names and sample data. Never install the lab's root certificate in your everyday
> browser or computer's trusted certificates.

## What can I do with it?

- Create a two-level certificate authority and issue X.509 certificates.
- Run a local patient portal and a branch upload service.
- Require client certificates for branch uploads (mutual TLS, or mTLS).
- Check certificate revocation with CRLs and OCSP.
- Sign PDF reports and check whether they have been changed.
- Try tampering with sample reports and see the verification result.
- View certificate activity and security information in the website.
- Run automated tests and a guided demonstration.

## What you need

- Python 3.13 (the version used to develop and test this project)
- Git, if you are cloning this project

## Set up and start the lab

Open a terminal in the project folder and create a virtual environment:

```shell
python -m venv .venv
```

Activate it, then install the project dependencies.

**Windows PowerShell**

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**macOS or Linux**

```shell
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Create the local certificates and sample data, then start the services:

```shell
python pkictl.py bootstrap
python pkictl.py operator-enroll --name it-officer-1
python pkictl.py operator-enroll --name it-officer-2
python run_lab.py
```

Keep that terminal open while using the lab. Press `Ctrl+C` to stop the services. The services
listen only on your own computer (`127.0.0.1`).

The bootstrap command creates a local lab under `lab/`, including private keys, sample certificates,
and stable application secrets. The enrollment commands prompt for a password and display a TOTP
seed once; add each seed to an authenticator app. The `/admin` console requires an enrolled
`portal-admin` account, password, and fresh authenticator code. This folder is intentionally
excluded from Git. These local accounts are for the educational lab only; use an organization
identity provider and managed secret storage for a real deployment.

## Open the website

The portal uses local test hostnames. To use it in a browser:

1. Add the entries from `scripts/hosts.txt` to your computer's hosts file. This requires
   administrator permission.
2. Use a separate Firefox profile for the lab.
3. Import `lab/public/root.cert.pem` into that Firefox profile only. Do not trust it in your
   normal browser profile or system-wide.
4. Open `https://portal.dhrubotara.test:8443/`.

The website's `/trust`, `/tamper-lab`, `/evidence`, and `/verify/batch` pages show the PKI,
security demonstrations, test evidence, and report-verification tools. The `/admin` console is
available only from the same computer running the lab and requires an enrolled operator account.

If you do not need the browser, you can still run the tests and command-line demonstrations below.

## Try the tests and demos

Run these commands from the project folder with the virtual environment active:

```shell
python -m pytest -v
python -m tools.demo
```

The test suite runs in a temporary lab. The demo walks through example project scenarios.

Some other useful commands:

```shell
python -m tools.measure_revocation
python -m clients.branch_client --branch branch-01 upload --sample-id S-100
python -m tools.verify_report lab/hosts/head-office/reports/R-1001.pdf
python pkictl.py -h
```

The `python pkictl.py -h` command lists the available operator commands. See
[`docs/RUNBOOK.md`](docs/RUNBOOK.md) for operational instructions.

## Services

| Service | Local address | Purpose |
|---|---|---|
| Certificate repository | `http://ocsp.dhrubotara.test:8888` | Serves certificates, revocation information, and timestamps |
| Patient portal | `https://portal.dhrubotara.test:8443` | Demonstrates the secure web portal |
| Branch upload API | `https://upload.dhrubotara.test:9443` | Accepts uploads over mTLS |

## Project folders

| Folder | What it contains |
|---|---|
| `pki/` | Certificate creation, policy, revocation, and report-signing code |
| `services/` | Website, certificate repository, and upload API |
| `clients/` | Example branch computer client |
| `tools/` | Demo, test, TLS, and measurement utilities |
| `tests/` | Automated tests |
| `evidence/` | Test records and project measurements |
| `docs/` | Runbook and operating guidance |
| `lab/` | Generated local keys, certificates, databases, and logs (not committed) |

## More information

- [`docs/RUNBOOK.md`](docs/RUNBOOK.md) — how to operate the lab
- [`evidence/INDEX.md`](evidence/INDEX.md) — project test evidence
- [`status.md`](status.md) — project progress
- [`prompt_history.md`](prompt_history.md) — AI-assistance log for the project
