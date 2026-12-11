# SOP: Secret Scanning with Gitleaks and Secret Storage with Azure Key Vault

| Field | Value |
|---|---|
| SOP ID | SEC-DEVOPS-001 |
| Version | 2.1 |
| Effective date | 2026-12-11 |
| Owner | DevSecOps / Platform Engineering |
| Applies to | Developers and DevOps engineers using Azure DevOps |

> **WARNING:** The application in `app/` is **deliberately insecure**. Every credential in it is fake. Do not deploy it to a reachable network.

---

## 1. Purpose

This SOP sets out how to:
- detect hard-coded secrets with Gitleaks, on a Linux server and in Azure Pipelines
- block a pipeline when a secret is found
- move secrets into Azure Key Vault and use them at deploy time.

## 2. Scope

This SOP covers the `inventory-api` application, a Linux server, an Azure DevOps project and one Azure Key Vault. Code flaws that are not secrets (SQL injection, debug mode) are out of scope; Gitleaks does not detect them.

## 3. Repository contents

```
<repo root>
├── 01-gitleaks-scan.yml        Pipeline 1: Gitleaks scan only
├── 02-gitleaks-build.yml       Pipeline 2: Gitleaks scan → Build
├── 03-full-pipeline.yml        Pipeline 3: Gitleaks scan → Build → Deploy (Key Vault)
├── .gitleaks.toml              Gitleaks rules (default rules + 1 custom rule)
├── scripts/create-keyvault.sh  Creates the Key Vault, the role assignments and the secrets (Bash)
├── scripts/create-keyvault.ps1 Same, for PowerShell on a Windows laptop
├── app/app.py                  Flask API
├── app/config.py               Hard-coded secrets (vulnerable)
├── app/requirements.txt
├── .env                        Committed environment file (vulnerable)
├── deploy/id_rsa               Committed private key (vulnerable)
└── remediation/config.py       Secure config that reads secrets from environment variables / Key Vault
```

### 3.1 Secrets that should be detected (12 in total)

| File | Secrets |
|---|---|
| `app/config.py` | Database URL password, AWS access key, AWS secret key, Stripe key, GitHub token, Slack webhook, JWT signing key, JWT token |
| `.env` | SendGrid key, Azure client secret, Azure Storage key |
| `deploy/id_rsa` | RSA private key |

The database URL password is found only by the custom rule `db-connection-string-password` in `.gitleaks.toml`. With the default rules alone, Gitleaks reports 11.

`DB_PASSWORD` on line 10 of `config.py` is **not** detected. Short, word-like passwords slip past pattern-based scanners.

## 4. Prerequisites

| Item | Requirement |
|---|---|
| Linux server | Ubuntu or RHEL with `git`, `curl` and `tar`, plus internet access |
| GitHub repository | https://github.com/Bharathreddyd3297/JulyGitleaks |
| Azure DevOps | An organization and project, with permission to create repos, pipelines and service connections |
| Azure subscription | Owner or User Access Administrator on the subscription or resource group |
| Azure CLI | Use **Azure Cloud Shell (Bash)** in the portal; it already has `az` and `openssl` and is logged in |

---

## 5. Procedure

### 5.1 Clone the repository on the Linux server

```bash
git clone https://github.com/Bharathreddyd3297/JulyGitleaks.git
cd JulyGitleaks
```

### 5.2 Install Gitleaks from the public release page

Release page: https://github.com/gitleaks/gitleaks/releases

```bash
curl -sSL -o gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
tar -xzf gitleaks.tar.gz gitleaks
sudo mv gitleaks /usr/local/bin/
rm gitleaks.tar.gz
gitleaks version
```

**Expected result:** `8.30.1`

For an ARM server, replace `linux_x64` with `linux_arm64`.

### 5.3 Scan the repository on the Linux server

Run these commands from the repository root (`JulyGitleaks/`).

| Purpose | Command |
|---|---|
| Scan current files | `gitleaks dir . --config .gitleaks.toml -v` |
| Scan full Git history | `gitleaks git . --config .gitleaks.toml -v` |
| Hide secret values in the output | Add `--redact` |
| Save a report | Add `--report-format json --report-path gitleaks-report.json` |
| Show the last exit code | `echo $?` |

**Expected result:** `leaks found: 12` and exit code `1`.

Exit codes: `0` means no leaks were found. `1` means leaks were found. Pipelines use exit code `1` to fail the step.

### 5.4 Create the Azure Repo (browser)

1. Open `https://dev.azure.com/<organization>/<project>`.
2. Go to **Repos**. Open the repository drop-down at the top and select **Import repository**.
3. Fill in the form:
   - **Repository type:** Git
   - **Clone URL:** `https://github.com/Bharathreddyd3297/JulyGitleaks.git`
   - **Name:** `JulyGitleaks`
4. Select **Import**, and wait until the files are listed.

### 5.5 Create the three pipelines (browser)

Repeat these steps once for each YAML file:

1. Go to **Pipelines → New pipeline**.
2. Select **Azure Repos Git**, then **JulyGitleaks**.
3. Select **Existing Azure Pipelines YAML file**. Choose branch `main` and the path from the table below, then select **Continue**.
4. Open the **Run** drop-down and select **Save** (do not run yet).
5. Go to **Pipelines**. On the new pipeline select **⋮ → Rename/move**, and enter the name from the table.

| YAML file | Pipeline name | Stages |
|---|---|---|
| `/01-gitleaks-scan.yml` | `01-gitleaks-scan` | Gitleaks |
| `/02-gitleaks-build.yml` | `02-gitleaks-build` | Gitleaks → Build |
| `/03-full-pipeline.yml` | `03-full-pipeline` | Gitleaks → Build → Deploy (Key Vault) |

Every YAML file has `trigger: main`, so each push to `main` runs all three pipelines. To run them one at a time, open each pipeline and select **Edit → ⋮ → Triggers**, then turn on **Override the YAML continuous integration trigger** and clear **Enable continuous integration**.

### 5.6 Run Pipeline 1: Gitleaks only

Open `01-gitleaks-scan` and select **Run pipeline**.

**Expected result:**
- The **Run gitleaks scan** step fails with `leaks found: 12`.
- The **gitleaks-report** artifact is published. Open it from the run summary under **Related → published**.

### 5.7 Run Pipeline 2: Gitleaks → Build

Open `02-gitleaks-build` and select **Run pipeline**.

**Expected result:** Stage 1 fails and Stage 2 (Build) is **skipped**. A build cannot run while the repository contains secrets.

### 5.8 Create the Key Vault and add the secrets (script)

`scripts/create-keyvault.sh` does all of the following in one run:

| Step | What it creates |
|---|---|
| 1 | Resource group `rg-inventory-demo` |
| 2 | Key Vault with the **Azure role-based access control** permission model |
| 3 | Role **Key Vault Secrets Officer** for you, so you can create and update secrets |
| 4 | The 5 secrets that Pipeline 3 reads (table below) |

1. In https://portal.azure.com, open **Cloud Shell** (the `>_` icon at the top) and choose **Bash**.
2. Clone the repository and run the script. Pick a globally unique vault name of 3–24 letters, digits and hyphens:

   ```bash
   git clone https://github.com/Bharathreddyd3297/JulyGitleaks.git
   cd JulyGitleaks
   bash scripts/create-keyvault.sh kv-inventory-<yourname>
   ```

   To use a different region or resource group, set them first, for example `LOCATION=centralindia RESOURCE_GROUP=rg-my-demo bash scripts/create-keyvault.sh ...`.

3. Wait for `Done.` The script retries for up to 5 minutes while the new role assignment takes effect.

| Secret name | Value the script stores | Your own value |
|---|---|---|
| `db-password` | random 24-byte string | `DB_PASSWORD=...` |
| `stripe-api-key` | `sk_test_` + random | `STRIPE_API_KEY=...` |
| `github-token` | `ghp_` + random | `GITHUB_TOKEN=...` |
| `slack-webhook-url` | test webhook URL + random | `SLACK_WEBHOOK_URL=...` |
| `jwt-signing-key` | random 64-character hex | `JWT_SIGNING_KEY=...` |

To store a real value instead of a random one, set the variable in the right-hand column before you run the script. Never re-use a value that has leaked.

Existing secrets are kept when you run the script again. To replace all of them with new values (rotation), run it with `ROTATE=1`.

#### 5.8.1 Run it from a Windows laptop (PowerShell)

`scripts/create-keyvault.ps1` does the same as the Bash script. It needs Azure CLI (`winget install -e --id Microsoft.AzureCLI`).

```powershell
az login
cd JulyGitleaks
powershell -ExecutionPolicy Bypass -File .\scripts\create-keyvault.ps1 -KeyVaultName kv-inventory-<yourname>
```

| Bash script | PowerShell script |
|---|---|
| `bash scripts/create-keyvault.sh <name>` | `-KeyVaultName <name>` |
| second argument (app ID) | `-ServiceConnectionAppId <application-client-id>` |
| `RESOURCE_GROUP=...` / `LOCATION=...` | `-ResourceGroup ...` / `-Location ...` |
| `ROTATE=1` | `-Rotate` |
| `DB_PASSWORD=...` etc. | `$env:DB_PASSWORD = '...'`, or `-PromptForValues` to type each value (hidden; Enter = random) |

`-ExecutionPolicy Bypass` applies to this one run only. It avoids the `running scripts is disabled on this system` error.

> To do this in the browser instead: **Create a resource → Key Vault**, set **Permission model** to **Azure role-based access control**, then on the vault use **Access control (IAM) → Add role assignment → Key Vault Secrets Officer** for yourself, and **Objects → Secrets → + Generate/Import** for each secret above.

### 5.9 Create the service connection (browser)

1. In Azure DevOps, go to **Project settings → Service connections → New service connection**.
2. Select **Azure Resource Manager**, then **Next**.
3. Select **Workload identity federation (automatic)**, then fill in the form:
   - **Scope level:** Subscription. Select your subscription and the resource group `rg-inventory-demo`.
   - **Service connection name:** `sc-inventory-api`
   - Tick **Grant access permission to all pipelines**.
4. Select **Save**.
5. Open the new service connection and select **Manage App registration** (or **Manage identity**). Copy the **Application (client) ID**; you need it in the next step.

### 5.10 Give the pipeline permission to read secrets (script)

In Cloud Shell, run the script again with the Application (client) ID from 5.9:

```bash
bash scripts/create-keyvault.sh kv-inventory-<yourname> <application-client-id>
```

From a Windows laptop:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\create-keyvault.ps1 -KeyVaultName kv-inventory-<yourname> -ServiceConnectionAppId <application-client-id>
```

The script assigns **Key Vault Secrets User** to the service connection and keeps the existing secrets.

| Who | Role | Why |
|---|---|---|
| You | Key Vault Secrets Officer | Create and update secrets |
| Service connection (pipeline) | Key Vault Secrets User | Read secrets only |

Role assignments can take up to 5 minutes to take effect.

### 5.11 Check the secrets in the Key Vault

In Cloud Shell:

```bash
# list the secret names
az keyvault secret list --vault-name kv-inventory-<yourname> --query "[].name" -o tsv

# read one value (only do this on a screen nobody else can see)
az keyvault secret show --vault-name kv-inventory-<yourname> --name db-password --query value -o tsv
```

**Expected result:** the 5 names from the table in 5.8.

In the portal, the same list is under the vault's **Objects → Secrets**.

### 5.12 Update Pipeline 3 with your values

In **Repos → Files**, open `03-full-pipeline.yml` and select **Edit**:

```yaml
variables:
  azureServiceConnection: 'sc-inventory-api'
  keyVaultName: 'kv-inventory-<yourname>'
```

Select **Commit**.

Pipeline 3 reads the secrets with the `AzureKeyVault@2` task and passes them to the app as environment variables:

| Key Vault secret | Environment variable in the app |
|---|---|
| `db-password` | `DB_PASSWORD` |
| `stripe-api-key` | `STRIPE_API_KEY` |
| `github-token` | `GITHUB_TOKEN` |
| `slack-webhook-url` | `SLACK_WEBHOOK_URL` |
| `jwt-signing-key` | `JWT_SIGNING_KEY` |

To add a secret, create it in the vault and add a line under `env:` in the **Start app and check health** step, for example `NEW_SECRET: $(new-secret)`.

### 5.13 Remove the secrets from the code (browser)

In **Repos → Files**:

1. Open `remediation/config.py` and copy its whole content.
2. Open `app/config.py`, select **Edit**, replace all of its content with the copied text, and select **Commit**.
3. Open `remediation/requirements.txt` and copy it the same way over `app/requirements.txt`. Select **Commit**.
4. Open `.env` and select **⋮ → Delete → Commit**.
5. Open `deploy/id_rsa` and select **⋮ → Delete → Commit**.

### 5.14 Accept the old (rotated) secrets in Git history

Deleting a file does **not** remove it from Git history, so Gitleaks still fails. After every leaked secret has been replaced (5.8), record the old findings as a baseline. Run these commands on the Linux server:

```bash
git clone https://dev.azure.com/<organization>/<project>/_git/JulyGitleaks ado-repo
cd ado-repo
gitleaks git . --config .gitleaks.toml --redact \
  --report-format json --report-path gitleaks-baseline.json
git add gitleaks-baseline.json
git commit -m "Add gitleaks baseline for rotated secrets"
git push
```

When Git asks for a password, use a personal access token (PAT). Create one in Azure DevOps under **User settings → Personal access tokens**.

Pipeline 3 uses this baseline automatically. Any **new** secret still fails the scan.

> **NOTE:** For a real leak, also purge the secret from history with `git filter-repo` and force-push. Always rotate the secret at its provider first.

### 5.15 Run Pipeline 3: full pipeline

Open `03-full-pipeline` and select **Run pipeline**. On the first run, select **View → Permit** to let the pipeline use the service connection.

**Expected result:**

| Stage | Result |
|---|---|
| 1 – Gitleaks scan | Passed (`no leaks found`) |
| 2 – Build | Passed |
| 3 – Deploy with Key Vault secrets | Passed. The health check prints `"secrets_loaded": true` and `"status": "ok"` |

Secret values appear as `***` in the logs.

### 5.16 Block secrets from reaching main (browser)

1. Go to **Repos → Branches**. On `main` select **⋮ → Branch policies**.
2. Under **Build validation**, select **+**, choose `01-gitleaks-scan`, set **Policy requirement** to **Required**, and select **Save**.

**Result:** No pull request can merge into `main` unless the Gitleaks scan passes.

> Pipeline 1 has no baseline, so after 5.14 it still fails on the old secrets in history. Before you set this policy, either copy the `BASELINE` lines from `03-full-pipeline.yml` into `01-gitleaks-scan.yml`, or choose `03-full-pipeline` as the build validation pipeline.

---

## 6. Acceptance criteria

| # | Check | Pass condition |
|---|---|---|
| 1 | Linux scan (5.3) | 12 leaks, exit code 1 |
| 2 | Pipeline 1 (5.6) | Fails, and the report artifact is published |
| 3 | Pipeline 2 (5.7) | Scan fails, Build is skipped |
| 4 | Key Vault (5.11) | 5 secrets listed |
| 5 | Pipeline 3 after remediation (5.15) | All 3 stages pass |
| 6 | New secret committed after remediation | Scan fails again |

## 7. Response to a real secret leak

1. **Rotate** the secret at the provider immediately.
2. **Review** the provider's logs for misuse.
3. **Store** the new value in Key Vault (`ROTATE=1` with the new value set, or **+ New Version** on the secret in the portal).
4. **Remove** the secret from the code and from Git history.
5. **Record** the incident.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `unable to load gitleaks config` | Run the command from the repository root. The config path is `.gitleaks.toml`. |
| `Path does not exist ... gitleaks-report.json` | Gitleaks failed before it wrote the report. Check the error in the **Run gitleaks scan** step. |
| `No hosted parallelism has been purchased or granted` | Request the free grant at https://aka.ms/azpipelines-parallelism-request, or use a self-hosted agent. |
| Pipeline finds fewer secrets than the Linux scan | Make sure `fetchDepth: 0` is set on the checkout step. |
| Script: `VaultAlreadyExists` or name already in use | Vault names are global and a deleted vault keeps its name for 90 days. Pick another name, or purge it with `az keyvault purge --name <name>`. |
| Script: `AuthorizationFailed` on role assignment | You need Owner or User Access Administrator on the subscription or resource group. |
| Script: `could not set secret` | The role from step 3 has not taken effect yet. Wait 5 minutes and run the script again. |
| Key Vault step: `does not have secrets get/list permission` | Run 5.10 with the service connection's Application (client) ID. Wait 5 minutes, then run again. |
| Pipeline 3 asks for permission | Select **View → Permit** on the run page. |

## 9. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-10 | First release |
| 2.0 | 2026-12-10 | Simplified: public Gitleaks download, browser-based Azure set-up, 3 separate pipelines |
| 2.1 | 2026-12-11 | Paths for this repository (app at repo root); Key Vault set-up by script; custom rule for database URL passwords |
