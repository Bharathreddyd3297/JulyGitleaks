<#
.SYNOPSIS
    Creates the Azure Key Vault used by 03-full-pipeline.yml and adds the
    5 secrets that the pipeline reads. PowerShell version of create-keyvault.sh.

.DESCRIPTION
    Runs on Windows PowerShell 5.1 or PowerShell 7, using Azure CLI (az).
    Run `az login` first.

    The script:
      1. creates the resource group
      2. creates the Key Vault with the Azure RBAC permission model
      3. gives you "Key Vault Secrets Officer" (create and update secrets)
      4. optionally gives the pipeline service connection "Key Vault Secrets User"
      5. adds the 5 secrets

    Running it again is safe. It re-uses the resource group, the vault, the
    role assignments and the existing secrets (unless -Rotate is given).

.PARAMETER KeyVaultName
    Globally unique, 3-24 characters: letters, digits and hyphens.

.PARAMETER ServiceConnectionAppId
    Optional. The Application (client) ID of the Azure DevOps service
    connection. When given, the pipeline gets read-only access to the secrets.

.PARAMETER ResourceGroup
    Default: rg-inventory-demo

.PARAMETER Location
    Default: eastus

.PARAMETER Rotate
    Replace secrets that already exist. Without it, existing secrets are kept.

.PARAMETER PromptForValues
    Ask for each secret value (input is hidden). Press Enter on a prompt to
    use a random test value instead. Without this switch, the values come
    from the environment variables DB_PASSWORD, STRIPE_API_KEY, GITHUB_TOKEN,
    SLACK_WEBHOOK_URL and JWT_SIGNING_KEY, or are random if those are not set.

.EXAMPLE
    .\scripts\create-keyvault.ps1 -KeyVaultName kv-inventory-yourname

.EXAMPLE
    .\scripts\create-keyvault.ps1 -KeyVaultName kv-inventory-yourname -ServiceConnectionAppId 00000000-0000-0000-0000-000000000000

.EXAMPLE
    .\scripts\create-keyvault.ps1 -KeyVaultName kv-inventory-yourname -PromptForValues -Rotate
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$')]
    [string]$KeyVaultName,

    [string]$ServiceConnectionAppId = '',
    [string]$ResourceGroup = 'rg-inventory-demo',
    [string]$Location = 'eastus',
    [switch]$Rotate,
    [switch]$PromptForValues
)

# Native commands (az) report failure through $LASTEXITCODE, which is checked
# after every call. 'Stop' is not used because Windows PowerShell 5.1 turns
# any az warning on stderr into a terminating error.
$ErrorActionPreference = 'Continue'

# --- helpers ---------------------------------------------------------

function Stop-WithError([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

function Get-RandomBytes([int]$Count) {
    $bytes = New-Object byte[] $Count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ,$bytes
}

function Get-RandomHex([int]$Bytes) {
    return ([System.BitConverter]::ToString((Get-RandomBytes $Bytes)) -replace '-', '').ToLower()
}

function Get-RandomBase64([int]$Bytes) {
    return [System.Convert]::ToBase64String((Get-RandomBytes $Bytes))
}

# Value for one secret: prompt (hidden), then environment variable, then random.
function Get-SecretValue([string]$EnvName, [string]$RandomValue) {
    if ($PromptForValues) {
        $secure = Read-Host -AsSecureString "    Value for $EnvName (Enter = random test value)"
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $typed = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if ($typed) { return $typed }
    }
    $fromEnv = [System.Environment]::GetEnvironmentVariable($EnvName)
    if ($fromEnv) { return $fromEnv }
    return $RandomValue
}

function Set-RoleAssignment([string]$ObjectId, [string]$PrincipalType, [string]$Role) {
    # Filter in PowerShell, not in a JMESPath query: az is a batch file
    # (az.cmd) on Windows, and cmd.exe breaks on parentheses in arguments.
    $principalIds = @(az role assignment list --scope $vaultId --role $Role `
        --query "[].principalId" --output tsv)
    if ($LASTEXITCODE -ne 0) { Stop-WithError "could not list role assignments on the vault." }
    if ($principalIds -notcontains $ObjectId) {
        az role assignment create --scope $vaultId --role $Role `
            --assignee-object-id $ObjectId --assignee-principal-type $PrincipalType --output none
        if ($LASTEXITCODE -ne 0) {
            Stop-WithError "could not assign '$Role'. You need Owner or User Access Administrator."
        }
        Write-Host "    assigned '$Role'"
    } else {
        Write-Host "    '$Role' already assigned"
    }
}

# Retries for up to 5 minutes, because a new role assignment takes a few
# minutes to take effect. The value is passed in a temporary file, not on the
# command line, so it does not show up in the process list or break on
# characters such as & or | that cmd.exe (az.cmd) would interpret.
function Set-VaultSecret([string]$Name, [string]$EnvName, [string]$RandomValue) {
    if (-not $Rotate) {
        az keyvault secret show --vault-name $KeyVaultName --name $Name --output none 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "    $Name (exists, kept - use -Rotate to replace it)"
            return
        }
    }
    $value = Get-SecretValue $EnvName $RandomValue
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tmp, $value, (New-Object System.Text.UTF8Encoding $false))
        for ($attempt = 1; $attempt -le 30; $attempt++) {
            az keyvault secret set --vault-name $KeyVaultName --name $Name `
                --file $tmp --encoding utf-8 --output none 2>$null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "    $Name"
                return
            }
            Write-Host "    waiting for permissions to take effect ($attempt/30)..."
            Start-Sleep -Seconds 10
        }
        Stop-WithError "could not set secret '$Name'. Check your role on the vault."
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

# --- 0. Azure CLI and login ------------------------------------------
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    Stop-WithError "Azure CLI (az) is not installed. Install it with: winget install -e --id Microsoft.AzureCLI"
}
$subscription = az account show --query name --output tsv 2>$null
if ($LASTEXITCODE -ne 0) { Stop-WithError "not logged in. Run 'az login' first." }
Write-Host "==> Subscription: $subscription"

# --- 1. Resource group -----------------------------------------------
Write-Host "==> Resource group: $ResourceGroup ($Location)"
az group create --name $ResourceGroup --location $Location --output none
if ($LASTEXITCODE -ne 0) { Stop-WithError "could not create resource group '$ResourceGroup'." }

# --- 2. Key Vault (Azure RBAC permission model) ----------------------
Write-Host "==> Key Vault: $KeyVaultName"
az keyvault show --name $KeyVaultName --resource-group $ResourceGroup --output none 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "    already exists, re-using it"
} else {
    az keyvault create --name $KeyVaultName --resource-group $ResourceGroup `
        --location $Location --sku standard --enable-rbac-authorization true --output none
    if ($LASTEXITCODE -ne 0) {
        Stop-WithError "could not create the vault. The name may be taken (also by a deleted vault, for 90 days)."
    }
    Write-Host "    created"
}
$vaultId = az keyvault show --name $KeyVaultName --resource-group $ResourceGroup --query id --output tsv

# --- 3. You: Key Vault Secrets Officer (create and update secrets) ---
Write-Host "==> Role for you"
$myObjectId = az ad signed-in-user show --query id --output tsv
if ($LASTEXITCODE -ne 0 -or -not $myObjectId) { Stop-WithError "could not read your user ID. Log in with a user account (az login)." }
Set-RoleAssignment $myObjectId 'User' 'Key Vault Secrets Officer'

# --- 4. Pipeline: Key Vault Secrets User (read secrets only) ---------
if ($ServiceConnectionAppId) {
    Write-Host "==> Role for the pipeline service connection ($ServiceConnectionAppId)"
    $scObjectId = az ad sp show --id $ServiceConnectionAppId --query id --output tsv
    if ($LASTEXITCODE -ne 0 -or -not $scObjectId) {
        Stop-WithError "no service principal found for app ID '$ServiceConnectionAppId'."
    }
    Set-RoleAssignment $scObjectId 'ServicePrincipal' 'Key Vault Secrets User'
} else {
    Write-Host "==> No -ServiceConnectionAppId given: skipping the pipeline role."
    Write-Host "    Run the script again with it once the service connection exists."
}

# --- 5. Secrets (names must match 03-full-pipeline.yml) --------------
Write-Host "==> Secrets"
Set-VaultSecret 'db-password'       'DB_PASSWORD'       (Get-RandomBase64 24)
Set-VaultSecret 'stripe-api-key'    'STRIPE_API_KEY'    ('sk_test_' + (Get-RandomHex 16))
Set-VaultSecret 'github-token'      'GITHUB_TOKEN'      ('ghp_' + (Get-RandomHex 18))
Set-VaultSecret 'slack-webhook-url' 'SLACK_WEBHOOK_URL' ('https://hooks.slack.com/services/TDEMO/BDEMO/' + (Get-RandomHex 12))
Set-VaultSecret 'jwt-signing-key'   'JWT_SIGNING_KEY'   (Get-RandomHex 32)

Write-Host ""
Write-Host "Done. Secrets in ${KeyVaultName}:"
az keyvault secret list --vault-name $KeyVaultName --query "[].name" --output tsv
Write-Host ""
Write-Host "Vault URI: $(az keyvault show --name $KeyVaultName --query properties.vaultUri --output tsv)"
Write-Host "Set keyVaultName: '$KeyVaultName' in 03-full-pipeline.yml."
