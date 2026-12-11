#!/usr/bin/env bash
# =====================================================================
#  Creates the Azure Key Vault used by 03-full-pipeline.yml and adds
#  the 5 secrets that the pipeline reads.
#
#  Run it in Azure Cloud Shell (Bash), or in any Linux shell that has
#  Azure CLI and openssl, after `az login`.
#
#  Usage:
#    ./scripts/create-keyvault.sh <key-vault-name> [service-connection-app-id]
#
#    <key-vault-name>             Globally unique, 3-24 characters:
#                                 letters, digits and hyphens.
#    [service-connection-app-id]  Optional. The Application (client) ID of
#                                 the Azure DevOps service connection. When
#                                 given, the pipeline gets read-only access
#                                 to the secrets (Key Vault Secrets User).
#
#  Optional environment variables:
#    RESOURCE_GROUP   default: rg-inventory-demo
#    LOCATION         default: eastus
#    DB_PASSWORD, STRIPE_API_KEY, GITHUB_TOKEN, SLACK_WEBHOOK_URL,
#    JWT_SIGNING_KEY  Use your own value for that secret. Any secret
#                     not set here gets a new random test value.
#    ROTATE=1         Replace secrets that already exist (rotation).
#                     Without it, existing secrets are kept.
#
#  Running the script again is safe. It re-uses the resource group,
#  the vault, the role assignments and the existing secrets.
# =====================================================================
set -euo pipefail

KEY_VAULT_NAME="${1:?Usage: $0 <key-vault-name> [service-connection-app-id]}"
SC_APP_ID="${2:-}"
RESOURCE_GROUP="${RESOURCE_GROUP:-rg-inventory-demo}"
LOCATION="${LOCATION:-eastus}"

TMP_FILE="$(mktemp)"
chmod 600 "$TMP_FILE"
trap 'rm -f "$TMP_FILE"' EXIT

# --- helpers ---------------------------------------------------------

# assign_role <object-id> <User|ServicePrincipal> <role name>
assign_role() {
  local object_id="$1" principal_type="$2" role="$3" count
  count="$(az role assignment list --scope "$VAULT_ID" --role "$role" \
            --query "length([?principalId=='$object_id'])" --output tsv)"
  if [ "$count" = "0" ]; then
    az role assignment create --scope "$VAULT_ID" --role "$role" \
      --assignee-object-id "$object_id" --assignee-principal-type "$principal_type" \
      --output none
    echo "    assigned '$role'"
  else
    echo "    '$role' already assigned"
  fi
}

# set_secret <name> <value>
# Retries for up to 5 minutes, because a new role assignment takes
# a few minutes to take effect. The value is passed in a file, not on
# the command line, so it does not show up in the process list.
set_secret() {
  local name="$1" value="$2" attempt
  if [ "${ROTATE:-0}" != "1" ] && az keyvault secret show --vault-name "$KEY_VAULT_NAME" \
       --name "$name" --output none 2>/dev/null; then
    echo "    $name (exists, kept - set ROTATE=1 to replace it)"
    return 0
  fi
  printf '%s' "$value" > "$TMP_FILE"
  for attempt in $(seq 1 30); do
    if az keyvault secret set --vault-name "$KEY_VAULT_NAME" --name "$name" \
         --file "$TMP_FILE" --encoding utf-8 --output none 2>/dev/null; then
      echo "    $name"
      : > "$TMP_FILE"
      return 0
    fi
    echo "    waiting for permissions to take effect ($attempt/30)..."
    sleep 10
  done
  echo "ERROR: could not set secret '$name'. Check your role on the vault." >&2
  return 1
}

# --- 1. Resource group -----------------------------------------------
echo "==> Subscription: $(az account show --query name --output tsv)"
echo "==> Resource group: $RESOURCE_GROUP ($LOCATION)"
az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --output none

# --- 2. Key Vault (Azure RBAC permission model) ----------------------
echo "==> Key Vault: $KEY_VAULT_NAME"
if az keyvault show --name "$KEY_VAULT_NAME" --resource-group "$RESOURCE_GROUP" --output none 2>/dev/null; then
  echo "    already exists, re-using it"
else
  az keyvault create --name "$KEY_VAULT_NAME" --resource-group "$RESOURCE_GROUP" \
    --location "$LOCATION" --sku standard --enable-rbac-authorization true \
    --output none
  echo "    created"
fi
VAULT_ID="$(az keyvault show --name "$KEY_VAULT_NAME" --resource-group "$RESOURCE_GROUP" --query id --output tsv)"

# --- 3. You: Key Vault Secrets Officer (create and update secrets) ---
echo "==> Role for you"
MY_OBJECT_ID="$(az ad signed-in-user show --query id --output tsv)"
assign_role "$MY_OBJECT_ID" User "Key Vault Secrets Officer"

# --- 4. Pipeline: Key Vault Secrets User (read secrets only) ---------
if [ -n "$SC_APP_ID" ]; then
  echo "==> Role for the pipeline service connection ($SC_APP_ID)"
  SC_OBJECT_ID="$(az ad sp show --id "$SC_APP_ID" --query id --output tsv)"
  assign_role "$SC_OBJECT_ID" ServicePrincipal "Key Vault Secrets User"
else
  echo "==> No service connection app ID given: skipping the pipeline role."
  echo "    Run the script again with the app ID once the service connection exists."
fi

# --- 5. Secrets (names must match 03-full-pipeline.yml) --------------
echo "==> Secrets"
set_secret db-password       "${DB_PASSWORD:-$(openssl rand -base64 24)}"
set_secret stripe-api-key    "${STRIPE_API_KEY:-sk_test_$(openssl rand -hex 16)}"
set_secret github-token      "${GITHUB_TOKEN:-ghp_$(openssl rand -hex 18)}"
set_secret slack-webhook-url "${SLACK_WEBHOOK_URL:-https://hooks.slack.com/services/TDEMO/BDEMO/$(openssl rand -hex 12)}"
set_secret jwt-signing-key   "${JWT_SIGNING_KEY:-$(openssl rand -hex 32)}"

echo
echo "Done. Secrets in $KEY_VAULT_NAME:"
az keyvault secret list --vault-name "$KEY_VAULT_NAME" --query "[].name" --output tsv
echo
echo "Vault URI: $(az keyvault show --name "$KEY_VAULT_NAME" --query properties.vaultUri --output tsv)"
echo "Set keyVaultName: '$KEY_VAULT_NAME' in 03-full-pipeline.yml."
