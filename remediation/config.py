"""
Secure configuration loader - replaces app/config.py during remediation.

Resolution order for every setting:
  1. Environment variable (injected by the Azure Pipeline from Key Vault)
  2. Azure Key Vault, read at runtime with DefaultAzureCredential
     (managed identity on Azure, `az login` on a workstation)

No secret value is stored in source control.
"""
import os

# Environment variable name  ->  Key Vault secret name
_SECRETS = {
    "DB_PASSWORD": "db-password",
    "AWS_ACCESS_KEY_ID": "aws-access-key-id",
    "AWS_SECRET_ACCESS_KEY": "aws-secret-access-key",
    "STRIPE_API_KEY": "stripe-api-key",
    "GITHUB_TOKEN": "github-token",
    "SLACK_WEBHOOK_URL": "slack-webhook-url",
    "JWT_SIGNING_KEY": "jwt-signing-key",
}

DB_HOST = os.getenv("DB_HOST", "inventory-db.internal")
DB_USER = os.getenv("DB_USER", "inventory_admin")

_vault_client = None


def _vault():
    global _vault_client
    if _vault_client is None:
        vault_url = os.getenv("KEY_VAULT_URL")
        if not vault_url:
            return None
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient

        _vault_client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
    return _vault_client


def _resolve(env_name, kv_name):
    value = os.getenv(env_name)
    if value:
        return value
    client = _vault()
    if client is None:
        return None
    return client.get_secret(kv_name).value


for _env_name, _kv_name in _SECRETS.items():
    globals()[_env_name] = _resolve(_env_name, _kv_name)

DATABASE_URL = f"postgresql://{DB_USER}@{DB_HOST}:5432/inventory" if DB_PASSWORD else None  # noqa: F821
