#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Midnight Monkey — One-time GCP project bootstrap
#
# Run this ONCE from your local machine (requires gcloud CLI + billing account).
# After this, GitHub Actions handles all future deploys automatically.
#
# Usage:
#   chmod +x deploy/gcp-setup.sh
#   ./deploy/gcp-setup.sh
# ---------------------------------------------------------------------------
set -euo pipefail

# ── Config — edit these before running ──────────────────────────────────────
PROJECT_ID="midnight-monkey-ti"          # GCP project ID (must be globally unique)
REGION="asia-south1"                     # Mumbai — closest to India
BILLING_ACCOUNT="019621-832BBF-7FBDDD"                       # Run: gcloud billing accounts list
DB_PASSWORD="$(openssl rand -base64 32)" # Auto-generated; saved to Secret Manager
GITHUB_REPO="CovertlyOvert/midnight-monkey"
DOMAIN="mm.toormai.com"
# ─────────────────────────────────────────────────────────────────────────────

echo "=== Creating GCP project: $PROJECT_ID ==="
gcloud projects create "$PROJECT_ID" --name="Midnight Monkey TI"

if [[ -n "$BILLING_ACCOUNT" ]]; then
  gcloud billing projects link "$PROJECT_ID" --billing-account="$BILLING_ACCOUNT"
else
  echo "⚠️  No billing account set. Run:"
  echo "    gcloud billing accounts list"
  echo "    Then: gcloud billing projects link $PROJECT_ID --billing-account=<ID>"
  echo "    Billing is required for Cloud SQL and Cloud Run."
fi

gcloud config set project "$PROJECT_ID"

echo "=== Enabling APIs ==="
gcloud services enable \
  run.googleapis.com \
  sqladmin.googleapis.com \
  secretmanager.googleapis.com \
  artifactregistry.googleapis.com \
  cloudscheduler.googleapis.com \
  vpcaccess.googleapis.com \
  servicenetworking.googleapis.com \
  --project="$PROJECT_ID"

echo "=== Creating Artifact Registry ==="
gcloud artifacts repositories create midnight-monkey \
  --repository-format=docker \
  --location="$REGION" \
  --description="Midnight Monkey container images" \
  --project="$PROJECT_ID"

echo "=== Creating Cloud SQL (Postgres 16, db-f1-micro ~\$9/month) ==="
gcloud sql instances create mm-db \
  --database-version=POSTGRES_16 \
  --tier=db-f1-micro \
  --region="$REGION" \
  --storage-type=SSD \
  --storage-size=10GB \
  --storage-auto-increase \
  --backup-start-time=02:00 \
  --maintenance-window-day=SUN \
  --maintenance-window-hour=3 \
  --project="$PROJECT_ID"

gcloud sql databases create midnight_monkey \
  --instance=mm-db \
  --project="$PROJECT_ID"

gcloud sql users create mm \
  --instance=mm-db \
  --password="$DB_PASSWORD" \
  --project="$PROJECT_ID"

echo "=== Storing secrets in Secret Manager ==="
echo -n "$DB_PASSWORD" | gcloud secrets create mm-db-password \
  --data-file=- \
  --project="$PROJECT_ID"

# Full DATABASE_URL for Cloud SQL via Unix socket (used by Cloud Run)
DB_URL="postgresql+asyncpg://mm:${DB_PASSWORD}@/midnight_monkey?host=/cloudsql/${PROJECT_ID}:${REGION}:mm-db"
echo -n "$DB_URL" | gcloud secrets create mm-database-url \
  --data-file=- \
  --project="$PROJECT_ID"

# Placeholder secrets — update these via GCP Console or gcloud after setup
echo -n "REPLACE_WITH_ANTHROPIC_KEY" | gcloud secrets create mm-anthropic-api-key \
  --data-file=- \
  --project="$PROJECT_ID"

echo -n "REPLACE_WITH_GITHUB_TOKEN" | gcloud secrets create mm-github-token \
  --data-file=- \
  --project="$PROJECT_ID"

# Generate a random secret key for the app
SECRET_KEY="$(openssl rand -base64 48)"
echo -n "$SECRET_KEY" | gcloud secrets create mm-secret-key \
  --data-file=- \
  --project="$PROJECT_ID"

echo "=== Creating service account for Cloud Run ==="
gcloud iam service-accounts create mm-cloudrun \
  --display-name="Midnight Monkey Cloud Run SA" \
  --project="$PROJECT_ID"

SA="mm-cloudrun@${PROJECT_ID}.iam.gserviceaccount.com"

# Grant Cloud SQL access
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$SA" \
  --role="roles/cloudsql.client"

# Grant Secret Manager read
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$SA" \
  --role="roles/secretmanager.secretAccessor"

echo "=== Creating service account for GitHub Actions CI/CD ==="
gcloud iam service-accounts create mm-github-actions \
  --display-name="Midnight Monkey GitHub Actions SA" \
  --project="$PROJECT_ID"

GH_SA="mm-github-actions@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$GH_SA" \
  --role="roles/run.admin"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$GH_SA" \
  --role="roles/artifactregistry.writer"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$GH_SA" \
  --role="roles/iam.serviceAccountUser"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$GH_SA" \
  --role="roles/cloudsql.admin"

# Export the key for GitHub Actions
gcloud iam service-accounts keys create /tmp/mm-github-actions-key.json \
  --iam-account="$GH_SA" \
  --project="$PROJECT_ID"

echo "=== Setting up Cloud Scheduler for periodic collectors ==="
# Runs collectors every 6 hours
gcloud scheduler jobs create http mm-run-collectors \
  --schedule="0 */6 * * *" \
  --uri="https://mm-run-collectors-HASH-${REGION}.a.run.app/run" \
  --http-method=POST \
  --location="$REGION" \
  --project="$PROJECT_ID" \
  --description="Trigger Midnight Monkey collector job every 6 hours" || true
  # (URI will be updated after first Cloud Run Job deploy)

echo ""
echo "========================================================"
echo "✅  GCP setup complete!"
echo ""
echo "DB Password stored in Secret Manager: mm-db-password"
echo ""
echo "Next steps:"
echo "  1. Add GitHub Actions secrets in your repo settings:"
echo "     https://github.com/$GITHUB_REPO/settings/secrets/actions"
echo ""
echo "     GCP_PROJECT_ID  = $PROJECT_ID"
echo "     GCP_REGION      = $REGION"
echo "     GCP_SA_KEY      = \$(cat /tmp/mm-github-actions-key.json | base64)"
echo "          (delete /tmp/mm-github-actions-key.json after copying)"
echo ""
echo "  2. Update placeholder secrets in GCP Console:"
echo "     • mm-anthropic-api-key  → your Anthropic API key"
echo "     • mm-github-token       → your GitHub PAT (read:repo)"
echo ""
echo "  3. Push to main to trigger the first deploy."
echo ""
echo "  4. After first deploy, add custom domain in Cloud Run console:"
echo "     https://console.cloud.google.com/run"
echo "     → midnight-monkey service → Custom Domains → Add: $DOMAIN"
echo "     Then add the CNAME record it gives you to Cloudflare."
echo "========================================================"
