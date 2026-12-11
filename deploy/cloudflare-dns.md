# Cloudflare DNS Setup — mm.toormai.com

## Overview

Cloud Run gives you a `*.run.app` URL after the first deploy.
You then map `mm.toormai.com` to it via a Cloudflare CNAME.

## Steps

### 1. Get your Cloud Run URL

After GitHub Actions deploys for the first time, the workflow logs show:

```
✅ Deployed: https://midnight-monkey-XXXXXXXX-el.a.run.app
```

Copy that full URL.

### 2. Add a custom domain in Cloud Run

1. Go to → https://console.cloud.google.com/run
2. Click **midnight-monkey** service
3. Click **Custom Domains** tab → **Add Mapping**
4. Enter: `mm.toormai.com`
5. Cloud Run will show you one or two DNS records to add, e.g.:

   | Type  | Name | Value                     |
   |-------|------|---------------------------|
   | CNAME | mm   | ghs.googlehosted.com      |

   (Exact values come from the console — use those, not these.)

### 3. Add records in Cloudflare

1. Log in to Cloudflare → toormai.com → **DNS**
2. Click **Add record**:

   | Type  | Name | Target                | Proxy status |
   |-------|------|-----------------------|--------------|
   | CNAME | mm   | ghs.googlehosted.com  | **DNS only** ☁️→🌫️ |

   > ⚠️ Set to **DNS only (grey cloud)**, NOT proxied (orange cloud).
   > Cloud Run manages its own TLS/SSL. Cloudflare proxy on top causes
   > certificate conflicts and 525 errors.

3. Click **Save**.

### 4. Verify propagation

```bash
dig mm.toormai.com CNAME
# Should return: ghs.googlehosted.com
```

SSL certificate is auto-provisioned by Google within ~15 minutes.

### 5. Test

```bash
curl -I https://mm.toormai.com/healthz
# HTTP/2 200
```

## Cloud Scheduler (auto-collector)

After the first deploy, update the Cloud Scheduler job with the collector
Cloud Run Job's execution URI:

```bash
gcloud scheduler jobs update http mm-run-collectors \
  --uri="https://REGION-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/PROJECT_ID/jobs/mm-run-collectors:run" \
  --oauth-service-account-email="mm-cloudrun@PROJECT_ID.iam.gserviceaccount.com" \
  --location=REGION \
  --project=PROJECT_ID
```

Replace `PROJECT_ID` and `REGION` with your values.

## Cost estimate (monthly)

| Resource                    | Tier          | Est. cost |
|-----------------------------|---------------|-----------|
| Cloud Run (web, 0 min inst) | Per request   | ~$0–2     |
| Cloud Run Jobs (collectors) | 4×/day × 5m  | ~$1       |
| Cloud SQL db-f1-micro       | Always on     | ~$9       |
| Artifact Registry           | ~1 GB images  | ~$0.10    |
| Secret Manager              | Minimal calls | ~$0       |
| Cloud Scheduler             | 4 jobs/day    | Free tier |
| **Total**                   |               | **~$10–12/month** |
