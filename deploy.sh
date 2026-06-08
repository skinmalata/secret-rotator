#!/bin/bash
set -e

echo "=== Secret Rotator Deployment ==="
echo ""

PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-$(gcloud config get-value project)}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="secret-rotator"

if [ -z "$PROJECT_ID" ] || [ "$PROJECT_ID" = "(unset)" ]; then
  echo "ERROR: No GCP project set."
  echo "  export GOOGLE_CLOUD_PROJECT=your-project-id"
  echo "  or: gcloud config set project your-project-id"
  exit 1
fi

echo "Project: $PROJECT_ID"
echo "Region:  $REGION"
echo "Service: $SERVICE_NAME"
echo ""

echo "Enabling required APIs..."
gcloud services enable \
  cloudrun.googleapis.com \
  secretmanager.googleapis.com \
  aiplatform.googleapis.com \
  --project="$PROJECT_ID"

echo "Building and deploying to Cloud Run..."
gcloud run deploy "$SERVICE_NAME" \
  --source . \
  --region="$REGION" \
  --allow-unauthenticated \
  --set-env-vars="GCP_PROJECT_ID=$PROJECT_ID,GEMINI_MODEL=gemini-2.5-pro,GITLAB_URL=https://gitlab.com,LOG_LEVEL=INFO" \
  --set-secrets="GITLAB_TOKEN=gitlab-token:latest" \
  --memory="1Gi" \
  --cpu="1" \
  --min-instances="0" \
  --max-instances="10" \
  --concurrency="80" \
  --timeout="300"

echo ""
echo "Deploy complete! Run this to get the URL:"
echo "  gcloud run services describe $SERVICE_NAME --region=$REGION --format='value(status.url)'"
