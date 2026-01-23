# ElastiMail - Email Security Platform

A comprehensive email security platform built on Elasticsearch, providing threat detection, anomaly detection, and security analysis for email communications.

## Overview

ElastiMail syncs emails from Microsoft Outlook (via Graph API) into Elasticsearch with ECS-aligned mappings, enabling:

- **Detection Rules**: Pre-configured rules for phishing, spoofing, authentication failures, and more
- **ML Jobs**: Behavioral anomaly detection for unusual sender patterns
- **Vector Search**: Ready for RAG-based email search and similarity analysis
- **Security Enrichment**: SPF/DKIM/DMARC analysis, URL extraction, impersonation detection

## Prerequisites

- Docker and Docker Compose
- Azure Service Principal with Graph API permissions
- Elasticsearch cluster (8.x or later)
- Kibana with Security features enabled

## Quick Setup

### 1. Create Azure Service Principal

Create a service principal in Azure with the following permissions:

```bash
# Using Azure CLI
az ad sp create-for-rbac \
  --name "elastimail-service-principal" \
  --role "Mail.Read" \
  --scopes "/"
```

Or via Azure Portal:
1. Go to Azure Active Directory → App registrations
2. Create a new registration
3. Add API permissions: `Microsoft Graph` → `Mail.Read`
4. Create a client secret
5. Note down: Tenant ID, Client ID, and Client Secret

### 2. Configure Environment Variables

Create a `.env` file in the project root:

```bash
# Azure Configuration
AZURE_TENANT_ID=your-tenant-id
AZURE_CLIENT_ID=your-client-id
AZURE_CLIENT_SECRET=your-client-secret

# Elasticsearch Configuration
ELASTICSEARCH_HOST=https://your-cluster.es.io:9243
ELASTICSEARCH_API_KEY=your-api-key
# OR use username/password:
# ELASTICSEARCH_USERNAME=your-username
# ELASTICSEARCH_PASSWORD=your-password

# Index Configuration
ELASTICSEARCH_INDEX_NAME=outlook-emails

# Email Client (currently only 'outlook' supported)
EMAIL_CLIENT=outlook

# Optional: Enable ingest pipeline for enrichment (default: false for bulk ingest)
# ENABLE_INGEST_PIPELINE=false
```

### 3. Run with Docker Compose

```bash
# Build and run
docker-compose up --build

# Or run in detached mode
docker-compose up -d --build
```

The container will:
1. Create/update the Elasticsearch index with ECS-aligned mapping
2. Optionally set up the ingest pipeline (if `ENABLE_INGEST_PIPELINE=true`)
3. Sync emails from all users in your Azure tenant

### 4. Verify Setup

1. Check Elasticsearch indices:
   ```bash
   curl -X GET "${ELASTICSEARCH_HOST}/_cat/indices/outlook-emails?v" \
     -H "Authorization: ApiKey ${ELASTICSEARCH_API_KEY}"
   ```

2. View emails in Kibana:
   - Go to Kibana → Discover
   - Select index pattern: `outlook-emails`
   - Browse your email data

## Repository Structure

```
elastimail/
├── connector/
│   ├── graph_sync.py          # Microsoft Graph API email sync
│   └── requirements.txt       # Python dependencies
├── scripts/
│   ├── setup_email_mapping.py # Creates ECS-aligned index mapping
│   ├── setup_ingest_pipeline.py # Sets up enrichment pipeline
│   ├── email_enrichment_pipeline.json # Pipeline definition
│   └── entrypoint.sh          # Docker entrypoint script
├── rules/                     # Detection rules (TOML format)
│   ├── authentication/       # SPF/DKIM/DMARC failure rules
│   ├── content/              # Content-based threat detection
│   ├── security/             # Security-focused rules
│   └── anomalies/            # ML-based anomaly detection
├── ml-jobs/                  # Machine learning job definitions
│   └── *.json                # ML job configurations
├── docker-compose.yml        # Docker Compose configuration
├── Dockerfile                # Container image definition
└── README.md                 # This file
```

## Detection Rules

Pre-configured detection rules are available in the `rules/` directory:

- **Authentication Rules**: SPF/DKIM/DMARC failures
- **Content Rules**: Phishing keywords, suspicious URLs, sender domains
- **Security Rules**: Impersonation, excessive URLs, high risk scores
- **Anomaly Rules**: ML-based behavioral anomalies

Import rules via Kibana Security → Rules → Import, or use the Elastic API.

## ML Jobs

Machine learning jobs for anomaly detection:

- `email_anomaly_detection.json` - Unusual send times
- `email_sender_volume_spike.json` - Volume spikes per sender
- `email_rare_sender.json` - New/rare sender detection
- `email_geo_anomaly.json` - Geographic anomalies

Deploy via Kibana Machine Learning → Jobs, or use the Elastic API.

## Data Structure

Emails are indexed with ECS-aligned fields:

- `email.*` - Email-specific fields (from, to, subject, body, headers)
- `event.*` - Event metadata (dataset, category, type, action)
- `source.*` - Source system information
- `email_security.*` - Security enrichment (authentication, spam, TLS, routing)
- `risk.*` - Risk scoring
- `ml.*` - ML anomaly detection results

See your Elasticsearch mapping for complete field definitions.

## Troubleshooting

### Emails Not Syncing

- Verify Azure credentials in `.env`
- Check service principal has `Mail.Read` permission
- Review container logs: `docker-compose logs email-sync`

### Mapping Errors

- Delete the index and re-run: `docker-compose up --build`
- Check Elasticsearch version compatibility (requires 8.x+)

### Authentication Failures

- Verify Elasticsearch credentials in `.env`
- Check API key has `manage` permissions for indices
- Ensure cluster is accessible from Docker network

## License

_(To be determined)_

## Author

Marcus Jeffes
