#!/bin/bash
set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  ElastiMail Email Security Platform${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

       # Function to setup mapping
       setup_mapping() {
           echo ""
           echo -e "${YELLOW}Setting up Elasticsearch index mapping...${NC}"

           # Get index name from environment or use default
           INDEX_NAME="${ELASTICSEARCH_INDEX_NAME:-outlook-emails}"

           # Get embedding dimensions from environment or use default
           EMBEDDING_DIMS="${EMBEDDING_DIMS:-1536}"

           echo -e "${BLUE}Index name: ${INDEX_NAME}${NC}"
           echo -e "${BLUE}Embedding dimensions: ${EMBEDDING_DIMS}${NC}"

           # Determine .env file path
           ENV_FILE="/app/.env"
           if [ -f "$ENV_FILE" ]; then
               # Run mapping setup script with env file
               if python scripts/setup_email_mapping.py \
                   --index-name "$INDEX_NAME" \
                   --embedding-dims "$EMBEDDING_DIMS" \
                   --env-file "$ENV_FILE"; then
                   echo -e "${GREEN}✓ Mapping setup complete${NC}"
                   return 0
               else
                   echo -e "${RED}✗ Mapping setup failed${NC}"
                   return 1
               fi
           else
               # Run mapping setup script without env file (uses system env)
               if python scripts/setup_email_mapping.py \
                   --index-name "$INDEX_NAME" \
                   --embedding-dims "$EMBEDDING_DIMS"; then
                   echo -e "${GREEN}✓ Mapping setup complete${NC}"
                   return 0
               else
                   echo -e "${RED}✗ Mapping setup failed${NC}"
                   return 1
               fi
           fi
       }

       # Function to setup ingest pipeline
       setup_pipeline() {
           echo ""
           echo -e "${YELLOW}Setting up Elasticsearch ingest pipeline...${NC}"

           # Get pipeline name from environment or use default
           PIPELINE_NAME="${ELASTICSEARCH_PIPELINE:-email-enrichment}"

           echo -e "${BLUE}Pipeline name: ${PIPELINE_NAME}${NC}"

           # Determine .env file path
           ENV_FILE="/app/.env"
           if [ -f "$ENV_FILE" ]; then
               # Run pipeline setup script with env file
               if python scripts/setup_ingest_pipeline.py \
                   --pipeline-name "$PIPELINE_NAME" \
                   --env-file "$ENV_FILE"; then
                   echo -e "${GREEN}✓ Pipeline setup complete${NC}"
                   return 0
               else
                   echo -e "${RED}✗ Pipeline setup failed${NC}"
                   return 1
               fi
           else
               # Run pipeline setup script without env file (uses system env)
               if python scripts/setup_ingest_pipeline.py \
                   --pipeline-name "$PIPELINE_NAME"; then
                   echo -e "${GREEN}✓ Pipeline setup complete${NC}"
                   return 0
               else
                   echo -e "${RED}✗ Pipeline setup failed${NC}"
                   return 1
               fi
           fi
       }

# Function to run email sync
run_sync() {
    echo ""
    echo -e "${YELLOW}Starting email sync...${NC}"
    echo -e "${BLUE}Using sync script: ${SYNC_SCRIPT}${NC}"
    echo ""
    
    # Determine .env file path
    ENV_FILE="/app/.env"
    if [ -f "$ENV_FILE" ]; then
        # Run the sync script with --once flag and env file
        python "$SYNC_SCRIPT" --once --env-file "$ENV_FILE"
    else
        # Run the sync script with --once flag (uses system env)
        python "$SYNC_SCRIPT" --once
    fi
}

# Main execution
main() {
    # Determine email client from environment variable (defaults to outlook)
    EMAIL_CLIENT="${EMAIL_CLIENT:-outlook}"
    
    case $EMAIL_CLIENT in
        outlook)
            SYNC_SCRIPT="connector/graph_sync.py"
            echo -e "${GREEN}✓ Using Outlook${NC}"
            ;;
        gmail)
            echo -e "${RED}Gmail support coming soon!${NC}"
            exit 1
            ;;
        exchange)
            echo -e "${RED}Exchange On-Premises support coming soon!${NC}"
            exit 1
            ;;
        *)
            echo -e "${RED}Invalid EMAIL_CLIENT: $EMAIL_CLIENT${NC}"
            echo -e "${YELLOW}Valid options: outlook, gmail, exchange${NC}"
            exit 1
            ;;
    esac
    
    # Setup mapping
    if ! setup_mapping; then
        echo -e "${RED}Failed to setup mapping. Exiting.${NC}"
        exit 1
    fi
    
    # Setup ingest pipeline (optional - skip for bulk ingest, enable later for data streams)
    if [ "${ENABLE_INGEST_PIPELINE:-false}" = "true" ]; then
        if ! setup_pipeline; then
            echo -e "${YELLOW}Warning: Pipeline setup failed, continuing without enrichment${NC}"
        fi
    else
        echo -e "${BLUE}ℹ Skipping ingest pipeline setup (bulk ingest mode)${NC}"
        echo -e "${BLUE}  Set ENABLE_INGEST_PIPELINE=true to enable enrichment${NC}"
    fi
    
    # Run sync
    run_sync
}

# Run main function
main
