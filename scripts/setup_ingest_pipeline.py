#!/usr/bin/env python3
"""
Setup Elasticsearch Ingest Pipeline for Email Enrichment

This script creates the email enrichment ingest pipeline that:
- Parses authentication results from headers
- Extracts source IPs from Received headers
- Enriches with GeoIP data
- Extracts URLs from email body
- Detects impersonation attempts
- Calculates risk scores

Usage:
    python scripts/setup_ingest_pipeline.py [--pipeline-name PIPELINE_NAME]
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from elasticsearch import AsyncElasticsearch

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


async def setup_ingest_pipeline(
    es_client: AsyncElasticsearch,
    pipeline_name: str = "email-enrichment"
) -> bool:
    """
    Create or update the email enrichment ingest pipeline.
    
    Args:
        es_client: Elasticsearch async client
        pipeline_name: Name of the ingest pipeline
    
    Returns:
        True if successful, False otherwise
    """
    try:
        # Load pipeline definition
        pipeline_path = Path(__file__).parent / "email_enrichment_pipeline.json"
        if not pipeline_path.exists():
            logger.error(f"Pipeline definition not found: {pipeline_path}")
            return False
        
        with open(pipeline_path, 'r') as f:
            pipeline_config = json.load(f)
        
        # Check if pipeline exists
        try:
            existing = await es_client.ingest.get_pipeline(id=pipeline_name)
            logger.info(f"Pipeline {pipeline_name} already exists. Updating...")
        except Exception:
            logger.info(f"Creating new pipeline {pipeline_name}...")
        
        # Create/update pipeline
        await es_client.ingest.put_pipeline(
            id=pipeline_name,
            body=pipeline_config
        )
        
        logger.info(f"✓ Successfully created/updated pipeline: {pipeline_name}")
        logger.info(f"  - Processors: {len(pipeline_config.get('processors', []))}")
        logger.info(f"  - Features: Authentication parsing, GeoIP, Risk scoring, Impersonation detection")
        
        return True
        
    except Exception as e:
        logger.error(f"Error setting up ingest pipeline: {e}", exc_info=True)
        return False


async def verify_pipeline(es_client: AsyncElasticsearch, pipeline_name: str) -> bool:
    """
    Verify that the ingest pipeline exists and is correctly configured.
    
    Args:
        es_client: Elasticsearch async client
        pipeline_name: Name of the ingest pipeline
    
    Returns:
        True if pipeline exists, False otherwise
    """
    try:
        pipeline = await es_client.ingest.get_pipeline(id=pipeline_name)
        logger.info(f"✓ Pipeline {pipeline_name} exists")
        logger.info(f"  - Processors: {len(pipeline[pipeline_name].get('processors', []))}")
        return True
    except Exception as e:
        logger.error(f"Pipeline {pipeline_name} not found: {e}")
        return False


async def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Setup Elasticsearch ingest pipeline for email enrichment"
    )
    parser.add_argument(
        '--pipeline-name',
        type=str,
        default='email-enrichment',
        help='Ingest pipeline name (default: email-enrichment)'
    )
    parser.add_argument(
        '--verify-only',
        action='store_true',
        help='Only verify existing pipeline, do not create'
    )
    parser.add_argument(
        '--env-file',
        type=str,
        default='.env',
        help='Path to .env file (default: .env)'
    )
    
    args = parser.parse_args()
    
    # Load environment variables
    env_path = Path(args.env_file)
    if env_path.exists():
        load_dotenv(env_path)
        logger.info(f"Loaded environment from {env_path}")
    else:
        load_dotenv()
    
    # Get Elasticsearch configuration
    es_host = os.getenv('ELASTICSEARCH_HOST')
    es_api_key = os.getenv('ELASTICSEARCH_API_KEY')
    es_username = os.getenv('ELASTICSEARCH_USERNAME')
    es_password = os.getenv('ELASTICSEARCH_PASSWORD')
    
    if not es_host:
        logger.error("ELASTICSEARCH_HOST is required")
        sys.exit(1)
    
    if not es_api_key and not (es_username and es_password):
        logger.error("Either ELASTICSEARCH_API_KEY or ELASTICSEARCH_USERNAME/PASSWORD is required")
        sys.exit(1)
    
    # Initialize Elasticsearch client
    es_config = {
        'hosts': [es_host],
    }
    if es_api_key:
        es_config['api_key'] = es_api_key
    elif es_username and es_password:
        es_config['basic_auth'] = (es_username, es_password)
    
    es_client = AsyncElasticsearch(**es_config)
    
    try:
        if args.verify_only:
            success = await verify_pipeline(es_client, args.pipeline_name)
        else:
            success = await setup_ingest_pipeline(es_client, args.pipeline_name)
            
            if success:
                # Verify after creation
                await verify_pipeline(es_client, args.pipeline_name)
        
        sys.exit(0 if success else 1)
        
    finally:
        await es_client.close()


if __name__ == '__main__':
    asyncio.run(main())
