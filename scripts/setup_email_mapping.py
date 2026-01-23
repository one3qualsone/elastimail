#!/usr/bin/env python3
"""
Elasticsearch Index Mapping Setup for Email Security Platform

This script creates/updates Elasticsearch index mappings to:
- Align with Elastic Common Schema (ECS) format
- Support vectorization for malicious content detection
- Support RAG (Retrieval Augmented Generation) for email search
- Be email-client agnostic (Outlook, Gmail, etc.)

Usage:
    python scripts/setup_email_mapping.py [--index-name INDEX_NAME] [--update-existing]
"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv
from elasticsearch import AsyncElasticsearch

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


def get_ecs_email_mapping(embedding_dims: int = 1536) -> Dict:
    """
    Get ECS-aligned email mapping with vectorization support.
    
    Args:
        embedding_dims: Dimensions for dense_vector fields (default: 1536 for OpenAI text-embedding-3-large)
    
    Returns:
        Complete index mapping dictionary
    """
    return {
        "mappings": {
            "properties": {
                # ECS Core Fields
                "@timestamp": {
                    "type": "date"
                },
                "ecs": {
                    "properties": {
                        "version": {
                            "type": "keyword"
                        }
                    }
                },
                
                # ECS Email Fields
                "email": {
                    "properties": {
                        # Address fields (arrays for multiple recipients)
                        "from": {
                            "properties": {
                                "address": {
                                    "type": "keyword",
                                    "fields": {
                                        "text": {"type": "text"}
                                    }
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                },
                                "display_name": {"type": "keyword"},
                                "domain": {"type": "keyword"}
                            }
                        },
                        "to": {
                            "properties": {
                                "address": {
                                    "type": "keyword"
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "cc": {
                            "properties": {
                                "address": {
                                    "type": "keyword"
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "bcc": {
                            "properties": {
                                "address": {
                                    "type": "keyword"
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "reply_to": {
                            "properties": {
                                "address": {
                                    "type": "keyword"
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "sender": {
                            "properties": {
                                "address": {
                                    "type": "keyword"
                                },
                                "name": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        
                        # Subject with full-text search support
                        "subject": {
                            "properties": {
                                "text": {
                                    "type": "text",
                                    "fields": {
                                        "keyword": {
                                            "type": "keyword",
                                            "ignore_above": 512
                                        },
                                        "analyzed": {
                                            "type": "text",
                                            "analyzer": "standard"
                                        }
                                    }
                                }
                            }
                        },
                        
                        # Message ID
                        "message_id": {
                            "type": "wildcard"
                        },
                        "local_id": {
                            "type": "keyword"
                        },
                        
                        # Timestamps
                        "delivery_timestamp": {
                            "type": "date"
                        },
                        "origination_timestamp": {
                            "type": "date"
                        },
                        
                        # Content
                        "content_type": {
                            "type": "keyword"
                        },
                        "direction": {
                            "type": "keyword"
                        },
                        
                        # Body with vectorization support
                        "body": {
                            "properties": {
                                "html": {
                                    "type": "text",
                                    "index": False,  # Don't index full HTML
                                    "store": True    # But store for retrieval
                                },
                                "text": {
                                    "type": "text",
                                    "analyzer": "standard",
                                    "fields": {
                                        "keyword": {
                                            "type": "keyword",
                                            "ignore_above": 256
                                        },
                                        "raw": {
                                            "type": "text",
                                            "index": False
                                        }
                                    }
                                },
                                # Vector embedding for similarity search
                                "embedding": {
                                    "type": "dense_vector",
                                    "dims": embedding_dims,
                                    "index": True,
                                    "similarity": "cosine"
                                },
                                # Combined text for embedding (subject + body)
                                "combined_text": {
                                    "type": "text",
                                    "index": False
                                },
                                # Extracted URLs from body
                                "extracted_urls": {
                                    "type": "keyword"
                                },
                                "url_count": {"type": "integer"}
                            }
                        },
                        
                        # Subject embedding (for subject-only similarity)
                        "subject_embedding": {
                            "type": "dense_vector",
                            "dims": embedding_dims,
                            "index": True,
                            "similarity": "cosine"
                        },
                        
                        # Attachments (nested for proper querying)
                        "attachments": {
                            "type": "nested",
                            "properties": {
                                "file": {
                                    "properties": {
                                        "name": {
                                            "type": "keyword"
                                        },
                                        "extension": {
                                            "type": "keyword"
                                        },
                                        "mime_type": {
                                            "type": "keyword"
                                        },
                                        "size": {
                                            "type": "long"
                                        },
                                        "hash": {
                                            "properties": {
                                                "md5": {"type": "keyword"},
                                                "sha1": {"type": "keyword"},
                                                "sha256": {"type": "keyword"}
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        
                        # Authentication results (SPF, DKIM, DMARC)
                        "authentication_results": {
                            "properties": {
                                "spf": {
                                    "type": "keyword"
                                },
                                "dkim": {
                                    "type": "keyword"
                                },
                                "dmarc": {
                                    "type": "keyword"
                                },
                                "compauth": {
                                    "type": "keyword"
                                }
                            }
                        },
                        
                        # Headers (structured and raw)
                        "headers": {
                            "properties": {
                                "raw": {
                                    "type": "text",
                                    "index": False,
                                    "store": True
                                },
                                # Common header fields for easy querying
                                "from": {"type": "keyword"},
                                "reply_to": {"type": "keyword"},
                                "return_path": {"type": "keyword"},
                                "received": {
                                    "type": "text",
                                    "index": False
                                },
                                "authentication_results": {
                                    "type": "text",
                                    "index": False
                                },
                                "received_spf": {
                                    "type": "text",
                                    "index": False
                                },
                                "dkim_signature": {
                                    "type": "text",
                                    "index": False
                                }
                            }
                        },
                        
                        # Thread/conversation
                        "thread_id": {
                            "type": "keyword"
                        },
                        
                        # Importance/Priority
                        "importance": {
                            "type": "keyword"
                        },
                        
                        # Categories/Labels
                        "categories": {
                            "type": "keyword"
                        },
                        
                        # Tags for classification
                        "tags": {
                            "type": "keyword"
                        }
                    }
                },
                
                # Email Security Fields (comprehensive security analysis)
                "email_security": {
                    "properties": {
                        "authentication": {
                            "properties": {
                                "spf": {
                                    "properties": {
                                        "result": {"type": "keyword"},  # pass, fail, softfail, neutral, none
                                        "domain": {"type": "keyword"},
                                        "client_ip": {"type": "ip"}
                                    }
                                },
                                "dkim": {
                                    "properties": {
                                        "result": {"type": "keyword"},
                                        "domain": {"type": "keyword"},
                                        "selector": {"type": "keyword"}
                                    }
                                },
                                "dmarc": {
                                    "properties": {
                                        "result": {"type": "keyword"},
                                        "policy": {"type": "keyword"},  # none, quarantine, reject
                                        "disposition": {"type": "keyword"}
                                    }
                                },
                                "arc": {
                                    "properties": {
                                        "result": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "spam": {
                            "properties": {
                                "score": {"type": "float"},
                                "threshold": {"type": "float"},
                                "verdict": {"type": "keyword"},  # spam, ham, suspicious
                                "scl": {"type": "integer"},  # Microsoft Spam Confidence Level (0-9)
                                "bcl": {"type": "integer"},  # Bulk Confidence Level
                                "pcl": {"type": "integer"}   # Phishing Confidence Level
                            }
                        },
                        "tls": {
                            "properties": {
                                "version": {"type": "keyword"},
                                "cipher": {"type": "keyword"},
                                "established": {"type": "boolean"}
                            }
                        },
                        "routing": {
                            "properties": {
                                "hops": {"type": "integer"},
                                "delay_seconds": {"type": "long"},
                                "received_chain": {
                                    "type": "nested",
                                    "properties": {
                                        "hop_number": {"type": "integer"},
                                        "from_host": {"type": "keyword"},
                                        "from_ip": {"type": "ip"},
                                        "by_host": {"type": "keyword"},
                                        "timestamp": {"type": "date"},
                                        "protocol": {"type": "keyword"}
                                    }
                                }
                            }
                        },
                        "impersonation": {
                            "properties": {
                                "display_name_mismatch": {"type": "boolean"},
                                "domain_mismatch": {"type": "boolean"},
                                "lookalike_domain": {"type": "boolean"},
                                "vip_impersonation": {"type": "boolean"},
                                "freemail_sender": {"type": "boolean"},
                                "targeted_user": {"type": "keyword"}
                            }
                        }
                    }
                },
                
                # Threat Intelligence Fields
                "threat": {
                    "properties": {
                        "indicator": {
                            "properties": {
                                "type": {"type": "keyword"},  # domain, ip, url, email
                                "value": {"type": "keyword"},
                                "confidence": {"type": "keyword"},  # high, medium, low
                                "first_seen": {"type": "date"},
                                "last_seen": {"type": "date"},
                                "provider": {"type": "keyword"}
                            }
                        },
                        "enrichments": {
                            "type": "nested",
                            "properties": {
                                "matched_atomic": {"type": "keyword"},
                                "matched_type": {"type": "keyword"},
                                "feed": {
                                    "properties": {
                                        "name": {"type": "keyword"}
                                    }
                                }
                            }
                        }
                    }
                },
                
                # Risk Scoring Fields
                "risk": {
                    "properties": {
                        "total_score": {"type": "float"},
                        "level": {"type": "keyword"},  # critical, high, medium, low, info
                        "factors": {
                            "properties": {
                                "auth_failure": {"type": "float"},
                                "spam_indicators": {"type": "float"},
                                "content_risk": {"type": "float"},
                                "sender_reputation": {"type": "float"},
                                "behavioral_risk": {"type": "float"}
                            }
                        }
                    }
                },
                
                # ECS Event Fields
                "event": {
                    "properties": {
                        "original": {
                            "type": "text",
                            "index": False
                        },
                        "created": {"type": "date"},
                        "ingested": {"type": "date"},
                        "dataset": {"type": "keyword"},
                        "category": {"type": "keyword"},
                        "kind": {"type": "keyword"},
                        "type": {"type": "keyword"},
                        "action": {"type": "keyword"},
                        "outcome": {"type": "keyword"},  # success, failure
                        "severity": {"type": "long"}
                    }
                },
                
                # ECS Source Fields (enhanced for security)
                "source": {
                    "properties": {
                        "system": {"type": "keyword"},
                        "account": {"type": "keyword"},
                        "folder": {"type": "keyword"},
                        "ip": {"type": "ip"},
                        "domain": {"type": "keyword"},
                        "geo": {
                            "properties": {
                                "country_name": {"type": "keyword"},
                                "country_iso_code": {"type": "keyword"},
                                "city_name": {"type": "keyword"},
                                "location": {"type": "geo_point"}
                            }
                        },
                        "as": {
                            "properties": {
                                "number": {"type": "long"},
                                "organization": {
                                    "properties": {
                                        "name": {"type": "keyword"}
                                    }
                                }
                            }
                        }
                    }
                },
                
                # ECS Network Fields
                "network": {
                    "properties": {
                        "protocol": {"type": "keyword"},  # smtp, http
                        "transport": {"type": "keyword"},  # tcp
                        "direction": {"type": "keyword"}
                    }
                },
                
                # ECS Related Fields (for correlation)
                "related": {
                    "properties": {
                        "ip": {"type": "ip"},
                        "user": {"type": "keyword"},
                        "hash": {"type": "keyword"},
                        "hosts": {"type": "keyword"}
                    }
                },
                
                # Organization Context
                "organization": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "name": {"type": "keyword"}
                    }
                },
                
                # User Context
                "user": {
                    "properties": {
                        "email": {"type": "keyword"},
                        "name": {"type": "keyword"},
                        "id": {"type": "keyword"},
                        "roles": {"type": "keyword"},  # vip, executive, finance, etc.
                        "department": {"type": "keyword"}
                    }
                },
                
                # Platform-Specific Fields (minimal, for vendor-specific data)
                "microsoft": {
                    "properties": {
                        "exchange": {
                            "properties": {
                                "organization_id": {"type": "keyword"},
                                "network_message_id": {"type": "keyword"},
                                "tenant_id": {"type": "keyword"}
                            }
                        },
                        "forefront": {
                            "properties": {
                                "report": {"type": "text", "index": False, "store": True},
                                "categories": {"type": "keyword"}
                            }
                        }
                    }
                },
                
                # ML & Anomaly Detection Fields
                "ml": {
                    "properties": {
                        "threat_score": {"type": "float"},
                        "anomaly_score": {"type": "float"},
                        "similarity_score": {"type": "float"},
                        "matched_threat_id": {"type": "keyword"},
                        "is_anomaly": {"type": "boolean"},
                        "baseline_deviation": {"type": "float"},
                        "features": {
                            "properties": {
                                "send_time_unusual": {"type": "boolean"},
                                "volume_spike": {"type": "boolean"},
                                "new_sender": {"type": "boolean"},
                                "geo_anomaly": {"type": "boolean"}
                            }
                        }
                    }
                },
                
                # Vector Embeddings (for RAG/ML similarity search)
                "embeddings": {
                    "properties": {
                        "subject_vector": {
                            "type": "dense_vector",
                            "dims": embedding_dims,
                            "index": True,
                            "similarity": "cosine"
                        },
                        "body_vector": {
                            "type": "dense_vector",
                            "dims": embedding_dims,
                            "index": True,
                            "similarity": "cosine"
                        },
                        "combined_vector": {
                            "type": "dense_vector",
                            "dims": embedding_dims,
                            "index": True,
                            "similarity": "cosine"
                        }
                    }
                },
                
                # Labels and Tags
                "labels": {"type": "keyword"},
                
                # Legacy fields (for backward compatibility during migration)
                "title": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword"}
                    }
                },
                "sender": {
                    "type": "keyword"
                },
                "to_recipients": {
                    "type": "keyword"
                },
                "cc_recipients": {
                    "type": "keyword"
                },
                "bcc_recipients": {
                    "type": "keyword"
                },
                "message": {
                    "type": "text"
                },
                "account_email": {
                    "type": "keyword"
                },
                "type": {
                    "type": "keyword"
                },
                "email_headers": {
                    "type": "object",
                    "enabled": True
                },
                "email_headers_list": {
                    "type": "nested",
                    "properties": {
                        "name": {"type": "keyword"},
                        "value": {"type": "text"}
                    }
                },
                "email_headers_raw": {
                    "type": "text",
                    "index": False
                },
                "email_authentication_results": {
                    "type": "object",
                    "properties": {
                        "spf": {"type": "keyword"},
                        "dkim": {"type": "keyword"},
                        "dmarc": {"type": "keyword"}
                    }
                },
                "_timestamp": {
                    "type": "date"
                }
            }
        },
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 1,
            "analysis": {
                "analyzer": {
                    "email_analyzer": {
                        "type": "custom",
                        "tokenizer": "standard",
                        "filter": [
                            "lowercase",
                            "stop",
                            "email_filter"
                        ]
                    }
                },
                "filter": {
                    "email_filter": {
                        "type": "pattern_replace",
                        "pattern": "[^\\p{L}\\p{N}\\s]",
                        "replacement": ""
                    }
                }
            }
        }
    }


async def setup_index_mapping(
    es_client: AsyncElasticsearch,
    index_name: str,
    embedding_dims: int = 1536,
    update_existing: bool = False
) -> bool:
    """
    Create or update index with ECS-aligned mapping.
    
    Args:
        es_client: Elasticsearch async client
        index_name: Name of the index
        embedding_dims: Dimensions for vector embeddings
        update_existing: If True, update existing index (requires reindex)
    
    Returns:
        True if successful, False otherwise
    """
    try:
        # Check if index exists
        exists = await es_client.indices.exists(index=index_name)
        
        if exists:
            if update_existing:
                logger.warning(f"Index {index_name} already exists. Update requires reindexing.")
                logger.info("To update mapping, you'll need to:")
                logger.info("1. Create a new index with the new mapping")
                logger.info("2. Reindex data from old index to new index")
                logger.info("3. Update aliases if used")
                return False
            else:
                logger.info(f"Index {index_name} already exists. Use --update-existing to update.")
                # Show current mapping
                current_mapping = await es_client.indices.get_mapping(index=index_name)
                logger.info(f"Current mapping keys: {list(current_mapping[index_name]['mappings']['properties'].keys())}")
                return True
        
        # Get mapping
        mapping_config = get_ecs_email_mapping(embedding_dims=embedding_dims)
        
        # Create index
        logger.info(f"Creating index {index_name} with ECS-aligned mapping...")
        await es_client.indices.create(
            index=index_name,
            body=mapping_config
        )
        
        logger.info(f"✓ Successfully created index {index_name}")
        logger.info(f"  - Vector dimensions: {embedding_dims}")
        logger.info(f"  - ECS-aligned: Yes")
        logger.info(f"  - Vector search: Enabled")
        logger.info(f"  - RAG support: Enabled")
        
        return True
        
    except Exception as e:
        logger.error(f"Error setting up index mapping: {e}", exc_info=True)
        return False


async def verify_mapping(es_client: AsyncElasticsearch, index_name: str) -> bool:
    """
    Verify that index mapping is correctly set up.
    
    Args:
        es_client: Elasticsearch async client
        index_name: Name of the index
    
    Returns:
        True if mapping is correct, False otherwise
    """
    try:
        if not await es_client.indices.exists(index=index_name):
            logger.error(f"Index {index_name} does not exist")
            return False
        
        mapping = await es_client.indices.get_mapping(index=index_name)
        props = mapping[index_name]['mappings']['properties']
        
        # Check for key ECS fields
        required_fields = [
            'email',
            'event',
            '@timestamp'
        ]
        
        missing_fields = []
        for field in required_fields:
            if field not in props:
                missing_fields.append(field)
        
        if missing_fields:
            logger.warning(f"Missing required fields: {missing_fields}")
            return False
        
        # Check for vector fields
        email_props = props.get('email', {}).get('properties', {})
        body_props = email_props.get('body', {}).get('properties', {})
        
        if 'embedding' not in body_props:
            logger.warning("Missing email.body.embedding field for vectorization")
        else:
            logger.info("✓ Vector embedding field found")
        
        # Check for authentication results
        if 'authentication_results' not in email_props:
            logger.warning("Missing email.authentication_results field")
        else:
            logger.info("✓ Authentication results field found")
        
        logger.info("✓ Mapping verification complete")
        return True
        
    except Exception as e:
        logger.error(f"Error verifying mapping: {e}", exc_info=True)
        return False


async def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Setup Elasticsearch index mapping for email security platform"
    )
    parser.add_argument(
        '--index-name',
        type=str,
        default=os.getenv('ELASTICSEARCH_INDEX_NAME', 'outlook-emails'),
        help='Elasticsearch index name (default: from ELASTICSEARCH_INDEX_NAME env var or outlook-emails)'
    )
    parser.add_argument(
        '--embedding-dims',
        type=int,
        default=1536,
        help='Dimensions for vector embeddings (default: 1536 for OpenAI text-embedding-3-large)'
    )
    parser.add_argument(
        '--update-existing',
        action='store_true',
        help='Attempt to update existing index (requires reindex)'
    )
    parser.add_argument(
        '--verify-only',
        action='store_true',
        help='Only verify existing mapping, do not create'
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
            success = await verify_mapping(es_client, args.index_name)
        else:
            success = await setup_index_mapping(
                es_client,
                args.index_name,
                embedding_dims=args.embedding_dims,
                update_existing=args.update_existing
            )
            
            if success:
                # Verify after creation
                await verify_mapping(es_client, args.index_name)
        
        sys.exit(0 if success else 1)
        
    finally:
        await es_client.close()


if __name__ == '__main__':
    asyncio.run(main())
