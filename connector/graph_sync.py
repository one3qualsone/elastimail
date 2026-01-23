#!/usr/bin/env python3
"""
Microsoft Graph API to Elasticsearch Email Sync Connector

This connector uses Microsoft Graph API instead of EWS to get emails with full headers.
Graph API provides better access to email headers including SPF/DKIM/DMARC data.

Features:
- Fetches emails with full internet headers via Graph API
- Better header access than EWS
- Handles users without mailboxes gracefully
- Continuous sync mode with configurable intervals
"""

import asyncio
import argparse
import logging
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path
from dotenv import load_dotenv

from elasticsearch import AsyncElasticsearch
import aiohttp

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

# Constants
GRAPH_API_BASE = "https://graph.microsoft.com/v1.0"
DEFAULT_SYNC_INTERVAL = 3600  # 1 hour


class GraphEmailSync:
    """Microsoft Graph API to Elasticsearch email sync handler"""
    
    def __init__(self, config: Optional[Dict] = None):
        if config is None:
            config = {}
        
        # Azure configuration from env
        self.azure_config = {
            'tenant_id': os.getenv('AZURE_TENANT_ID', config.get('azure', {}).get('tenant_id', '')),
            'client_id': os.getenv('AZURE_CLIENT_ID', config.get('azure', {}).get('client_id', '')),
            'client_secret': os.getenv('AZURE_CLIENT_SECRET', config.get('azure', {}).get('client_secret', '')),
        }
        
        # Elasticsearch configuration from env
        self.elastic_config = {
            'host': os.getenv('ELASTICSEARCH_HOST', config.get('elasticsearch', {}).get('host', '')),
            'api_key': os.getenv('ELASTICSEARCH_API_KEY', config.get('elasticsearch', {}).get('api_key', '')),
            'username': os.getenv('ELASTICSEARCH_USERNAME', config.get('elasticsearch', {}).get('username', '')),
            'password': os.getenv('ELASTICSEARCH_PASSWORD', config.get('elasticsearch', {}).get('password', '')),
        }
        
        # Other settings
        self.index_name = os.getenv('ELASTICSEARCH_INDEX_NAME', config.get('index_name', 'outlook-emails'))
        self.sync_interval = int(os.getenv('SYNC_INTERVAL', config.get('sync_interval', DEFAULT_SYNC_INTERVAL)))
        
        # Validate configuration
        if not self.elastic_config['host']:
            raise ValueError("ELASTICSEARCH_HOST is required")
        
        if not self.elastic_config['api_key'] and not (self.elastic_config['username'] and self.elastic_config['password']):
            raise ValueError("Either ELASTICSEARCH_API_KEY or ELASTICSEARCH_USERNAME/PASSWORD is required")
        
        if not all([self.azure_config['tenant_id'], self.azure_config['client_id'], self.azure_config['client_secret']]):
            raise ValueError("AZURE_TENANT_ID, AZURE_CLIENT_ID, and AZURE_CLIENT_SECRET are required")
        
        # Initialize Elasticsearch client
        es_config = {
            'hosts': [self.elastic_config['host']],
        }
        if self.elastic_config['api_key']:
            es_config['api_key'] = self.elastic_config['api_key']
        elif self.elastic_config['username'] and self.elastic_config['password']:
            es_config['basic_auth'] = (
                self.elastic_config['username'],
                self.elastic_config['password']
            )
        
        self.es_client = AsyncElasticsearch(**es_config)
        self.access_token = None
    
    async def get_access_token(self) -> str:
        """Get OAuth2 access token for Microsoft Graph API"""
        if self.access_token:
            return self.access_token
        
        token_url = f"https://login.microsoftonline.com/{self.azure_config['tenant_id']}/oauth2/v2.0/token"
        
        async with aiohttp.ClientSession() as session:
            async with session.post(token_url, data={
                'grant_type': 'client_credentials',
                'client_id': self.azure_config['client_id'],
                'client_secret': self.azure_config['client_secret'],
                'scope': 'https://graph.microsoft.com/.default',
            }) as resp:
                resp.raise_for_status()
                token_data = await resp.json()
                self.access_token = token_data['access_token']
                return self.access_token
    
    async def get_users(self) -> List[Dict]:
        """Get list of users from Microsoft Graph API"""
        token = await self.get_access_token()
        users = []
        url = f"{GRAPH_API_BASE}/users?$top=999&$filter=accountEnabled eq true"
        
        async with aiohttp.ClientSession() as session:
            while url:
                async with session.get(url, headers={
                    'Authorization': f'Bearer {token}',
                    'Content-Type': 'application/json',
                }) as resp:
                    resp.raise_for_status()
                    data = await resp.json()
                    for user in data.get('value', []):
                        if user.get('mail'):
                            users.append(user)
                    url = data.get('@odata.nextLink')
        
        return users
    
    def parse_headers(self, headers_string: str) -> Dict:
        """Parse email headers from string format"""
        headers_dict = {}
        headers_list = []
        
        if not headers_string:
            return headers_dict, headers_list, ""
        
        lines = headers_string.split('\n')
        current_header = None
        current_value = []
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
            
            # Check if this is a continuation line (starts with space/tab)
            if line.startswith((' ', '\t')) and current_header:
                current_value.append(line.strip())
            else:
                # Save previous header if exists
                if current_header:
                    value = ' '.join(current_value)
                    if current_header.lower() in headers_dict:
                        if not isinstance(headers_dict[current_header.lower()], list):
                            headers_dict[current_header.lower()] = [headers_dict[current_header.lower()]]
                        headers_dict[current_header.lower()].append(value)
                    else:
                        headers_dict[current_header.lower()] = value
                    
                    headers_list.append({
                        "name": current_header,
                        "value": value
                    })
                
                # Parse new header
                if ':' in line:
                    current_header, value = line.split(':', 1)
                    current_header = current_header.strip()
                    current_value = [value.strip()]
                else:
                    current_header = None
                    current_value = []
        
        # Save last header
        if current_header:
            value = ' '.join(current_value)
            if current_header.lower() in headers_dict:
                if not isinstance(headers_dict[current_header.lower()], list):
                    headers_dict[current_header.lower()] = [headers_dict[current_header.lower()]]
                headers_dict[current_header.lower()].append(value)
            else:
                headers_dict[current_header.lower()] = value
            
            headers_list.append({
                "name": current_header,
                "value": value
            })
        
        raw_headers = headers_string.strip()
        return headers_dict, headers_list, raw_headers
    
    def extract_auth_results(self, headers_dict: Dict) -> Dict:
        """Extract SPF, DKIM, DMARC from headers"""
        auth_results = {}
        
        # Look for Authentication-Results header
        auth_header = headers_dict.get('authentication-results', '')
        if isinstance(auth_header, list):
            auth_header = ' '.join(auth_header)
        
        if auth_header:
            # Parse SPF
            if 'spf=' in auth_header.lower():
                if 'spf=pass' in auth_header.lower():
                    auth_results['spf'] = 'pass'
                elif 'spf=fail' in auth_header.lower():
                    auth_results['spf'] = 'fail'
                elif 'spf=neutral' in auth_header.lower():
                    auth_results['spf'] = 'neutral'
            
            # Parse DKIM
            if 'dkim=' in auth_header.lower():
                if 'dkim=pass' in auth_header.lower():
                    auth_results['dkim'] = 'pass'
                elif 'dkim=fail' in auth_header.lower():
                    auth_results['dkim'] = 'fail'
            
            # Parse DMARC
            if 'dmarc=' in auth_header.lower():
                if 'dmarc=pass' in auth_header.lower():
                    auth_results['dmarc'] = 'pass'
                elif 'dmarc=fail' in auth_header.lower():
                    auth_results['dmarc'] = 'fail'
        
        return auth_results
    
    def format_email_document(self, email_data: Dict, account_email: str) -> Dict:
        """Format a Graph API email message into an Elasticsearch document with ECS-aligned structure"""
        from datetime import datetime
        
        # Get timestamps
        received_dt = email_data.get('receivedDateTime')
        sent_dt = email_data.get('sentDateTime')
        
        # Extract sender information
        from_addr = email_data.get('from', {}).get('emailAddress', {})
        from_address = from_addr.get('address', '')
        from_name = from_addr.get('name', '')
        
        # Extract recipients
        to_recipients = [
            r.get('emailAddress', {}).get('address', '')
            for r in email_data.get('toRecipients', [])
        ]
        cc_recipients = [
            r.get('emailAddress', {}).get('address', '')
            for r in email_data.get('ccRecipients', [])
        ]
        bcc_recipients = [
            r.get('emailAddress', {}).get('address', '')
            for r in email_data.get('bccRecipients', [])
        ]
        
        # Extract body content
        body_content = email_data.get('body', {}).get('content', '')
        subject = email_data.get('subject', '')
        
        # Build ECS-aligned document
        doc = {
            "_id": email_data.get('id', ''),
            # ECS Core Fields
            "@timestamp": received_dt or sent_dt or datetime.utcnow().isoformat() + 'Z',
            "ecs": {
                "version": "8.11.0"
            },
            # ECS Email Fields
            "email": {
                "from": {
                    "address": from_address,
                    "name": from_name if from_name else None
                },
                "to": {
                    "address": to_recipients
                },
                "cc": {
                    "address": cc_recipients
                } if cc_recipients else {},
                "bcc": {
                    "address": bcc_recipients
                } if bcc_recipients else {},
                "subject": {
                    "text": subject
                },
                "local_id": email_data.get('id', ''),
                "delivery_timestamp": received_dt,
                "origination_timestamp": sent_dt,
                "direction": "inbound",  # Could be determined from folder
                "importance": email_data.get('importance', 'Normal').lower(),
                "categories": email_data.get('categories', []),
                "body": {
                    "text": body_content,
                    "combined_text": f"{subject} {body_content}".strip()  # For embedding generation
                }
            },
            # ECS Event Fields
            "event": {
                "dataset": "email.outlook",
                "category": "email",
                "type": "inbox",  # Could be determined from folder
                "action": "received"
            },
            # Source Fields
            "source": {
                "system": "outlook",
                "account": account_email
            },
            # Legacy fields (for backward compatibility during transition)
            "_timestamp": received_dt or sent_dt or datetime.utcnow().isoformat() + 'Z',
            "title": subject,
            "type": "Inbox Mails",
            "sender": from_address,
            "to_recipients": to_recipients,
            "cc_recipients": cc_recipients,
            "bcc_recipients": bcc_recipients,
            "importance": email_data.get('importance', 'Normal'),
            "categories": email_data.get('categories', []),
            "message": body_content,
            "account_email": account_email,
        }
        
        # Extract headers from internetMessageHeaders
        headers_string = email_data.get('internetMessageHeaders', '')
        if isinstance(headers_string, list):
            # Graph API returns headers as array of objects
            headers_list = []
            headers_dict = {}
            raw_parts = []
            
            for header_obj in headers_string:
                name = header_obj.get('name', '')
                value = header_obj.get('value', '')
                
                if name.lower() in headers_dict:
                    if not isinstance(headers_dict[name.lower()], list):
                        headers_dict[name.lower()] = [headers_dict[name.lower()]]
                    headers_dict[name.lower()].append(value)
                else:
                    headers_dict[name.lower()] = value
                
                headers_list.append({
                    "name": name,
                    "value": value
                })
                
                raw_parts.append(f"{name}: {value}")
            
            raw_headers_string = '\n'.join(raw_parts)
        else:
            # Fallback: parse as string
            headers_dict, headers_list, raw_headers_string = self.parse_headers(str(headers_string))
        
        # Add headers to document (ECS-aligned)
        if headers_dict:
            # ECS-aligned header structure
            doc["email"]["headers"] = {
                "raw": raw_headers_string
            }
            
            # Extract common header fields for easy querying
            if "from" in headers_dict:
                doc["email"]["headers"]["from"] = headers_dict["from"] if isinstance(headers_dict["from"], str) else headers_dict["from"][0] if headers_dict["from"] else None
            if "reply-to" in headers_dict:
                doc["email"]["headers"]["reply_to"] = headers_dict["reply-to"] if isinstance(headers_dict["reply-to"], str) else headers_dict["reply-to"][0] if headers_dict["reply-to"] else None
            if "return-path" in headers_dict:
                doc["email"]["headers"]["return_path"] = headers_dict["return-path"] if isinstance(headers_dict["return-path"], str) else headers_dict["return-path"][0] if headers_dict["return-path"] else None
            if "received" in headers_dict:
                received_headers = headers_dict["received"] if isinstance(headers_dict["received"], list) else [headers_dict["received"]]
                doc["email"]["headers"]["received"] = "\n".join(received_headers)
            if "authentication-results" in headers_dict:
                auth_results_header = headers_dict["authentication-results"] if isinstance(headers_dict["authentication-results"], str) else " ".join(headers_dict["authentication-results"]) if isinstance(headers_dict["authentication-results"], list) else ""
                doc["email"]["headers"]["authentication_results"] = auth_results_header
            if "dkim-signature" in headers_dict:
                dkim_sig = headers_dict["dkim-signature"] if isinstance(headers_dict["dkim-signature"], str) else headers_dict["dkim-signature"][0] if headers_dict["dkim-signature"] else ""
                doc["email"]["headers"]["dkim_signature"] = dkim_sig
            
            # Extract authentication results (ECS-aligned)
            auth_results = self.extract_auth_results(headers_dict)
            if auth_results:
                doc["email"]["authentication_results"] = auth_results
            
            # Legacy header fields (for backward compatibility)
            doc["email_headers"] = headers_dict
            doc["email_headers_list"] = headers_list
            doc["email_headers_raw"] = raw_headers_string
            doc["email_authentication_results"] = auth_results if auth_results else None
            
            logger.info(f"✓ Extracted {len(headers_dict)} headers for email {doc['_id'][:50]}...")
        else:
            logger.warning(f"✗ No headers found for email {doc['_id'][:50]}...")
            headers_dict = {}
            headers_list = []
            raw_headers_string = ""
        
        # Extract message ID if available (outside if/else block)
        if headers_dict and "message-id" in headers_dict:
            message_id = headers_dict["message-id"] if isinstance(headers_dict["message-id"], str) else headers_dict["message-id"][0] if headers_dict["message-id"] else None
            if message_id:
                doc["email"]["message_id"] = message_id
        
        # Extract reply-to address if available (already in headers, but also add to email.reply_to)
        if headers_dict and "reply-to" in headers_dict:
            reply_to_addr = headers_dict["reply-to"] if isinstance(headers_dict["reply-to"], str) else headers_dict["reply-to"][0] if headers_dict["reply-to"] else None
            if reply_to_addr:
                # Parse email from reply-to header (simple extraction)
                import re
                email_match = re.search(r'<([^>]+)>', reply_to_addr)
                if email_match:
                    doc["email"]["reply_to"] = {
                        "address": email_match.group(1)
                    }
        
        # Extract sender domain from email address
        if from_address and '@' in from_address:
            doc["email"]["from"]["domain"] = from_address.split('@')[1]
        
        return doc
    
    async def fetch_user_emails(self, user_email: str) -> List[Dict]:
        """Fetch emails for a user using Graph API"""
        token = await self.get_access_token()
        emails = []
        
        # Graph API endpoint for user's messages with headers
        url = f"{GRAPH_API_BASE}/users/{user_email}/messages"
        params = {
            '$select': 'id,subject,from,toRecipients,ccRecipients,bccRecipients,receivedDateTime,sentDateTime,importance,categories,body,internetMessageHeaders',
            '$top': 100,
            '$orderby': 'receivedDateTime desc'
        }
        
        async with aiohttp.ClientSession() as session:
            while url:
                async with session.get(url, headers={
                    'Authorization': f'Bearer {token}',
                    'Content-Type': 'application/json',
                }, params=params if '?' not in url else None) as resp:
                    if resp.status == 404:
                        logger.debug(f"User {user_email} not found or no mailbox")
                        break
                    resp.raise_for_status()
                    data = await resp.json()
                    emails.extend(data.get('value', []))
                    url = data.get('@odata.nextLink')
                    params = None  # NextLink includes params
        
        return emails
    
    async def sync_user_emails(self, user_email: str):
        """Sync emails for a single user"""
        try:
            emails = await self.fetch_user_emails(user_email)
            logger.info(f"Found {len(emails)} emails for {user_email}")
            
            if not emails:
                return 0
            
            indexed_count = 0
            bulk_actions = []
            
            for email_data in emails:
                doc = self.format_email_document(email_data, user_email)
                
                # Make a copy and extract _id
                doc_copy = doc.copy()
                doc_id = doc_copy.pop("_id", None)
                
                # Build action/metadata line
                action = {
                    "index": {
                        "_index": self.index_name,
                    }
                }
                if doc_id:
                    action["index"]["_id"] = doc_id
                
                bulk_actions.append(action)
                bulk_actions.append(doc_copy)
                
                # Bulk index in batches
                if len(bulk_actions) >= 200:
                    response = await self.es_client.bulk(body=bulk_actions)
                    if response.get('errors'):
                        for item in response.get('items', []):
                            if 'index' in item and 'error' in item['index']:
                                logger.warning(f"Failed to index email: {item['index'].get('error')}")
                    indexed_count += len([item for item in response.get('items', []) if 'index' in item and item['index'].get('status') in [200, 201]])
                    bulk_actions = []
            
            # Index remaining
            if bulk_actions:
                response = await self.es_client.bulk(body=bulk_actions)
                if response.get('errors'):
                    for item in response.get('items', []):
                        if 'index' in item and 'error' in item['index']:
                            logger.warning(f"Failed to index email: {item['index'].get('error')}")
                indexed_count += len([item for item in response.get('items', []) if 'index' in item and item['index'].get('status') in [200, 201]])
            
            logger.info(f"Indexed {indexed_count} emails for {user_email}")
            return indexed_count
            
        except Exception as e:
            logger.error(f"Error syncing {user_email}: {e}", exc_info=True)
            return 0
    
    async def ensure_index_exists(self):
        """Ensure the Elasticsearch index exists with proper mapping"""
        if not await self.es_client.indices.exists(index=self.index_name):
            mapping = {
                "mappings": {
                    "properties": {
                        "_timestamp": {"type": "date"},
                        "title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                        "type": {"type": "keyword"},
                        "sender": {"type": "keyword"},
                        "to_recipients": {"type": "keyword"},
                        "cc_recipients": {"type": "keyword"},
                        "bcc_recipients": {"type": "keyword"},
                        "importance": {"type": "keyword"},
                        "categories": {"type": "keyword"},
                        "message": {"type": "text"},
                        "account_email": {"type": "keyword"},
                        "email_headers": {"type": "object", "enabled": True},
                        "email_headers_list": {
                            "type": "nested",
                            "properties": {
                                "name": {"type": "keyword"},
                                "value": {"type": "text"}
                            }
                        },
                        "email_headers_raw": {"type": "text"},
                        "email_authentication_results": {
                            "type": "object",
                            "properties": {
                                "spf": {"type": "keyword"},
                                "dkim": {"type": "keyword"},
                                "dmarc": {"type": "keyword"}
                            }
                        }
                    }
                }
            }
            await self.es_client.indices.create(index=self.index_name, body=mapping)
            logger.info(f"Created index {self.index_name} with header mappings")
    
    async def sync_all(self):
        """Sync emails for all users"""
        logger.info("Starting Graph API email sync...")
        
        await self.ensure_index_exists()
        
        users = await self.get_users()
        logger.info(f"Found {len(users)} users to sync")
        
        total_indexed = 0
        for user in users:
            user_email = user.get('mail')
            if not user_email:
                continue
            
            try:
                count = await self.sync_user_emails(user_email)
                total_indexed += count
            except Exception as e:
                logger.error(f"Failed to sync {user_email}: {e}", exc_info=True)
                continue
        
        logger.info(f"Sync complete. Total emails indexed: {total_indexed}")
        return total_indexed
    
    async def run_continuous(self):
        """Run continuous sync loop"""
        logger.info(f"Starting continuous sync (interval: {self.sync_interval}s)")
        
        while True:
            try:
                await self.sync_all()
                logger.info(f"Waiting {self.sync_interval} seconds until next sync...")
                await asyncio.sleep(self.sync_interval)
            except KeyboardInterrupt:
                logger.info("Stopping sync...")
                break
            except Exception as e:
                logger.error(f"Error in sync loop: {e}", exc_info=True)
                logger.info(f"Retrying in {self.sync_interval} seconds...")
                await asyncio.sleep(self.sync_interval)
    
    async def close(self):
        """Close connections"""
        await self.es_client.close()


async def main():
    parser = argparse.ArgumentParser(description='Microsoft Graph API to Elasticsearch Email Sync')
    parser.add_argument('--env-file', default='.env', help='Path to .env file (default: .env)')
    parser.add_argument('--once', action='store_true', help='Run sync once and exit')
    parser.add_argument('--interval', type=int, help='Sync interval in seconds (overrides SYNC_INTERVAL env var)')
    
    args = parser.parse_args()
    
    # Load environment variables
    env_path = Path(args.env_file)
    if env_path.exists():
        load_dotenv(env_path)
        logger.info(f"Loaded environment variables from {env_path}")
    else:
        project_root = Path(__file__).parent.parent
        env_path = project_root / '.env'
        if env_path.exists():
            load_dotenv(env_path)
            logger.info(f"Loaded environment variables from {env_path}")
        else:
            logger.warning(f"No .env file found. Using system environment variables.")
    
    config = {}
    if args.interval:
        config['sync_interval'] = args.interval
        os.environ['SYNC_INTERVAL'] = str(args.interval)
    
    try:
        sync = GraphEmailSync(config)
    except ValueError as e:
        logger.error(f"Configuration error: {e}")
        sys.exit(1)
    
    try:
        if args.once:
            await sync.sync_all()
        else:
            await sync.run_continuous()
    finally:
        await sync.close()


if __name__ == '__main__':
    asyncio.run(main())
