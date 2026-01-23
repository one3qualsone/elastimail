# ElastiMail Security Platform - Architecture Proposal

## Executive Summary

This document outlines architectural considerations for building a privacy-conscious email security platform. The core challenge: **analyze email content for threats without storing sensitive body text that analysts can view**.

---

## 1. Core Requirements

### What We Need to Achieve
1. **Extract security-relevant data** from email body (URLs, PII indicators, threat signals)
2. **Generate risk scores** (0-10 scale) for each email
3. **Preserve analyst usability** (subject visible, searchable metadata)
4. **Enable correlation** (link emails to downstream security events like privilege escalation)
5. **Protect privacy** (no raw body text visible to security analysts)

### Customer Concerns (from your boss)
- Security teams should NOT see raw email body content
- Emails may contain highly sensitive business information
- Need plausible deniability that platform operators can't read customer emails

---

## 2. Architectural Options

### Option A: Process-and-Discard (Recommended)

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Graph API  │────▶│ Processing Layer │────▶│  Elasticsearch  │
│  (Raw Email)│     │  (Extract+Score) │     │ (Derived Data)  │
└─────────────┘     └──────────────────┘     └─────────────────┘
                            │
                    ┌───────┴───────┐
                    │ What happens: │
                    │ - Extract URLs │
                    │ - Detect PII   │
                    │ - Score risk   │
                    │ - DISCARD body │
                    └───────────────┘
```

**How it works:**
- Body is processed in memory only
- Extracted features are stored (URLs, PII types, scores)
- Raw body is never written to Elasticsearch
- Original email remains only in customer's mailbox

**Pros:**
- Maximum privacy - body never touches your infrastructure long-term
- Clear compliance story ("we don't store email content")
- Customers retain control of their data

**Cons:**
- Can't re-analyze emails without re-fetching from source
- If extraction logic improves, historical emails don't benefit
- Incident response requires going back to customer mailbox

---

### Option B: Encrypted Body Storage

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Graph API  │────▶│ Processing Layer │────▶│  Elasticsearch  │
│  (Raw Email)│     │                  │     │                 │
└─────────────┘     └──────────────────┘     │ body_encrypted  │
                                             │ (customer key)  │
                                             └─────────────────┘
```

**How it works:**
- Body is encrypted with customer-specific key
- Customer controls decryption key
- Analysts cannot decrypt without customer permission

**Pros:**
- Body available for re-analysis or incident response
- Customer controls access
- Can implement "break glass" for investigations

**Cons:**
- Key management complexity
- Still storing encrypted data (some customers may object)
- Performance overhead for encryption/decryption

---

### Option C: Tiered Access with Separate Index

```
┌─────────────────────────────────────────────────────────┐
│                    Elasticsearch                         │
│  ┌─────────────────┐    ┌─────────────────────────────┐ │
│  │ email-security  │    │ email-body (restricted)     │ │
│  │ (all analysts)  │◄──▶│ (privileged access only)    │ │
│  │ - metadata      │    │ - raw body                  │ │
│  │ - extracted     │    │ - linked by message_id      │ │
│  │ - scores        │    │                             │ │
│  └─────────────────┘    └─────────────────────────────┘ │
└─────────────────────────────────────────────────────────┘
```

**How it works:**
- Security metadata in one index (widely accessible)
- Raw body in separate index (restricted access, audit logged)
- RBAC controls who can access body content

**Pros:**
- Body available for investigations when needed
- Audit trail for body access
- Flexible access control

**Cons:**
- Body still stored (just access-controlled)
- Requires robust RBAC and audit logging
- May not satisfy strict privacy requirements

---

### Option D: Hash-Based Reference (Hybrid)

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Graph API  │────▶│ Processing Layer │────▶│  Elasticsearch  │
│             │     │                  │     │                 │
└─────────────┘     └──────────────────┘     │ body_hash       │
                                             │ (SHA-256)       │
                                             └─────────────────┘
                                                     │
                                                     ▼
                                             (Can re-fetch from
                                              Graph API using
                                              message_id if needed)
```

**How it works:**
- Store only hash of body (for deduplication/correlation)
- Store message_id for re-fetching if needed
- Incident response can pull body on-demand from source

**Pros:**
- No sensitive data stored
- Can still correlate/deduplicate
- On-demand access for investigations

**Cons:**
- Requires live connection to customer mailbox for body access
- Customer may have deleted email by investigation time
- Slower incident response

---

## 3. Recommended Approach: Option A (Process-and-Discard)

For a commercial security platform, **Option A** is likely the strongest choice because:

1. **Clear privacy story** for sales/compliance
2. **No stored body** means no data breach of email content possible
3. **Simplest architecture** - no key management or complex RBAC
4. **Customer trust** - "we literally can't read your emails"

### What We Store (Derived Data Only)

| Field | Type | Description |
|-------|------|-------------|
| `email.subject.text` | text | Subject line (visible to analysts) |
| `email.subject.sentiment` | keyword | Sentiment analysis result (positive/negative/neutral/urgent) |
| `email.body.hash` | keyword | SHA-256 hash (for deduplication, not content) |
| `email.body.length` | integer | Character count |
| `email.body.language` | keyword | Detected language |
| `email.body.url_count` | integer | Number of URLs found |
| `email.body.extracted_urls` | keyword[] | Full URLs extracted |
| `email.body.domains` | keyword[] | Unique domains from URLs |
| `email.body.has_html` | boolean | Contains HTML content |
| `email.body.link_text_mismatch` | boolean | Display text doesn't match URL |
| `email.pii.detected_types` | keyword[] | Types found: ["credit_card", "passport", "ssn"] |
| `email.pii.count` | integer | Total PII instances detected |
| `email.pii.has_sensitive` | boolean | Contains any PII |
| `email.attachments[].name` | keyword | Attachment filename |
| `email.attachments[].hash.sha256` | keyword | File hash for threat intel |
| `email.attachments[].mime_type` | keyword | File type |
| `email.attachments[].size` | long | File size |
| `risk.score` | float | 0-10 risk score |
| `risk.level` | keyword | critical/high/medium/low/info |
| `risk.factors[]` | keyword[] | What contributed to score |
| `risk.explanation` | text | Human-readable risk summary |

### What We DON'T Store
- Raw email body text
- Actual PII values (just types detected)
- Attachment content (just metadata + hash)

---

## 4. Risk Scoring Model

### Scoring Approach Options

#### Option 1: Rule-Based Scoring (Simple, Explainable)

```python
def calculate_risk_score(email):
    score = 0
    factors = []
    
    # Authentication failures
    if spf_fail: score += 2; factors.append("spf_failure")
    if dkim_fail: score += 2; factors.append("dkim_failure")
    if dmarc_fail: score += 2; factors.append("dmarc_failure")
    
    # URL indicators
    if url_count > 5: score += 1; factors.append("many_urls")
    if has_ip_url: score += 2; factors.append("ip_in_url")
    if has_url_shortener: score += 1; factors.append("url_shortener")
    if link_text_mismatch: score += 3; factors.append("deceptive_link")
    
    # Content indicators
    if has_pii: score += 1; factors.append("contains_pii")
    if urgent_sentiment: score += 1; factors.append("urgency_language")
    if freemail_sender: score += 1; factors.append("freemail_sender")
    
    # Sender reputation (from threat intel)
    score += sender_reputation_score
    
    return min(score, 10), factors
```

**Pros:** Explainable, no ML infrastructure needed, fast
**Cons:** May miss sophisticated attacks, requires manual tuning

#### Option 2: ML Model Scoring (More Sophisticated)

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│ Feature Vector  │────▶│   ML Model      │────▶│  Risk Score     │
│ - URL features  │     │ (Classification)│     │  0.0 - 10.0     │
│ - Auth results  │     │                 │     │                 │
│ - PII indicators│     │                 │     │                 │
│ - Sender features│    │                 │     │                 │
└─────────────────┘     └─────────────────┘     └─────────────────┘
```

**Model options:**
- **Random Forest/XGBoost**: Fast inference, explainable with SHAP
- **Neural Network**: Better pattern detection, less explainable
- **LLM-based**: Most sophisticated, highest cost, newest capability

**Pros:** Catches sophisticated attacks, improves over time
**Cons:** Requires training data, ML infrastructure, less explainable

#### Option 3: Hybrid (Recommended)

```
Rule-based score (0-5) + ML adjustment (-2 to +5) = Final score (0-10)
```

- Base score from deterministic rules (explainable)
- ML model adjusts based on patterns (sophisticated detection)
- Always have rule-based explanation even if ML contributes

### Scoring Factors to Consider

| Category | Factors | Max Points |
|----------|---------|------------|
| **Authentication** | SPF, DKIM, DMARC failures | 3 |
| **Sender** | Freemail, new sender, domain age, reputation | 2 |
| **URLs** | Count, shorteners, IP addresses, suspicious TLDs, mismatched text | 3 |
| **Content** | Urgency language, PII requests, suspicious patterns | 2 |
| **Attachments** | Executable types, macro-enabled, hash matches threat intel | 2 |
| **Behavioral** | Unusual time, volume spike, geo anomaly | 1 |
| **Threat Intel** | Known bad sender/domain/URL/hash | 3 |

---

## 5. PII Detection Approach

### What PII to Detect

| PII Type | Pattern Example | Store? |
|----------|-----------------|--------|
| Credit Card | `4111-1111-1111-1111` | Type only, not value |
| SSN (US) | `123-45-6789` | Type only |
| Passport | Various formats | Type only |
| Phone Number | `+1-555-123-4567` | Type only |
| Email Address | `user@domain.com` | Already have sender/recipient |
| Bank Account | Various formats | Type only |
| Date of Birth | `01/15/1990` | Type only |
| Address | Street address patterns | Type only |

### What We Store

```json
{
  "email.pii": {
    "detected_types": ["credit_card", "phone_number"],
    "count": 3,
    "has_sensitive": true,
    "risk_contribution": 1.5
  }
}
```

**NOT stored:** The actual credit card number, phone number, etc.

### Implementation Options

1. **Regex-based detection**: Fast, deterministic, limited patterns
2. **spaCy NER**: Good for names, organizations, locations
3. **Presidio (Microsoft)**: Purpose-built for PII, multiple languages
4. **AWS Comprehend**: Managed service, good accuracy
5. **Custom ML model**: Train on your specific PII patterns

**Recommendation:** Start with Presidio (open source, comprehensive) + custom regex for specific patterns.

---

## 6. Correlation & Incident Response

### The Challenge

When a privilege escalation occurs:
1. EDR detects the event
2. We want to trace back: "What email led to this?"
3. User clicked a URL in an email → downloaded malware → priv esc

### How to Enable Correlation

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│  Email Event    │     │  EDR Event      │     │  Correlation    │
│                 │     │                 │     │                 │
│ extracted_urls: │     │ source_url:     │     │ email.message_id│
│ ["evil.com/x"]  │◄───▶│ "evil.com/x"    │────▶│ linked to       │
│                 │     │                 │     │ priv_esc event  │
│ user.email:     │     │ user.name:      │     │                 │
│ "bob@company"   │     │ "bob"           │     │                 │
└─────────────────┘     └─────────────────┘     └─────────────────┘
```

### Correlation Fields

Store these for cross-event correlation:

```json
{
  "email.message_id": "<unique-id@server.com>",
  "email.body.extracted_urls": ["https://evil.com/payload"],
  "email.body.domains": ["evil.com"],
  "email.attachments[].hash.sha256": ["abc123..."],
  "related.hash": ["abc123..."],
  "related.ip": ["1.2.3.4"],
  "related.hosts": ["evil.com"],
  "related.user": ["bob@company.com"]
}
```

When EDR sees `evil.com` or hash `abc123`, you can query:
```
email.body.domains: "evil.com" OR email.attachments.hash.sha256: "abc123"
```

### Incident Response Without Body

If you need the actual body during investigation:
1. Get `email.message_id` from your index
2. Query Graph API with that message_id
3. Fetch body on-demand (requires customer permission/access)
4. Log the access for audit trail

---

## 7. Subject Line Handling

### Why Keep Subject Visible?

- Usually doesn't contain highly sensitive data
- Critical for analyst triage ("Invoice #12345" vs "URGENT: Wire Transfer")
- Enables quick pattern recognition
- Good for sentiment analysis

### Subject Analysis

```json
{
  "email.subject": {
    "text": "URGENT: Please review attached invoice",
    "sentiment": "urgent",
    "language": "en",
    "word_count": 5,
    "has_urgency_words": true,
    "has_financial_words": true
  }
}
```

### Considerations

⚠️ **Subject CAN contain sensitive data:**
- "Re: Your HIV test results"
- "Merger with CompanyX - CONFIDENTIAL"
- "Password reset for account 123456"

**Options:**
1. **Always show subject** (current plan) - most useful for analysts
2. **Redact detected PII in subject** - balance of utility and privacy
3. **Hash subject, show only on-demand** - maximum privacy, poor UX

**Recommendation:** Keep subject visible but consider PII redaction (e.g., "Password reset for account ******").

---

## 8. Processing Architecture

### Where Does Processing Happen?

#### Option A: In the Connector (Python)

```
┌─────────────┐     ┌─────────────────────────────┐     ┌─────────────┐
│  Graph API  │────▶│       graph_sync.py         │────▶│   Elastic   │
│             │     │  - Fetch email              │     │             │
│             │     │  - Extract URLs (regex)     │     │             │
│             │     │  - Detect PII (Presidio)    │     │             │
│             │     │  - Score risk (rules/ML)    │     │             │
│             │     │  - Format document          │     │             │
│             │     │  - DISCARD body             │     │             │
└─────────────┘     └─────────────────────────────┘     └─────────────┘
```

**Pros:** Simple, single component, full control
**Cons:** Processing load on connector, Python performance limits

#### Option B: Separate Processing Service

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Graph API  │────▶│  Connector  │────▶│  Processor  │────▶│   Elastic   │
│             │     │ (fetch only)│     │  (analyze)  │     │             │
└─────────────┘     └─────────────┘     └─────────────┘     └─────────────┘
                                               │
                                        ┌──────┴──────┐
                                        │ - PII API   │
                                        │ - ML Model  │
                                        │ - Threat    │
                                        │   Intel API │
                                        └─────────────┘
```

**Pros:** Scalable, can use different languages/tools, separation of concerns
**Cons:** More infrastructure, network overhead, complexity

#### Option C: Elasticsearch Ingest Pipeline

```
┌─────────────┐     ┌─────────────┐     ┌─────────────────────────┐
│  Graph API  │────▶│  Connector  │────▶│   Elastic Ingest Node   │
│             │     │             │     │   - Painless scripts    │
│             │     │             │     │   - GeoIP               │
│             │     │             │     │   - (limited processing)│
└─────────────┘     └─────────────┘     └─────────────────────────┘
```

**Pros:** Native to Elastic, no extra services
**Cons:** Painless is limited, can't do ML/PII detection, not suitable for complex processing

**Recommendation:** Start with Option A (in-connector), migrate to Option B when scaling.

---

## 9. Questions to Decide Before Implementation

### Privacy & Compliance

1. **Do we store subject line as-is, or redact PII from it?**
2. **Do we store full URLs or just domains?** (URLs can contain sensitive params)
3. **How long do we retain extracted data?**
4. **What audit logging is required for data access?**
5. **Do customers need ability to delete their data?** (GDPR right to erasure)

### Technical

6. **What PII detection library/service?** (Presidio, spaCy, cloud API)
7. **Rule-based scoring, ML scoring, or hybrid?**
8. **Where does processing happen?** (connector, separate service, ingest pipeline)
9. **How do we handle re-processing if logic changes?** (re-fetch from source?)
10. **What threat intelligence feeds to integrate?** (VirusTotal, URLhaus, etc.)

### Business

11. **Is "we don't store body" a selling point or limitation?**
12. **Do customers want option to enable body storage?** (configurable)
13. **What's the incident response story without stored body?**
14. **Do we need to support on-prem deployment?** (affects architecture choices)

---

## 10. Proposed Data Model (No Body Storage)

```json
{
  "@timestamp": "2024-01-15T10:30:00Z",
  "ecs.version": "8.11.0",
  
  "email": {
    "message_id": "<abc123@mail.server.com>",
    "local_id": "AAMkAGE1...",
    
    "from": {
      "address": "sender@example.com",
      "name": "John Sender",
      "domain": "example.com"
    },
    "to": {
      "address": ["recipient@company.com"]
    },
    
    "subject": {
      "text": "URGENT: Please review attached invoice",
      "sentiment": "urgent",
      "has_urgency_words": true,
      "word_count": 5
    },
    
    "body": {
      "hash": "sha256:abc123...",
      "length": 1542,
      "language": "en",
      "has_html": true,
      "url_count": 3,
      "extracted_urls": [
        "https://legitimate.com/doc",
        "https://suspicious.xyz/payload"
      ],
      "domains": ["legitimate.com", "suspicious.xyz"],
      "link_text_mismatch": true
    },
    
    "pii": {
      "detected_types": ["credit_card", "phone_number"],
      "count": 2,
      "has_sensitive": true
    },
    
    "attachments": [
      {
        "file": {
          "name": "invoice.pdf",
          "extension": "pdf",
          "mime_type": "application/pdf",
          "size": 52400,
          "hash": {
            "sha256": "def456..."
          }
        }
      }
    ],
    
    "authentication_results": {
      "spf": "pass",
      "dkim": "pass",
      "dmarc": "pass"
    },
    
    "headers": {
      "return_path": "sender@example.com"
    }
  },
  
  "risk": {
    "score": 6.5,
    "level": "high",
    "factors": [
      "link_text_mismatch",
      "suspicious_domain",
      "urgency_language",
      "contains_pii"
    ],
    "explanation": "Email contains deceptive link (display text doesn't match URL), links to suspicious domain, uses urgency language, and requests sensitive information."
  },
  
  "event": {
    "dataset": "email.outlook",
    "category": ["email"],
    "type": ["info"],
    "action": "received"
  },
  
  "source": {
    "system": "outlook",
    "account": "recipient@company.com"
  },
  
  "related": {
    "hash": ["sha256:abc123...", "sha256:def456..."],
    "hosts": ["legitimate.com", "suspicious.xyz"],
    "user": ["sender@example.com", "recipient@company.com"]
  }
}
```

---

## 11. Implementation Phases

### Phase 1: Core Extraction (Week 1-2)
- URL extraction from body
- Basic PII detection (credit cards, SSNs)
- Rule-based risk scoring
- Subject sentiment analysis
- Remove body from stored document

### Phase 2: Enhanced Detection (Week 3-4)
- Full PII detection (Presidio integration)
- Link text mismatch detection
- Attachment hash extraction
- Threat intelligence lookup for URLs/hashes

### Phase 3: ML Enhancement (Week 5-6)
- Train/integrate ML model for risk scoring
- Anomaly detection for sender behavior
- Phishing pattern detection

### Phase 4: Correlation & Response (Week 7-8)
- EDR correlation fields
- On-demand body retrieval capability
- Incident response workflow documentation
- Audit logging for data access

---

## 12. Open Questions for Discussion

1. **Subject line privacy**: Keep as-is or redact PII?

2. **URL storage**: Full URLs (more useful) or domains only (more private)?

3. **Configurable body storage**: Should some customers have option to enable it?

4. **Re-analysis capability**: How important is re-processing historical emails?

5. **On-prem vs cloud**: Does architecture need to support customer-hosted deployment?

6. **Threat intel sources**: Which feeds to integrate? (Cost/licensing considerations)

7. **ML model training**: Where does training data come from if we don't store bodies?

---

## Next Steps

1. **Review this document** and make decisions on open questions
2. **Choose PII detection approach** (Presidio recommended)
3. **Define scoring rules** (start simple, enhance over time)
4. **Update connector** to extract and discard body
5. **Update mapping** to reflect new field structure
6. **Test with sample data** before production deployment

---

*Document Version: 1.0*
*Last Updated: January 2025*
*Author: ElastiMail Architecture Team*
