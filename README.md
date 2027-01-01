# Entra Risk Plugin Agent

An enterprise-grade AI security analyst agent built with **FastAPI** and **Microsoft Semantic Kernel**, hosted on **Azure Container Apps**, deployed via **GitHub Actions (OIDC)**, and fronted by **Azure API Management (AI Gateway)** with **Managed Identity** authentication to **Microsoft Foundry / Azure OpenAI**.

---

## Architecture Overview

```text
Client / Analyst
  │  (Authorization: Bearer <PLUGIN_API_KEY>)
  ▼
Azure Container Apps (entra-risk-plugin-agent)
  ├── FastAPI + Bearer Auth Middleware
  ├── Semantic Kernel Orchestrator
  │     ├── entrarisk   (OpenAPI Plugin -> Live Entra ID app risk scans)
  │     ├── policyrag   (Python RAG Plugin -> Internal security policy & SLA lookup)
  │     └── bulkaudit   (Size-Guardrail Plugin -> 10,000-record summary + Azure Blob SAS CSV export)
  │
  │  (api-key: <APIM_SUBSCRIPTION_KEY>)
  ▼
Azure API Management AI Gateway (apim-entrarisk-ai-2026 /apim)
  ├── llm-token-limit (TPM rate limiting + monthly quota)
  ├── llm-emit-token-metric (Application Insights token telemetry)
  ├── Managed Identity (Cognitive Services OpenAI User)
  └── Backend Pool (aoai-backend-pool) + Circuit Breaker (429 / 5xx failover)
        └── FoundryProjectWS (gpt-4.1-mini & text-embedding-3-large)
```

---

## Key Capabilities

1. **Live Entra ID Application Risk Scanning (`entrarisk`)**
   - Wraps an OpenAPI specification (`openapi.yaml` / `ai-plugin.json`) as a Semantic Kernel plugin to scan individual live Entra ID applications and report permission/security risks.
2. **Policy-Grounded RAG (`policyrag`)**
   - Uses `text-embedding-3-large` and a local vector index (`knowledge_index.json`) to retrieve internal security rules, approval requirements, and remediation SLAs with chunk citations (e.g., `[entra-security-policy-0]`).
3. **Bulk Audit Size Guardrail & CSV Export (`bulkaudit`)**
   - Prevents LLM context-window overflows on large tenant-wide audits (e.g., 10,000 applications).
   - Summarizes severity counts in Python, returns only the top risky records inline, uploads the full dataset as a CSV to **Azure Blob Storage** (`risk-exports`), and returns a time-limited **SAS download URL**.
4. **Enterprise AI Gateway (`apim-entrarisk-ai-2026`)**
   - **Zero OpenAI keys in the app:** APIM authenticates upstream to `FoundryProjectWS` via its System-assigned Managed Identity (`Cognitive Services OpenAI User`).
   - **Token Rate Limiting & Quotas:** Enforces per-subscription TPM limits (`429 Too Many Requests`) and monthly quotas (`403`) via `llm-token-limit`.
   - **Resilience:** Uses a Priority-based Load-Balanced Backend Pool (`aoai-backend-pool`) with a Circuit Breaker (`429`, `500–503`) and retry-on-failover.
5. **Defense-in-Depth & CI/CD**
   - Protected by custom `PLUGIN_API_KEY` Bearer authentication middleware.
   - Containerized and pushed to **Azure Container Registry** (`ca8fb1d90701acr`) via **GitHub Actions** using passwordless **Azure OIDC** federation.

---

## Project Structure

```text
entra-risk-plugin/
├── app.py                  # FastAPI server, Bearer auth middleware, Semantic Kernel lifespan & /chat, /health routes
├── rag_plugin.py           # Python RAG plugin (PolicyRagPlugin) for internal security policy search
├── export_guardrail.py     # BulkAuditPlugin with payload size guardrail & Azure Blob Storage SAS CSV export
├── openapi.yaml            # OpenAPI 3.x specification for the live Entra risk scanning API
├── ai-plugin.json          # AI plugin manifest
├── knowledge_index.json    # Pre-embedded internal security policy chunks for RAG
├── requirements.txt        # Python dependencies
├── Dockerfile              # Container image definition for Azure Container Apps
└── .github/workflows/      # GitHub Actions OIDC build & deploy workflow
```

---

## Azure Resources (`Foundry_Project`)

| Resource | Name | Purpose |
| :--- | :--- | :--- |
| **Container App** | `entra-risk-plugin-agent` | Hosts the FastAPI + Semantic Kernel agent |
| **Container Registry** | `ca8fb1d90701acr` | Stores versioned container images built by GitHub Actions |
| **Microsoft Foundry / OpenAI** | `FoundryProjectWS` | Hosts `gpt-4.1-mini` (chat) and `text-embedding-3-large` (embeddings) |
| **API Management (AI Gateway)** | `apim-entrarisk-ai-2026` | Token rate limiting, Managed Identity auth, circuit breaker, telemetry |
| **Storage Account** | `entrariskexp*` (`risk-exports`) | Stores exported bulk audit CSV files served via SAS URLs |

---

## Configuration & Environment Variables

Set these variables in `.env` for local development or as Container App environment variables / secrets in Azure:

| Variable | Secret Name (ACA) | Description |
| :--- | :--- | :--- |
| `AZURE_OPENAI_ENDPOINT` | *(env var)* | APIM AI Gateway base URL (`https://apim-entrarisk-ai-2026.azure-api.net/apim`) |
| `AZURE_OPENAI_API_KEY` | `aoai-key` | APIM Subscription Primary Key (sent via `api-key` header) |
| `AZURE_OPENAI_CHAT_DEPLOYMENT` | *(env var)* | Chat model deployment name (`gpt-4.1-mini`) |
| `AZURE_OPENAI_EMBEDDING_DEPLOYMENT` | *(env var)* | Embedding model deployment name (`text-embedding-3-large`) |
| `PLUGIN_API_KEY` | `plugin-api-key` | Custom Bearer token required by `/chat` clients |
| `AZURE_STORAGE_CONNECTION_STRING` | `storage-conn` | Connection string for Azure Blob Storage CSV exports |
| `EXPORT_CONTAINER_NAME` | *(env var)* | Blob container name (default: `risk-exports`) |
| `BULK_RISK_API_URL` | *(optional)* | Live bulk API endpoint (falls back to 10,000-app mock generator if unset) |

---

## Local Development

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the FastAPI server locally
uvicorn app:app --reload --port 8000
```

---

## Verification & Testing

### 1. Check Service Health & Loaded Plugins
```powershell
$URL = az containerapp show -n "entra-risk-plugin-agent" -g "Foundry_Project" --query "properties.configuration.ingress.fqdn" -o tsv
Invoke-RestMethod -Uri "https://$URL/health" | ConvertTo-Json
```
Expected response includes `"status": "ok"` and `"plugins": ["entrarisk", "policyrag", "bulkaudit"]`.

### 2. Single-App Live Risk Scan + Policy RAG
```powershell
$PLUGIN_KEY = az containerapp secret show -n "entra-risk-plugin-agent" -g "Foundry_Project" --secret-name "plugin-api-key" --query "value" -o tsv
$body = @{ message = "Scan foundry-agent-graph-reader and list out security risk" } | ConvertTo-Json

(Invoke-RestMethod `
  -Uri "https://$URL/chat" `
  -Method Post `
  -Headers @{ Authorization = "Bearer $PLUGIN_KEY" } `
  -ContentType "application/json" `
  -Body $body).reply
```

### 3. Tenant-Wide 10,000-App Bulk Audit & CSV Export
```powershell
$body = @{
  message = "Run a tenant-wide audit of all 10,000 Entra ID apps, summarize Critical and High counts, show the top risky apps, and give me the CSV download link."
} | ConvertTo-Json

(Invoke-RestMethod `
  -Uri "https://$URL/chat" `
  -Method Post `
  -Headers @{ Authorization = "Bearer $PLUGIN_KEY" } `
  -ContentType "application/json" `
  -Body $body).reply
```

---

## Cost Management Note

Azure API Management (**Developer** or **Basic v2** tier) incurs hourly charges while provisioned. When you finish testing or demos, delete `apim-entrarisk-ai-2026` (or switch `AZURE_OPENAI_ENDPOINT` back to `FoundryProjectWS` directly) to avoid ongoing idle costs.