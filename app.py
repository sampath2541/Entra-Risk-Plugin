import os
import hmac
from contextlib import asynccontextmanager
import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from semantic_kernel import Kernel
from semantic_kernel.connectors.ai.open_ai import (
    AzureChatCompletion,
    AzureChatPromptExecutionSettings,
)
from semantic_kernel.connectors.ai.function_choice_behavior import FunctionChoiceBehavior
from semantic_kernel.connectors.openapi_plugin import OpenAPIFunctionExecutionParameters
from semantic_kernel.contents import ChatHistory
from rag_plugin import PolicyRagPlugin
from export_guardrail import BulkAuditPlugin

load_dotenv()

API_KEY = os.environ.get("PLUGIN_API_KEY", "")
state = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    kernel = Kernel()
    api_version = os.environ.get("AZURE_OPENAI_API_VERSION", "2025-04-01-preview")

    chat_service = AzureChatCompletion(
        service_id="azure-openai",
        deployment_name=os.environ["AZURE_OPENAI_DEPLOYMENT_NAME"],
        endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=api_version,
    )
    kernel.add_service(chat_service)

    # 1. Existing OpenAPI plugin (live Entra ID scan)
    http_client = httpx.AsyncClient(
        headers={"x-functions-key": os.environ["FUNC_KEY_GET_RISK"]},
        timeout=60.0,
    )
    kernel.add_plugin_from_openapi(
        plugin_name="entrarisk",
        openapi_document_path="openapi.yaml",
        execution_settings=OpenAPIFunctionExecutionParameters(
            http_client=http_client,
            enable_payload_namespacing=True,
        ),
    )

    # 2. New Python RAG plugin (internal security policies)
    rag_plugin = PolicyRagPlugin(
        index_path="knowledge_index.json",
        azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=api_version,
        embedding_deployment=os.environ.get(
            "AZURE_OPENAI_EMBEDDING_DEPLOYMENT", "text-embedding-3-large"
        ),
    )
    kernel.add_plugin(rag_plugin, plugin_name="policyrag")
    # 3. Register Bulk Audit plugin 
    storage_conn = os.environ.get("AZURE_STORAGE_CONNECTION_STRING", "").strip()
    if storage_conn:
        kernel.add_plugin(
            BulkAuditPlugin(
                storage_conn_str=storage_conn,
                container_name=os.environ.get("EXPORT_CONTAINER_NAME", "risk-exports"),
            ),
            plugin_name="bulkaudit",
        )
    else:
        print("WARNING: AZURE_STORAGE_CONNECTION_STRING is empty; bulkaudit plugin not loaded.")

    state["kernel"] = kernel
    state["chat_service"] = chat_service
    state["http_client"] = http_client
    state["rag_plugin"] = rag_plugin
    yield
    await http_client.aclose()
    await rag_plugin.close()


app = FastAPI(title="Entra Risk Plugin Agent", lifespan=lifespan)


class ChatRequest(BaseModel):
    message: str


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "plugins": list(state["kernel"].plugins.keys()),
    }


@app.post("/chat")
async def chat(req: ChatRequest, authorization: str = Header(default="")):
    if API_KEY:
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        if not token or not hmac.compare_digest(token, API_KEY):
            raise HTTPException(status_code=401, detail="Unauthorized")

    history = ChatHistory()
    history.add_system_message(
    "You are an Entra ID security analyst.\n"
    "- Use `entrarisk` ONLY when scanning a single specific live Entra ID application by name.\n"
    "- Use `bulkaudit` (`audit_tenant_applications`) for tenant-wide audits, multi-app scans, "
    "10,000-app audits, or whenever the user asks for a CSV export. Always include the exact "
    "`full_export_csv_url` in your reply when the tool returns one.\n"
    "- Use `policyrag` (`search_security_policy`) to check internal security rules, approval "
    "requirements, and remediation SLAs, citing chunk IDs like [entra-security-policy-0].\n"
    "Present a concise Risk Summary, Policy Violations, and Remediation Plan."
    )
    history.add_user_message(req.message)

    settings = AzureChatPromptExecutionSettings(
        service_id="azure-openai",
        function_choice_behavior=FunctionChoiceBehavior.Auto(),
    )
    response = await state["chat_service"].get_chat_message_content(
        chat_history=history,
        settings=settings,
        kernel=state["kernel"],
    )
    return {"reply": str(response)}