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

load_dotenv()

API_KEY = os.environ.get("PLUGIN_API_KEY", "")
state = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    kernel = Kernel()

    chat_service = AzureChatCompletion(
        service_id="azure-openai",
        deployment_name=os.environ["AZURE_OPENAI_DEPLOYMENT_NAME"],
        endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2025-04-01-preview"),
    )
    kernel.add_service(chat_service)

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

    state["kernel"] = kernel
    state["chat_service"] = chat_service
    state["http_client"] = http_client
    yield
    await http_client.aclose()


app = FastAPI(title="Entra Risk Plugin Agent", lifespan=lifespan)


class ChatRequest(BaseModel):
    message: str


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/chat")
async def chat(req: ChatRequest, authorization: str = Header(default="")):
    if API_KEY:
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        if not token or not hmac.compare_digest(token, API_KEY):
            raise HTTPException(status_code=401, detail="Unauthorized")

    history = ChatHistory()
    history.add_system_message(
        "You are an Entra ID security analyst. Use the entrarisk plugin to scan "
        "applications and present a concise Risk Summary, Key Findings, and Remediation."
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