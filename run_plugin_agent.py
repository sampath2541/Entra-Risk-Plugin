import asyncio
import os
import httpx
from dotenv import load_dotenv
from semantic_kernel import Kernel
from semantic_kernel.connectors.ai.open_ai import (
    AzureChatCompletion,
    AzureChatPromptExecutionSettings,
)
from semantic_kernel.connectors.ai.function_choice_behavior import FunctionChoiceBehavior
from semantic_kernel.connectors.openapi_plugin import OpenAPIFunctionExecutionParameters
from semantic_kernel.contents import ChatHistory

load_dotenv()


async def main():
    kernel = Kernel()

    # 1. Connect Azure OpenAI
    chat_service = AzureChatCompletion(
        service_id="azure-openai",
        deployment_name=os.environ["AZURE_OPENAI_DEPLOYMENT_NAME"],
        endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2024-12-01-preview"),
    )
    kernel.add_service(chat_service)

    # 2. Load your custom OpenAPI plugin with x-functions-key auth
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

    print("Loaded plugin functions:")
    for func in kernel.plugins["entrarisk"].functions.values():
        print(f" - {func.name}: {func.description}")

    # 3. Enable automatic tool/plugin calling
    settings = AzureChatPromptExecutionSettings(
        service_id="azure-openai",
        function_choice_behavior=FunctionChoiceBehavior.Auto(),
    )

    history = ChatHistory()
    history.add_system_message(
        "You are an Entra ID security analyst. Use the entrarisk plugin to scan "
        "applications and present a concise Risk Summary, Key Findings, and Remediation."
    )

    # 4. Interactive chat loop
    try:
        while True:
            user_input = input("\nYou: ").strip()
            if not user_input or user_input.lower() in {"exit", "quit"}:
                break

            history.add_user_message(user_input)
            response = await chat_service.get_chat_message_content(
                chat_history=history,
                settings=settings,
                kernel=kernel,
            )
            print(f"\nAgent:\n{response}")
            history.add_message(response)
    finally:
        await http_client.aclose()


if __name__ == "__main__":
    asyncio.run(main())