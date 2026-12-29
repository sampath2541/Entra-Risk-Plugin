import json
from pathlib import Path
from typing import Annotated
import numpy as np
from openai import AsyncAzureOpenAI
from semantic_kernel.functions import kernel_function


class PolicyRagPlugin:
    def __init__(
        self,
        index_path: str,
        azure_endpoint: str,
        api_key: str,
        api_version: str = "2025-04-01-preview",
        embedding_deployment: str = "text-embedding-3-large",
    ):
        self.embedding_deployment = embedding_deployment
        self.client = AsyncAzureOpenAI(
            azure_endpoint=azure_endpoint,
            api_key=api_key,
            api_version=api_version,
        )

        raw = json.loads(Path(index_path).read_text(encoding="utf-8"))
        self.records = [
            {"id": r["id"], "source": r["source"], "content": r["content"]}
            for r in raw
        ]
        matrix = np.array([r["embedding"] for r in raw], dtype=np.float32)
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        self.normalized_matrix = matrix / norms

    async def close(self):
        await self.client.close()

    @kernel_function(
        name="search_security_policy",
        description=(
            "Search internal Entra ID security policies, compliance rules, "
            "credential lifetime limits, permission approval standards, and remediation SLAs."
        ),
    )
    async def search_security_policy(
        self,
        query: Annotated[str, "Specific security policy topic or compliance question to look up"],
        top_k: Annotated[int, "Number of matching policy chunks to return (default 4)"] = 4,
    ) -> str:
        resp = await self.client.embeddings.create(
            model=self.embedding_deployment,
            input=query,
        )
        q_vec = np.array(resp.data[0].embedding, dtype=np.float32)
        q_norm = np.linalg.norm(q_vec)
        if q_norm > 0:
            q_vec = q_vec / q_norm

        scores = self.normalized_matrix @ q_vec
        k = max(1, min(top_k, len(self.records)))
        top_indices = np.argsort(scores)[::-1][:k]

        results = []
        for idx in top_indices:
            rec = self.records[int(idx)]
            results.append(
                f"[{rec['id']} | {rec['source']} | score={scores[idx]:.3f}]\n{rec['content']}"
            )
        return "\n\n---\n\n".join(results)