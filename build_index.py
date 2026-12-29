import json
import os
from pathlib import Path
from dotenv import load_dotenv
from openai import AzureOpenAI
from pypdf import PdfReader

load_dotenv()

DOCS_DIR = Path("docs")
INDEX_FILE = Path("knowledge_index.json")
EMBEDDING_MODEL = os.environ.get(
    "AZURE_OPENAI_EMBEDDING_DEPLOYMENT", "text-embedding-3-large"
)


def extract_text(file_path: Path) -> str:
    if file_path.suffix.lower() == ".pdf":
        reader = PdfReader(str(file_path))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    return file_path.read_text(encoding="utf-8", errors="ignore")


def chunk_text(text: str, chunk_size: int = 800, overlap: int = 150) -> list[str]:
    text = " ".join(text.split())
    chunks, start = [], 0
    while start < len(text):
        end = start + chunk_size
        chunks.append(text[start:end])
        if end >= len(text):
            break
        start = end - overlap
    return chunks


def main():
    client = AzureOpenAI(
        azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2025-04-01-preview"),
    )

    records = []
    supported = {".md", ".txt", ".pdf"}
    files = [p for p in DOCS_DIR.rglob("*") if p.is_file() and p.suffix.lower() in supported]

    if not files:
        raise SystemExit("No .md, .txt, or .pdf files found in ./docs")

    for file_path in files:
        text = extract_text(file_path)
        chunks = chunk_text(text)
        print(f"Embedding {file_path.name} ({len(chunks)} chunks)...")

        resp = client.embeddings.create(model=EMBEDDING_MODEL, input=chunks)
        for i, item in enumerate(resp.data):
            records.append(
                {
                    "id": f"{file_path.stem}-{i}",
                    "source": file_path.name,
                    "content": chunks[i],
                    "embedding": item.embedding,
                }
            )

    INDEX_FILE.write_text(json.dumps(records), encoding="utf-8")
    print(f"Saved {len(records)} chunks to {INDEX_FILE}")


if __name__ == "__main__":
    main()