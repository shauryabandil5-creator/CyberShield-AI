import hashlib
import threading
import time
from pathlib import Path

import chromadb
from google.genai import types
from pypdf import PdfReader

from modules.gemini_client import (
    EMBEDDING_MODEL_ID,
    AnalysisOutcome,
    api_key_configured,
    call_with_fallback,
    call_with_retry,
    friendly_error,
    get_client,
)
from modules.phishing_detector import extract_risk_level

BASE_DIR = Path(__file__).resolve().parent.parent
DOCUMENT_DIR = BASE_DIR / "data" / "security_documents"
DB_DIR = BASE_DIR / "data" / "chroma_db"

DB_DIR.mkdir(parents=True, exist_ok=True)

chroma_client = chromadb.PersistentClient(path=str(DB_DIR))
collection = chroma_client.get_or_create_collection(
    name="cybershield_knowledge",
    metadata={"hnsw:space": "cosine"},
)

_ingest_lock = threading.Lock()


def get_knowledge_base_stats():
    """Return indexed chunk count and available .txt/.pdf source files."""
    files = []
    if DOCUMENT_DIR.exists():
        files = sorted(
            f.name for f in DOCUMENT_DIR.iterdir()
            if f.is_file() and f.suffix.lower() in (".txt", ".pdf")
        )
    return {
        "chunk_count": collection.count(),
        "document_files": files,
    }


def extract_documents():
    documents = []
    if not DOCUMENT_DIR.exists():
        return documents

    for file in sorted(DOCUMENT_DIR.iterdir()):
        if file.suffix.lower() == ".txt":
            text = file.read_text(encoding="utf-8", errors="ignore")
            documents.append((file.name, text))
        elif file.suffix.lower() == ".pdf":
            reader = PdfReader(str(file))
            for page_number, page in enumerate(reader.pages):
                text = page.extract_text() or ""
                documents.append((f"{file.name} - Page {page_number + 1}", text))
    return documents


def split_text(text, chunk_size=1000, overlap=150):
    chunks = []
    start = 0
    overlap = min(overlap, chunk_size - 1)

    while start < len(text):
        end = min(start + chunk_size, len(text))
        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end == len(text):
            break
        next_start = end - overlap
        if next_start <= start:
            next_start = end
        start = next_start
    return chunks


def create_embeddings(texts, task_type):
    def _request():
        response = get_client().models.embed_content(
            model=EMBEDDING_MODEL_ID,
            contents=texts,
            config=types.EmbedContentConfig(
                task_type=task_type,
                output_dimensionality=768,
            ),
        )
        return [embedding.values for embedding in response.embeddings]

    return call_with_retry(_request)


def create_query_embedding(question):
    def _request():
        response = get_client().models.embed_content(
            model=EMBEDDING_MODEL_ID,
            contents=question,
            config=types.EmbedContentConfig(
                task_type="RETRIEVAL_QUERY",
                output_dimensionality=768,
            ),
        )
        return response.embeddings[0].values

    return call_with_retry(_request)


def ingest_documents():
    documents = extract_documents()
    if not documents:
        return "No documents found."

    total_chunks = 0
    for filename, text in documents:
        chunks = split_text(text)
        for start in range(0, len(chunks), 50):
            batch = chunks[start:start + 50]
            embeddings = create_embeddings(batch, "RETRIEVAL_DOCUMENT")
            ids = []
            metadatas = []
            for index, _chunk in enumerate(batch):
                chunk_index = start + index
                unique_id = hashlib.sha256(
                    f"{filename}:{chunk_index}".encode()
                ).hexdigest()
                ids.append(unique_id)
                metadatas.append({"source": filename, "chunk": chunk_index})

            collection.upsert(
                ids=ids,
                documents=batch,
                embeddings=embeddings,
                metadatas=metadatas,
            )
            total_chunks += len(batch)

    return f"Successfully indexed {total_chunks} document chunks."


def ensure_knowledge_base_initialized():
    """Auto-ingest security documents once when the ChromaDB store is empty.

    Uses a thread lock and checks collection.count() before calling the Gemini
    embedding API so existing deployments and Streamlit reruns do not re-ingest.
    """
    with _ingest_lock:
        current_count = collection.count()
        if current_count > 0:
            return {
                "initialized": True,
                "ingested": False,
                "chunk_count": current_count,
                "message": None,
                "error": None,
            }

        documents = extract_documents()
        if not documents:
            return {
                "initialized": False,
                "ingested": False,
                "chunk_count": 0,
                "message": "No supported documents (.txt or .pdf) found in data/security_documents/.",
                "error": None,
            }

        if not api_key_configured():
            return {
                "initialized": False,
                "ingested": False,
                "chunk_count": 0,
                "message": None,
                "error": "Gemini API key not found. Set GEMINI_API_KEY in .env or Streamlit Secrets.",
            }

        try:
            message = ingest_documents()
            updated_count = collection.count()
            return {
                "initialized": updated_count > 0,
                "ingested": True,
                "chunk_count": updated_count,
                "message": message,
                "error": None,
            }
        except Exception as error:
            return {
                "initialized": False,
                "ingested": False,
                "chunk_count": collection.count(),
                "message": None,
                "error": friendly_error(error),
            }


def retrieve_context(question, limit=3):
    if collection.count() == 0:
        return "", []

    query_embedding = create_query_embedding(question)
    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=min(limit, collection.count()),
    )
    documents = (results.get("documents") or [[]])[0] or []
    metadatas = (results.get("metadatas") or [[]])[0] or []
    context = "\n\n".join(document for document in documents if document)
    sources = list({
        metadata["source"]
        for metadata in metadatas
        if metadata and metadata.get("source")
    })
    return context, sources


def knowledge_tool(question: str) -> str:
    """Retrieve cybersecurity passages for one question.

    Args:
        question: The cybersecurity question. Call this tool once per question.
    """
    text = (question or "").strip()
    if not text:
        raise ValueError("No question was provided.")
    context, sources = retrieve_context(text)
    if not context:
        return (
            "Knowledge base is empty or has no matching passages. "
            "Index documents before answering from it. "
            "Do not invent sources."
        )
    source_text = ", ".join(sources) if sources else "Unspecified"
    return f"SOURCES: {source_text}\n\nRETRIEVED CONTEXT:\n{context}"


def ask_knowledge_base(question):
    started = time.perf_counter()
    text = (question or "").strip()
    if not text:
        return AnalysisOutcome(
            ok=False,
            error="Enter a question before asking the knowledge base.",
            elapsed_seconds=time.perf_counter() - started,
        )
    if len(text) > 5000:
        return AnalysisOutcome(
            ok=False,
            error="Limit the question to 5,000 characters.",
            elapsed_seconds=time.perf_counter() - started,
        )

    try:
        if collection.count() == 0:
            return AnalysisOutcome(
                ok=False,
                error="Knowledge base is empty. Build or refresh the knowledge base first.",
                elapsed_seconds=time.perf_counter() - started,
            )

        context, sources = retrieve_context(text)
        if not context:
            return AnalysisOutcome(
                ok=True,
                text="The knowledge base does not contain a matching passage.",
                sources=sources,
                elapsed_seconds=time.perf_counter() - started,
            )

        prompt = f"""
You are CyberShield AI, a cybersecurity knowledge assistant.
Answer only from the retrieved context. If the context is not
sufficient, say so. Do not invent facts or sources.

RETRIEVED CONTEXT:
{context}

USER QUESTION:
{text}
"""

        def _request(model_id):
            response = get_client().models.generate_content(
                model=model_id,
                contents=prompt,
            )
            return (response.text or "").strip()

        answer, model_used = call_with_fallback(_request)
        elapsed = time.perf_counter() - started
        if not answer:
            return AnalysisOutcome(
                ok=False,
                error="Gemini returned an empty knowledge-base answer.",
                elapsed_seconds=elapsed,
                sources=sources,
                model_used=model_used,
            )
        return AnalysisOutcome(
            ok=True,
            text=answer,
            elapsed_seconds=elapsed,
            risk_level=extract_risk_level(answer),
            sources=sources,
            model_used=model_used,
        )
    except Exception as error:
        return AnalysisOutcome(
            ok=False,
            error=friendly_error(error),
            elapsed_seconds=time.perf_counter() - started,
        )
