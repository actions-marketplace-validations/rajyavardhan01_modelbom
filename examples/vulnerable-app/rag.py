"""Retrieval service (intentionally insecure example)."""

from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_community.vectorstores import FAISS

embeddings = HuggingFaceEmbeddings(model_name="example-org/embedding-model")
index = FAISS.load_local("index", embeddings, allow_dangerous_deserialization=True)
