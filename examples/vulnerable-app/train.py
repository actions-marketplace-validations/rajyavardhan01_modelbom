"""Fine-tune a sentiment classifier.

Intentionally insecure example used to demonstrate modelbom. Do not copy these patterns.
"""

import pickle

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

tokenizer = AutoTokenizer.from_pretrained("example-org/sentiment-model")
model = AutoModelForSequenceClassification.from_pretrained(
    "example-org/sentiment-model",
    trust_remote_code=True,
)

state = torch.load("checkpoints/last.pt")
model.load_state_dict(state)

with open("artifacts/label_encoder.pkl", "rb") as fh:
    label_encoder = pickle.load(fh)
