"""The same tasks as examples/vulnerable-app, written safely."""

import torch
import yaml
from datasets import load_dataset
from safetensors.torch import load_file
from transformers import AutoModelForSequenceClassification

MODEL_REVISION = "0123456789abcdef0123456789abcdef01234567"

model = AutoModelForSequenceClassification.from_pretrained(
    "example-org/sentiment-model",
    revision="0123456789abcdef0123456789abcdef01234567",
)
weights = load_file("weights/model.safetensors")
state = torch.load("checkpoints/last.pt", weights_only=True)
reviews = load_dataset(
    "example-org/product-reviews",
    revision="3f2c9a1b7d4e5f60718293a4b5c6d7e8f9012345",
)

with open("serve.yaml") as fh:
    settings = yaml.safe_load(fh)
