"""Fetch a released classifier and load it (intentionally insecure example)."""

import urllib.request

import torch

urllib.request.urlretrieve(
    "https://models.example.com/releases/classifier.bin", "classifier.bin"
)
classifier = torch.load("classifier.bin", weights_only=False)
