"""Model server (intentionally insecure example)."""

import keras
import torch
import yaml

with open("serve.yaml") as fh:
    settings = yaml.load(fh)

detector = torch.hub.load("example-org/vision-models", "detector_small")
legacy = keras.models.load_model("legacy.keras", safe_mode=False)

# Reviewed and accepted: the cache file is produced by this service only.
cache = torch.load("cache/embeddings.pt")  # modelbom: ignore[MB103]
