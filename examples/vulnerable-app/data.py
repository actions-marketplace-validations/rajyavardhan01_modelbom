"""Load training data (intentionally insecure example)."""

from datasets import load_dataset

# Unpinned: whatever the dataset's default branch contains today.
reviews = load_dataset("example-org/product-reviews")

# Pinned to a commit: not reported.
holdout = load_dataset(
    "example-org/product-reviews-holdout",
    revision="3f2c9a1b7d4e5f60718293a4b5c6d7e8f9012345",
)
