
from app.services.ai.embedding_service import (
    generate_embedding,
    generate_embeddings,
)


def main():
    print("Testing single embedding...")

    embedding = generate_embedding(
        "TrustLens detects phishing and malicious URLs."
    )

    print("Dimensions:", len(embedding))
    print("First 5 values:", embedding[:5])

    print("\nTesting batch embeddings...")

    embeddings = generate_embeddings([
        "A phishing website steals user credentials.",
        "A legitimate website uses HTTPS.",
        "Malicious URLs may redirect users to fraudulent pages.",
    ])

    print("Number of embeddings:", len(embeddings))
    print("Dimensions:", [len(item) for item in embeddings])

    print("\nEmbedding tests completed successfully.")


if __name__ == "__main__":
    main()
