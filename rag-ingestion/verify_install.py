from docling.datamodel.base_models import InputFormat
from docling.document_converter import DocumentConverter, NativePdfFormatOption
from docling.chunking import HybridChunker

print("TrustLens Docling environment")
print("-----------------------------")

converter = DocumentConverter(
    format_options={
        InputFormat.PDF: NativePdfFormatOption(),
    }
)

chunker = HybridChunker()

print("Native PDF pipeline initialized successfully.")
print("HybridChunker initialized successfully.")
print("Docling installation verified.")
