**TrustLens checks whether a web link is safe.** You paste a link, it looks for warning signs, gives a risk score, and explains why in plain English.

## What happens when you scan a link

1. **Tidy up:** it checks that the link is a real URL and writes it in a standard form.
2. **Look up the website:** it checks that the domain actually exists.
3. **Look for tricks:** for example a fake brand name (`paypal` on the wrong website), shortened links or disguised characters.
4. **Check a blacklist:** it asks URLhaus, a public list of known malware links.
5. **Score it:** fixed rules decide the risk, not the AI.
6. **Explain it:** if something was found, a small AI running on your computer writes the explanation. This takes about 30 seconds.

Think of it as a security guard: the rules and the blacklist make the decision, and the AI only explains it.

## A second, smaller feature

You can also upload documents, such as safety guides, and ask questions about them. It finds the relevant passages and the AI answers from them. The small AI model can get this wrong, for example by citing the wrong passage.

## The main parts

| Folder or part | What it is | In simple words |
|---|---|---|
| `frontend/` | Angular app | The screens you see and click |
| `backend/` | Python (FastAPI) app | The brain that does the checking |
| `rag-ingestion/` | Docling service | Reads uploaded documents and cuts them into small pieces |
| PostgreSQL | Database | Saves scans and document text |
| ChromaDB | Search database | Finds text by meaning, not just exact words |
| Ollama | Local AI | Writes explanations and answers |
| `docker-compose.yml` | Setup file | Starts all the services together |

## Where it stands

Scanning and explanations work. A few issues remain, mainly the database being reachable from your network with its password saved in the code, and the weak document answers mentioned above.