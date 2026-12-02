# redact

Local-first privacy redaction: detects and replaces secrets and personal data in
text and logs **before** they are sent to AI tools. Nothing leaves your machine;
no telemetry, no network calls.

> Status: pre-alpha (Milestone 1 in progress).

Reversible redaction (placeholders + local vault) is **pseudonymization**, not
anonymization, in the sense of GDPR Art. 4(5). See `docs/privacy.md`.

License: MIT.
