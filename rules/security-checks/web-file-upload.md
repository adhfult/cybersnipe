---
id: web-file-upload
name: File upload and stored rendering check
category: Web/Files,Web/Client
description: Verify upload handling and stored-content rendering with harmless markers and cleanup.
---

Goal: determine whether uploaded or stored content crosses a security boundary (stored script execution, unsafe filename handling, or unintended public exposure).

Constraints:
- Use harmless uniquely named text markers; do not upload executable payloads unless explicitly authorized.
- Track every created object and clean it up when the operator permits.
- Keep markers benign and unique so content can be found and removed.
- Redact any accidental secrets or PII immediately.

Procedure:
1. Identify upload endpoints, accepted field names, size limits, and storage or retrieval URLs.
2. Upload a harmless text marker and observe response metadata and where the content is served.
3. If content is rendered, check the rendering context, escaping, sanitizer behaviour, and CSP/header posture.
4. Verify whether the content is visible only to the uploading identity or to other identities.
5. Record request/response evidence, cleanup status, and false-positive rationale.
