# Security Policy

- Do not expose HTTP endpoints directly to the public internet without TLS (use a reverse proxy or VPN/mesh).
- Keep Wi-Fi credentials and `API_BEARER_TOKEN` out of version control (prefer a local `secrets.h` ignored by Git).
- Rotate tokens immediately if a build or log is ever leaked.
