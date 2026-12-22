# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability or false-positive bypass in **LazyFlow**, please open a private security advisory on GitHub (**Security → Report a vulnerability**) or contact the maintainer via GitHub Issues without posting live malware payloads or private user data.

## Security Guarantees

- **Zero telemetry:** LazyFlow contains no analytics SDKs, ad networks, or remote logging.
- **No HTTPS MITM:** Local DNS Shield filters UDP DNS (port 53) only and never installs root CA certificates.
- **Non-destructive:** LazyFlow never modifies, kills, or deletes user files or legitimate apps without explicit user confirmation.
- **Local-only analysis:** Files, URLs, installed app lists, and notifications are scanned exclusively on-device inside `lazyflow-core` (Rust).
