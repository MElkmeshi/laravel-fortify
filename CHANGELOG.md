# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Security

- A one-time code now works once. Before, a code that matched the step after the server's clock could be used twice. Each code and step is now claimed with an atomic cache `add`, so two requests sending the same code at once can't both be accepted on a shared cache store either.

## 0.1.0 — 2026-12-02

First release.
