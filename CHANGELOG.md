# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Security

- The two-factor challenge is throttled to five attempts a minute for each challenged user when `limiters.two_factor` names no limiter. Before, it had no throttle by default, so anyone who knew a user's password could keep guessing their one-time codes.

## 0.1.0 — 2026-12-02

First release.
