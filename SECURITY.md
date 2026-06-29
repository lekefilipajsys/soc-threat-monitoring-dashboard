# Security Policy

## Secrets

Do not commit `.env`, `.streamlit/secrets.toml`, API keys, database files, or generated logs.

Use `.env.example` as the public template and keep real keys only on your local machine or in the deployment provider secret manager.

## Supported Use

This project is defensive. It is intended for threat monitoring, enrichment, triage, reporting, and portfolio demonstration.

## Reporting Issues

If you find a security issue in this project, document:

- affected file or feature
- steps to reproduce
- expected behavior
- observed behavior
- suggested fix, if known

