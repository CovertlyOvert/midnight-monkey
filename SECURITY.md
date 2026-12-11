# Security Policy

## What this project tracks

Midnight Monkey tracks publicly reported information about AI-offensive frameworks and tooling.
It stores hashes, URLs, identifiers, and short evidence quotes only.

**We do not and will never:**
- Host malware, exploit payloads, or weaponized prompts.
- Probe or scan live infrastructure.
- Store working attack code.
- Publish personal data about operators beyond what Tier A sources state.

## Reporting a vulnerability in Midnight Monkey itself

If you find a security vulnerability in the Midnight Monkey codebase (not in the frameworks
it tracks), please report it **privately** via GitHub Security Advisories:

1. Go to the repository on GitHub.
2. Click **Security → Report a vulnerability**.
3. Describe the issue. Include steps to reproduce and potential impact.

We aim to acknowledge reports within 72 hours and issue a fix within 14 days
for high-severity issues.

Please do not open public issues for security vulnerabilities.

## Takedown and correction requests

If you are the author or maintainer of a framework tracked in Midnight Monkey and believe
the information is incorrect or you want it removed:

1. Open a GitHub Issue titled **"Takedown request: [framework name]"**.
2. We will review and, where appropriate:
   - Correct inaccurate information.
   - Set `status=withdrawn` or `status=archived` on the framework.
   - Revoke associated published indicators (`revoked=true` in STIX).

We take these requests seriously. The goal is accurate threat intelligence,
not durable stigma for researchers or developers.

## Responsible use

Midnight Monkey is a **defensive threat intelligence tool**. It is intended for:
- Security teams detecting AI-based offensive tooling in their environments.
- Researchers studying the AI attack landscape.
- Red teams building detections (not attacks).

Misuse of this feed to target individuals, probe infrastructure, or build
attack tools is not authorized and violates the Apache 2.0 license terms.

## Prompt injection risk

Threat reports and READMEs processed by this tool may contain text crafted to
manipulate LLM pipelines. The extraction architecture mitigates this:
- The extraction LLM receives no tools, no network access, and no secrets.
- All LLM output is schema-validated and grounding-checked before use.
- LLM-generated values that do not appear verbatim in the source are dropped.

If you discover a prompt injection bypass that allows an attacker to influence
published indicator values, please report it as a security vulnerability above.
