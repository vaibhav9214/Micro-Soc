
# MicroSOC Investigation Agent

## Overview

The Investigation Agent analyzes security detections and related logs
to identify suspicious activity and generate structured investigation
reports.

It acts as the investigation component of the MicroSOC platform.

## Responsibilities

- Analyze security detections.
- Correlate related security logs.
- Identify suspicious attack indicators.
- Assess incident severity and confidence.
- Collect supporting evidence.
- Generate structured investigation reports.
- Provide recommendations to the Response Agent.

## Supported Detection Types

- SQL Injection
- Cross-Site Scripting (XSS)
- Brute Force
- Traffic Spikes

## Project Structure

```text
investigation/
    agent.py
    prompts.py
    schemas.py
    test_agent.py
    README.md
```

## Architecture

Detection
    |
Investigation Agent
    |
Log Correlation
    |
Evidence Analysis
    |
Risk Assessment
    |
Investigation Report
    |
Response Agent

## Running Tests

From the project root:

```bash
python -m pytest investigation/test_agent.py -v
```

## Output

The Investigation Agent generates:

- Incident ID
- Attack type
- Source IP
- Severity
- Confidence
- Risk level
- Investigation summary
- Supporting evidence
- Related log count
- Recommendations

## Current Implementation

The current analysis engine uses Python-based rules.

LLM-assisted analysis and database-backed log retrieval
are planned integration improvements.

## Responsibility Boundary

The Investigation Agent analyzes and recommends.

It does not directly execute security response actions.
