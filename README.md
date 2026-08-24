# Monitored Authentication API

A REST authentication service built with FastAPI, instrumented end-to-end with Prometheus metrics and Grafana dashboards.

## Overview

A small backend project exploring how an API looks once you stop treating monitoring as an afterthought: every request, session, and system resource is measured, not just the business logic.

## Features

- **Authentication** — register, login, and `/me` endpoints secured with JWT
- **Database** — relational schema created and managed directly from Python
- **Metrics** — Prometheus instrumentation covering:
  - Request counts and latency
  - Active session tracking via Prometheus Gauges
  - CPU and memory usage via `psutil`
- **Dashboards** — Grafana panels built on top of the exported metrics, for a live view of API health and usage
- **Automation (explored)** — evaluated Rundeck as a potential automation/remediation layer on top of the metrics

## Tech Stack

Python · FastAPI · JWT · Prometheus · Grafana · Postman (for endpoint testing)

## How to Run

1. Clone the repo and install dependencies:
```bash
   pip install -r requirements.txt
```
2. Start the API:
```bash
   uvicorn main:app --reload
```
3. Prometheus scrapes metrics from the API's `/metrics` endpoint; point a local Prometheus instance at it and connect Grafana to visualize.
4. Test endpoints (`/register`, `/login`, `/me`) with the included Postman collection, or any HTTP client.

## What This Project Demonstrates

Building an API isn't just business logic — this project pairs authentication with the observability layer (metrics, dashboards) that a real deployment would need to be operable, not just functional.
