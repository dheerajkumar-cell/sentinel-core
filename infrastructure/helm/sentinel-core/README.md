# Sentinel Core Helm Chart

Deploys application services for the Sentinel Core platform into Kubernetes.

## Prerequisites

- Kubernetes 1.25+
- Helm 3.12+
- Ingress controller (nginx recommended)
- External or in-cluster Postgres, Redis, and RabbitMQ (or use raw manifests under `infrastructure/k8s/`)

## Install

```bash
helm upgrade --install sentinel-core ./infrastructure/helm/sentinel-core \
  --namespace sentinel-core \
  --create-namespace \
  --set secrets.postgresPassword='…' \
  --set secrets.jwtSecret='…' \
  --set secrets.rabbitmqPassword='…' \
  --set ingress.host=sentinel.example.com
```

## Values

| Key | Description |
|-----|-------------|
| `image.registry` | Container registry prefix |
| `image.tag` | Image tag for all services |
| `services.*` | Per-service port/replicas/scrape |
| `ingress.*` | Public host and class |
| `secrets.*` | Placeholder credentials (replace before prod) |

Infrastructure StatefulSets (Postgres/Redis/RabbitMQ) live in `infrastructure/k8s/` and are not rendered by this chart so data-plane lifecycle stays explicit.
