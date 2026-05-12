# SecOps Enterprise

A comprehensive security operations platform with microservices architecture for log analysis, rule management, identity monitoring, and automated security workflows.

## Architecture

### Services
- **loglens** (Go): Log analysis service with TimescaleDB backend
- **playwright** (Python): Automation service with Temporal workflow orchestration
- **rule-rot** (Go): Security rule management service
- **ghostidentity** (Node.js): Identity monitoring service with AWS integration

### Frontends
- **angular-dashboard**: Main security dashboard (Angular)
- **react-analytics**: Analytics and visualization dashboard (React)

### Infrastructure
- **TimescaleDB**: Time-series database for logs
- **PostgreSQL**: Relational database for rules
- **Redis**: Caching and message broker
- **Temporal**: Workflow orchestration
- **DynamoDB**: NoSQL database for identity data

## Quick Start

1. Copy environment configuration:
   ```bash
   cp .env.example .env
   ```

2. Start all services:
   ```bash
   make up
   ```

3. View logs:
   ```bash
   make logs
   ```

4. Stop services:
   ```bash
   make down
   ```

## Development

### Prerequisites
- Docker and Docker Compose
- Node.js 20+ (for frontend development)
- Python 3.11+ (for playwright service development)
- Go 1.21+ (for Go services)

### Setup Development Environment
```bash
./scripts/setup.sh
```

### Service Ports
- Angular Dashboard: http://localhost:4200
- React Analytics: http://localhost:3000
- Loglens API: http://localhost:8081
- Playwright API: http://localhost:8082
- Rule-rot API: http://localhost:8083
- Ghostidentity API: http://localhost:8084
- Temporal UI: http://localhost:8088

### Health Checks
```bash
make health
```

## Deployment
```bash
make deploy
```

## Configuration

Environment variables are defined in `.env`:
- Database credentials for TimescaleDB and PostgreSQL
- AWS credentials for identity service
- Slack bot token for notifications
- Temporal connection settings

## Scripts

- `scripts/setup.sh`: Initialize development environment
- `scripts/deploy.sh`: Build and deploy services
- `scripts/healthcheck.sh`: Check service health status

## Playbooks

Security automation playbooks are stored in the `playbooks/` directory and can be executed through the playwright service.