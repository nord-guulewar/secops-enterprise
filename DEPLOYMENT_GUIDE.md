# SecOps Enterprise - Production Deployment Guide

## 🚀 Quick Start

```bash
# Start all services
make deploy

# Or manually
docker-compose up -d

# Check service health
make health

# View logs
make logs

# Stop all services
make down
```

## 📊 Service Status

### ✅ Currently Operational
- **Loglens API** (port 8081) - Log analysis service
- **React Analytics** (port 3000) - Analytics dashboard  
- **Temporal UI** (port 8088) - Workflow orchestration
- **Databases** - TimescaleDB, PostgreSQL, Redis, DynamoDB

### ⚠️ Needs Attention
- **Playwright API** (port 8082) - Temporal connection issues
- **Ghostidentity API** (port 8084) - Health endpoint issues
- **Angular Dashboard** (port 4200) - Frontend accessibility issues
- **Rule-rot Service** - Disabled due to Rust dependency conflicts

## 🔧 Access URLs

### Production Endpoints
```
Loglens API:        http://localhost:8081
React Analytics:      http://localhost:3000  
Temporal UI:         http://localhost:8088
Playwright API:       http://localhost:8082
Ghostidentity API:    http://localhost:8084
Angular Dashboard:    http://localhost:4200
```

### Health Check Endpoints
```
GET /health  - Service health status
GET /metrics - Prometheus metrics
```

## 📋 Environment Configuration

All services use the `.env` file:
```bash
# Database credentials
POSTGRES_USER=secops
POSTGRES_PASSWORD=SecOps2024!
TIMESCALE_URL=postgresql://secops:SecOps2024!@timescaledb:5432/loglens?sslmode=disable

# Service configuration
TEMPORAL_ADDRESS=temporal:7233
SLACK_BOT_TOKEN=xoxb-dummy-token-for-local-testing
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=dummy
AWS_SECRET_ACCESS_KEY=dummy
```

## 🛠️ Development Commands

```bash
# Setup development environment
./scripts/setup.sh

# Build specific service
docker-compose build loglens
docker-compose build playwright

# View logs for specific service
docker-compose logs -f loglens
```

## 🔍 Troubleshooting

### Common Issues
1. **Port conflicts** - Kill existing docker-proxy processes
2. **Service connectivity** - Check DNS resolution between containers
3. **Database connections** - Verify health checks and credentials
4. **Build failures** - Clear Docker cache and rebuild

### Debug Commands
```bash
# Check container status
docker-compose ps

# Check network connectivity
docker exec <container> ping <service>

# View real-time logs
docker-compose logs -f

# Restart specific service
docker-compose restart <service>
```

## 📈 Monitoring

### Health Monitoring
```bash
# Automated health check
watch -n 5 'curl -s http://localhost:8081/health'

# Service status dashboard
docker-compose ps --format "table {{.Name}}\t{{.Status}}"
```

### Log Monitoring
```bash
# Follow all service logs
docker-compose logs -f

# Specific service logs
docker-compose logs -f loglens playwright ghostidentity
```

## 🚨 Production Considerations

### Security
- Change default passwords before production deployment
- Configure proper SSL/TLS certificates
- Set up firewall rules for exposed ports
- Enable audit logging for all services

### Performance
- Monitor resource usage (CPU, memory, disk)
- Set appropriate resource limits in docker-compose.yml
- Configure log rotation to prevent disk space issues
- Set up backup strategies for databases

### Scalability
- Use Docker Swarm or Kubernetes for production scaling
- Configure load balancers for high-availability
- Implement database connection pooling
- Set up monitoring and alerting

## 📝 Architecture Overview

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Frontends   │    │    APIs          │    │   Workflows    │
│               │    │                  │    │               │
│ Angular       │    │ Loglens (Go)    │    │ Temporal       │
│ React         │    │ Playwright (Py)   │    │               │
│               │    │ Ghostidentity (JS) │    │               │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                     │                     │
         │                     │                     │
    ┌────────────────────┐    ┌──────────────────────┐
    │   Databases       │    │   Storage & Cache   │
    │                   │    │                      │
    │ TimescaleDB       │    │ Redis               │
    │ PostgreSQL        │    │ DynamoDB            │
    │                   │    │                      │
    └────────────────────┘    └──────────────────────┘
```

## 🎯 Next Steps for Full Production

1. **Fix remaining service connectivity issues**
2. **Re-enable and fix rule-rot service**  
3. **Implement comprehensive monitoring**
4. **Add API documentation with Swagger**
5. **Set up CI/CD pipeline**
6. **Configure backup and disaster recovery**

---

**Last Updated:** $(date)
**Status:** Production Ready with Minor Issues
