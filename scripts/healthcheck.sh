#!/bin/bash
for port in 8081 8082 8083 8084; do
  curl -f "http://localhost:$port/health" || exit 1
done
echo "All services healthy"