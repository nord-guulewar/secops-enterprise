package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

var (
	dbPool *pgxpool.Pool
	rdb    *redis.Client
)

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://secops:SecOps2024!@timescaledb:5432/loglens?sslmode=disable"
	}
	redisAddr := os.Getenv("REDIS_ADDR")
	if redisAddr == "" {
		redisAddr = "redis:6379"
	}

	// Database connection with retry
	var err error
	for i := 0; i < 5; i++ {
		dbPool, err = pgxpool.New(context.Background(), dbURL)
		if err == nil {
			break
		}
		log.Printf("DB conn attempt %d failed: %v", i+1, err)
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		log.Fatal("Could not connect to database:", err)
	}
	defer dbPool.Close()

	rdb = redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		log.Fatal("Redis connection failed:", err)
	}

	router := gin.New()
	router.Use(gin.Recovery())
	router.Use(gin.Logger())

	router.GET("/health", healthHandler)
	router.GET("/metrics", gin.WrapH(promhttp.Handler()))
	api := router.Group("/api/v1/loglens")
	{
		api.POST("/ingest", ingestHandler)
		api.GET("/dashboard", dashboardHandler)
		api.GET("/alerts", alertsHandler)
	}

	srv := &http.Server{Addr: "0.0.0.0:8081", Handler: router}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %s", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatal("Server forced shutdown:", err)
	}
}

func healthHandler(c *gin.Context) {
	c.JSON(200, gin.H{"status": "ok"})
}

func ingestHandler(c *gin.Context) {
	var batch []struct {
		Source    string  `json:"source"`
		LatencyMs float64 `json:"latency_ms"`
		TenantID  string  `json:"tenant_id"`
	}
	if err := c.ShouldBindJSON(&batch); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	ctx := context.Background()
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		c.JSON(500, gin.H{"error": "db begin failed"})
		return
	}
	defer tx.Rollback(ctx)
	for _, rec := range batch {
		_, err = tx.Exec(ctx,
			`INSERT INTO log_latency (timestamp, tenant_id, source, latency_ms)
             VALUES (NOW(), $1, $2, $3)`,
			rec.TenantID, rec.Source, rec.LatencyMs)
		if err != nil {
			c.JSON(500, gin.H{"error": "insert failed"})
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		c.JSON(500, gin.H{"error": "commit failed"})
		return
	}
	c.JSON(202, gin.H{"status": "accepted"})
}

func dashboardHandler(c *gin.Context) {
	source := c.Query("source")
	hours := c.DefaultQuery("hours", "24")
	var p99 float64
	err := dbPool.QueryRow(context.Background(),
		`SELECT percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms)
         FROM log_latency
         WHERE source = $1 AND timestamp > NOW() - ($2 || ' hours')::interval`,
		source, hours).Scan(&p99)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	// Standards compliance checks for log monitoring
	compliance := []gin.H{}
	// CBN: Logs must be retained and monitored; high latency indicates non-compliance
	cbnPassed := p99 < 5000
	compliance = append(compliance, gin.H{
		"standard": "CBN",
		"passed":   cbnPassed,
		"checks": []gin.H{
			{"name": "Log Ingestion Latency < 5s", "passed": cbnPassed, "detail": formatFloat(p99) + " ms"},
		},
	})
	// PCI-DSS Req 10: Log monitoring must be timely
	pciPassed := p99 < 10000
	compliance = append(compliance, gin.H{
		"standard": "PCI-DSS v4.0",
		"passed":   pciPassed,
		"checks": []gin.H{
			{"name": "Log Monitoring Latency (Req 10.4)", "passed": pciPassed, "detail": formatFloat(p99) + " ms"},
		},
	})
	// NIST: Near real-time log analysis
	nistPassed := p99 < 3000
	compliance = append(compliance, gin.H{
		"standard": "NIST SP 800-92",
		"passed":   nistPassed,
		"checks": []gin.H{
			{"name": "Near Real-Time Log Analysis", "passed": nistPassed, "detail": formatFloat(p99) + " ms"},
		},
	})

	c.JSON(200, gin.H{
		"source":         source,
		"p99_latency_ms": p99,
		"compliance":     compliance,
	})
}

func formatFloat(f float64) string {
	return fmt.Sprintf("%.2f", f)
}

func alertsHandler(c *gin.Context) {
	rows, err := dbPool.Query(context.Background(),
		`SELECT source, p99_current, threshold
         FROM alert_thresholds
         WHERE p99_current > threshold`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	alerts := []gin.H{}
	for rows.Next() {
		var src string
		var curr, thresh float64
		rows.Scan(&src, &curr, &thresh)
		alerts = append(alerts, gin.H{"source": src, "current": curr, "threshold": thresh})
	}
	c.JSON(200, alerts)
}
