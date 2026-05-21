package main

import (
	"context"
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

type complianceResult struct {
	Standard string `json:"standard"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail"`
}

func evaluateLogCompliance(p99 float64, hours string) map[string]complianceResult {
	compliance := make(map[string]complianceResult)

	compliance["cbn"] = complianceResult{
		Standard: "CBN Cybersecurity Framework",
		Passed:   p99 < 5000,
		Detail: func() string {
			if p99 < 5000 {
				return "Log latency within CBN monitoring threshold"
			}
			return "Log latency exceeds CBN real-time monitoring requirement (>5000ms)"
		}(),
	}
	compliance["nist"] = complianceResult{
		Standard: "NIST SP 800-92 (Log Management)",
		Passed:   p99 < 10000,
		Detail: func() string {
			if p99 < 10000 {
				return "Log pipeline meets NIST timeliness guidelines"
			}
			return "Log pipeline latency exceeds NIST recommended threshold (>10000ms)"
		}(),
	}
	compliance["iso27001"] = complianceResult{
		Standard: "ISO 27001 (A.12.4)",
		Passed:   p99 < 15000,
		Detail: func() string {
			if p99 < 15000 {
				return "Logging and monitoring within ISO 27001 requirements"
			}
			return "Logging latency may impact ISO 27001 event monitoring compliance (>15000ms)"
		}(),
	}
	compliance["pciDss"] = complianceResult{
		Standard: "PCI-DSS Req 10.4",
		Passed:   p99 < 5000,
		Detail: func() string {
			if p99 < 5000 {
				return "Audit trail timeliness meets PCI-DSS requirements"
			}
			return "Log ingestion delay may violate PCI-DSS time synchronization requirements (>5000ms)"
		}(),
	}
	compliance["ndpr"] = complianceResult{
		Standard: "NDPR (Nigeria Data Protection)",
		Passed:   p99 < 10000,
		Detail: func() string {
			if p99 < 10000 {
				return "Data processing monitoring meets NDPR requirements"
			}
			return "Monitoring latency may impact NDPR breach detection capability (>10000ms)"
		}(),
	}

	return compliance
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

	compliance := evaluateLogCompliance(p99, hours)
	failedCount := 0
	for _, v := range compliance {
		if !v.Passed {
			failedCount++
		}
	}

	c.JSON(200, gin.H{
		"source":               source,
		"p99_latency_ms":       p99,
		"compliance":           compliance,
		"compliance_summary": gin.H{
			"total_standards":  len(compliance),
			"passed":           len(compliance) - failedCount,
			"failed":           failedCount,
			"overall_compliant": failedCount == 0,
		},
	})
}

func evaluateAlertCompliance(source string, current float64, threshold float64) map[string]complianceResult {
	compliance := make(map[string]complianceResult)
	ratio := current / threshold

	compliance["cbn"] = complianceResult{
		Standard: "CBN Cybersecurity Framework",
		Passed:   ratio < 1.5,
		Detail: func() string {
			if ratio < 1.5 {
				return "Alert threshold within CBN acceptable range"
			}
			return "Alert significantly exceeds threshold; CBN requires timely incident response"
		}(),
	}
	compliance["nist"] = complianceResult{
		Standard: "NIST SP 800-61 (Incident Handling)",
		Passed:   ratio < 2.0,
		Detail: func() string {
			if ratio < 2.0 {
				return "Within NIST incident response parameters"
			}
			return "Breach of NIST incident threshold; escalation recommended"
		}(),
	}
	compliance["iso27001"] = complianceResult{
		Standard: "ISO 27001 (A.16.1)",
		Passed:   ratio < 2.0,
		Detail: func() string {
			if ratio < 2.0 {
				return "Information security incident within ISO bounds"
			}
			return "Security event exceeds ISO incident management threshold"
		}(),
	}
	compliance["pciDss"] = complianceResult{
		Standard: "PCI-DSS Req 12.10",
		Passed:   ratio < 1.5,
		Detail: func() string {
			if ratio < 1.5 {
				return "Within PCI-DSS incident response plan parameters"
			}
			return "Alert breach requires PCI-DSS incident response activation"
		}(),
	}
	compliance["ndpr"] = complianceResult{
		Standard: "NDPR (Nigeria Data Protection)",
		Passed:   ratio < 1.5,
		Detail: func() string {
			if ratio < 1.5 {
				return "Within NDPR monitoring requirements"
			}
			return "Alert may indicate NDPR data breach notification trigger"
		}(),
	}

	return compliance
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
		compliance := evaluateAlertCompliance(src, curr, thresh)
		failedCount := 0
		for _, v := range compliance {
			if !v.Passed {
				failedCount++
			}
		}
		alerts = append(alerts, gin.H{
			"source":    src,
			"current":   curr,
			"threshold": thresh,
			"compliance": compliance,
			"compliance_summary": gin.H{
				"total_standards":  len(compliance),
				"passed":           len(compliance) - failedCount,
				"failed":           failedCount,
				"overall_compliant": failedCount == 0,
			},
		})
	}
	c.JSON(200, alerts)
}
