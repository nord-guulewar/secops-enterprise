use actix_web::{web, App, HttpServer, HttpResponse, Responder, middleware};
use sqlx::postgres::{PgPoolOptions, PgPool};
use serde::Serialize;
use sqlx::Row;

#[derive(Serialize)]
struct ComplianceCheck {
    standard: String,
    passed: bool,
    detail: String,
}

#[derive(Serialize)]
struct ComplianceSummary {
    total_standards: usize,
    passed: usize,
    failed: usize,
    overall_compliant: bool,
}

#[derive(Serialize)]
struct RuleCompliance {
    cbn: ComplianceCheck,
    nist: ComplianceCheck,
    iso27001: ComplianceCheck,
    pci_dss: ComplianceCheck,
    ndpr: ComplianceCheck,
}

#[derive(Serialize)]
struct RuleHealth {
    id: String,
    name: String,
    health_status: String,
    noise_score: f64,
    compliance: RuleCompliance,
    compliance_summary: ComplianceSummary,
}

fn evaluate_rule_compliance(health_status: &str, noise_score: f64) -> (RuleCompliance, ComplianceSummary) {
    let is_healthy = health_status == "healthy" || health_status == "active";
    let low_noise = noise_score < 0.7;

    let cbn = ComplianceCheck {
        standard: "CBN Cybersecurity Framework".to_string(),
        passed: is_healthy && low_noise,
        detail: if is_healthy && low_noise {
            "Rule meets CBN detection effectiveness requirements".to_string()
        } else if !is_healthy {
            format!("Rule status '{}' fails CBN operational readiness requirement", health_status)
        } else {
            format!("Noise score {:.2} exceeds CBN false-positive threshold (0.70)", noise_score)
        },
    };

    let nist = ComplianceCheck {
        standard: "NIST SP 800-53 (SI-4)".to_string(),
        passed: is_healthy,
        detail: if is_healthy {
            "Rule operational per NIST system monitoring controls".to_string()
        } else {
            format!("Rule status '{}' violates NIST continuous monitoring requirement", health_status)
        },
    };

    let iso27001 = ComplianceCheck {
        standard: "ISO 27001 (A.12.6)".to_string(),
        passed: is_healthy && noise_score < 0.8,
        detail: if is_healthy && noise_score < 0.8 {
            "Rule meets ISO technical vulnerability management standard".to_string()
        } else {
            format!("Rule health/noise ({}, {:.2}) outside ISO acceptable range", health_status, noise_score)
        },
    };

    let pci_dss = ComplianceCheck {
        standard: "PCI-DSS Req 11.5".to_string(),
        passed: is_healthy && low_noise,
        detail: if is_healthy && low_noise {
            "Detection rule meets PCI-DSS change-detection requirements".to_string()
        } else {
            format!("Rule not meeting PCI-DSS detection standards (status: {}, noise: {:.2})", health_status, noise_score)
        },
    };

    let ndpr = ComplianceCheck {
        standard: "NDPR (Nigeria Data Protection)".to_string(),
        passed: is_healthy,
        detail: if is_healthy {
            "Rule supports NDPR data breach detection capability".to_string()
        } else {
            format!("Rule status '{}' may impair NDPR breach detection", health_status)
        },
    };

    let checks = [&cbn, &nist, &iso27001, &pci_dss, &ndpr];
    let passed_count = checks.iter().filter(|c| c.passed).count();
    let failed_count = checks.len() - passed_count;

    let summary = ComplianceSummary {
        total_standards: checks.len(),
        passed: passed_count,
        failed: failed_count,
        overall_compliant: failed_count == 0,
    };

    (RuleCompliance { cbn, nist, iso27001, pci_dss, ndpr }, summary)
}

async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

async fn get_rules(pool: web::Data<PgPool>) -> impl Responder {
    let rows_result = sqlx::query(
        r#"SELECT id, name, health_status, noise_score FROM detection_rules"#
    )
    .fetch_all(pool.get_ref())
    .await;
    
    match rows_result {
        Ok(rows) => {
            let rules: Vec<RuleHealth> = rows.iter().map(|row| {
                let health_status: String = row.get("health_status");
                let noise_score: f64 = row.get("noise_score");
                let (compliance, compliance_summary) = evaluate_rule_compliance(&health_status, noise_score);
                RuleHealth {
                    id: row.get("id"),
                    name: row.get("name"),
                    health_status,
                    noise_score,
                    compliance,
                    compliance_summary,
                }
            }).collect();
            HttpResponse::Ok().json(rules)
        },
        Err(e) => {
            eprintln!("DB error: {}", e);
            HttpResponse::InternalServerError().body("db error")
        }
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt::init();
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| 
        "postgresql://secops:SecOps2024!@postgres:5432/ruleguard?sslmode=disable".to_string()
    );
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&db_url)
        .await
        .expect("Failed to connect to database");
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .wrap(middleware::Logger::default())
            .route("/health", web::get().to(health))
            .route("/api/v1/ruleguard/rules", web::get().to(get_rules))
    })
    .bind(("0.0.0.0", 8083))?
    .run()
    .await
}