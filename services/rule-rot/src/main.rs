use actix_web::{web, App, HttpServer, HttpResponse, Responder, middleware};
use sqlx::postgres::{PgPoolOptions, PgPool};
use serde::Serialize;
use sqlx::Row;

#[derive(Serialize)]
struct ComplianceCheck {
    name: String,
    passed: bool,
    detail: String,
}

#[derive(Serialize)]
struct StandardCompliance {
    standard: String,
    passed: bool,
    checks: Vec<ComplianceCheck>,
}

#[derive(Serialize)]
struct RuleHealth {
    id: String,
    name: String,
    health_status: String,
    noise_score: f64,
    compliance: Vec<StandardCompliance>,
    overall_compliant: bool,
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
                let compliance = evaluate_rule_compliance(&health_status, noise_score);
                let overall_compliant = compliance.iter().all(|s| s.passed);
                RuleHealth {
                    id: row.get("id"),
                    name: row.get("name"),
                    health_status,
                    noise_score,
                    compliance,
                    overall_compliant,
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

fn evaluate_rule_compliance(health_status: &str, noise_score: f64) -> Vec<StandardCompliance> {
    let mut standards = Vec::new();

    // CBN: Detection rules must be active and effective
    let cbn_health_ok = health_status != "broken" && health_status != "unknown";
    let cbn_noise_ok = noise_score < 0.7;
    standards.push(StandardCompliance {
        standard: "CBN".to_string(),
        passed: cbn_health_ok && cbn_noise_ok,
        checks: vec![
            ComplianceCheck {
                name: "Rule Health Status (Active/Healthy)".to_string(),
                passed: cbn_health_ok,
                detail: format!("Status: {}", health_status),
            },
            ComplianceCheck {
                name: "Noise Score < 0.7 (Signal Quality)".to_string(),
                passed: cbn_noise_ok,
                detail: format!("Noise score: {:.2}", noise_score),
            },
        ],
    });

    // PCI-DSS: IDS/IPS rules must be current and functional
    let pci_health_ok = health_status == "healthy" || health_status == "active";
    let pci_noise_ok = noise_score < 0.8;
    standards.push(StandardCompliance {
        standard: "PCI-DSS v4.0".to_string(),
        passed: pci_health_ok && pci_noise_ok,
        checks: vec![
            ComplianceCheck {
                name: "Detection Rule Functional (Req 11.5)".to_string(),
                passed: pci_health_ok,
                detail: format!("Status: {}", health_status),
            },
            ComplianceCheck {
                name: "Acceptable Noise Level (Req 11.5)".to_string(),
                passed: pci_noise_ok,
                detail: format!("Noise score: {:.2}", noise_score),
            },
        ],
    });

    // NIST: Continuous monitoring rules must be maintained
    let nist_health_ok = health_status != "broken";
    let nist_noise_ok = noise_score < 0.6;
    standards.push(StandardCompliance {
        standard: "NIST SP 800-137".to_string(),
        passed: nist_health_ok && nist_noise_ok,
        checks: vec![
            ComplianceCheck {
                name: "Rule Operational".to_string(),
                passed: nist_health_ok,
                detail: format!("Status: {}", health_status),
            },
            ComplianceCheck {
                name: "Low Noise (Effective Monitoring)".to_string(),
                passed: nist_noise_ok,
                detail: format!("Noise score: {:.2}", noise_score),
            },
        ],
    });

    standards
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