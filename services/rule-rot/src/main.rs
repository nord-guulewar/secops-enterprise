use actix_web::{web, App, HttpServer, HttpResponse, Responder, middleware};
use sqlx::postgres::{PgPoolOptions, PgPool};
use serde::Serialize;
use sqlx::Row;

#[derive(Serialize)]
struct RuleHealth {
    id: String,
    name: String,
    health_status: String,
    noise_score: f64,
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
                RuleHealth {
                    id: row.get("id"),
                    name: row.get("name"),
                    health_status: row.get("health_status"),
                    noise_score: row.get("noise_score"),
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