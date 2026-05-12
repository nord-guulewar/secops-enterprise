CREATE TABLE IF NOT EXISTS detection_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    health_status VARCHAR(20) DEFAULT 'unknown',
    last_triggered TIMESTAMPTZ,
    missing_fields TEXT[],
    noise_score FLOAT DEFAULT 0,
    auto_disabled BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX idx_health_status ON detection_rules(health_status);