use crate::security::{Alert, Severity};

#[derive(Debug, Clone)]
pub struct SecurityScore {
    pub value: u8,
    pub rating: &'static str,
}

pub fn calculate(alerts: &[Alert]) -> SecurityScore {
    let mut score: i32 = 100;

    for alert in alerts {
        score -= match alert.severity {
            Severity::High => 15,
            Severity::Medium => 7,
            Severity::Low => 3,
            Severity::Info => 0,
        };
    }

    score = score.clamp(0, 100);

    let rating = match score {
        90..=100 => "Excelente",
        75..=89 => "Buena",
        60..=74 => "Aceptable",
        40..=59 => "Deficiente",
        _ => "Crítica",
    };

    SecurityScore {
        value: score as u8,
        rating,
    }
}