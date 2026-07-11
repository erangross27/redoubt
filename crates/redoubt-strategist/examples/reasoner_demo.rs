//! Live demo: the strategist assessing incidents with the on-device, trained-from-scratch model in
//! the loop. Run with:  cargo run -p redoubt-strategist --example reasoner_demo

use redoubt_core::{Incident, IncidentStatus, Severity};
use redoubt_strategist::Strategist;

fn incident(id: u64, techs: &[&str], sev: Severity, score: f32, alerts: u32) -> Incident {
    Incident {
        id,
        first_ms: 0,
        last_ms: 0,
        subject: "/tmp/payload".into(),
        pid: Some(4242),
        techniques: techs.iter().map(|s| s.to_string()).collect(),
        alert_count: alerts,
        max_severity: sev,
        score,
        rationale: String::new(),
        status: IncidentStatus::Open,
        actions: Vec::new(),
    }
}

fn main() {
    let strategist = Strategist::new();
    let cases = [
        ("tripped honeytoken", incident(1, &["T1552"], Severity::High, 0.9, 2)),
        ("dropper + persistence", incident(2, &["T1204", "T1543.001"], Severity::Critical, 0.93, 3)),
        ("download + obfuscation", incident(3, &["T1059", "T1027"], Severity::High, 0.8, 2)),
    ];

    for (label, inc) in cases {
        let a = strategist.assess(&inc);
        println!("── {label} ──");
        println!("  pattern:    {}", a.attack_pattern);
        println!("  priority:   {:?}   confidence: {:.2}", a.priority, a.confidence);
        println!("  narrative:  {}\n", a.narrative);
    }
}
