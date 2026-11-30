//! Journal du service en mémoire (porté de `/errors` et `/logs` du Python) : les derniers messages du service
//! (INFO et au-dessus), consultables par un Admin depuis le navigateur sans ouvrir de session sur le serveur.
//!
//! Tampon circulaire borné (`CAPACITY`), perdu au redémarrage ; les journaux de WinSW restent la référence.
//! Chaque message est tronqué ; aucun champ n'est interprété comme du HTML (échappement à l'affichage).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};
use tracing::{field::{Field, Visit}, Event, Level, Subscriber};
use tracing_subscriber::{layer::Context, Layer};

pub const CAPACITY: usize = 1000;
const MAX_LEN: usize = 2000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub target: String,
    pub message: String,
}

#[derive(Default)]
pub struct LogBuffer { lines: Mutex<VecDeque<LogLine>> }

impl LogBuffer {
    pub fn push(&self, line: LogLine) {
        let Ok(mut l) = self.lines.lock() else { return };
        if l.len() == CAPACITY { l.pop_front(); }
        l.push_back(line);
    }

    /// Lignes de niveau `min` ou plus grave, plus récentes d'abord.
    pub fn recent(&self, min: Level, limit: usize) -> Vec<LogLine> {
        let Ok(l) = self.lines.lock() else { return Vec::new() };
        l.iter().rev().filter(|x| x.level <= min).take(limit).cloned().collect()
    }

    /// (erreurs, avertissements) présents dans le tampon.
    pub fn counts(&self) -> (usize, usize) {
        let Ok(l) = self.lines.lock() else { return (0, 0) };
        (l.iter().filter(|x| x.level == Level::ERROR).count(), l.iter().filter(|x| x.level == Level::WARN).count())
    }
}

/// Tampon global du processus (alimenté par [`CaptureLayer`]).
pub fn global() -> &'static LogBuffer {
    static BUF: OnceLock<LogBuffer> = OnceLock::new();
    BUF.get_or_init(LogBuffer::default)
}

/// Couche `tracing` qui recopie les événements INFO et plus graves dans le tampon global.
pub struct CaptureLayer;

#[derive(Default)]
struct Fields { message: String, rest: String }

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" { let _ = write!(self.message, "{value:?}"); }
        else { let _ = write!(self.rest, " {}={value:?}", field.name()); }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" { self.message.push_str(value); }
        else { let _ = write!(self.rest, " {}={value}", field.name()); }
    }
}

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > Level::INFO { return; }
        let mut f = Fields::default();
        event.record(&mut f);
        let mut message = format!("{}{}", f.message, f.rest);
        if message.len() > MAX_LEN {
            let mut cut = MAX_LEN;
            while !message.is_char_boundary(cut) { cut -= 1; }
            message.truncate(cut);
            message.push('…');
        }
        global().push(LogLine { time: chrono::Utc::now().to_rfc3339(), level: *meta.level(), target: meta.target().to_string(), message });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    fn line(level: Level, m: &str) -> LogLine { LogLine { time: String::new(), level, target: "t".into(), message: m.into() } }

    #[test]
    fn buffer_is_bounded_and_filters_by_level() {
        let b = LogBuffer::default();
        for i in 0..CAPACITY + 5 { b.push(line(Level::INFO, &i.to_string())); }
        b.push(line(Level::WARN, "w"));
        b.push(line(Level::ERROR, "e"));
        let all = b.recent(Level::INFO, usize::MAX);
        assert_eq!(all.len(), CAPACITY);
        assert_eq!(all[0].message, "e", "plus récent d'abord");
        assert_eq!(b.recent(Level::WARN, 10).iter().map(|l| l.message.as_str()).collect::<Vec<_>>(), ["e", "w"]);
        assert_eq!(b.counts(), (1, 1));
    }

    #[test]
    fn layer_captures_message_and_fields_but_not_debug() {
        let sub = tracing_subscriber::registry().with(CaptureLayer);
        tracing::subscriber::with_default(sub, || {
            tracing::debug!("ignoré-logbuf-test");
            tracing::warn!(domain = "example.local", "lecture impossible logbuf-test");
        });
        let got = global().recent(Level::TRACE, CAPACITY);
        assert!(got.iter().any(|l| l.level == Level::WARN && l.message == "lecture impossible logbuf-test domain=example.local"), "{got:?}");
        assert!(!got.iter().any(|l| l.message.contains("ignoré-logbuf-test")));
    }
}
