//! Les pages : une par fichier. Celles d'un serveur (`overview`, `findings`) passent d'abord par
//! `server::gate`, qui montre à leur place l'attente, le refus ou la connexion en cours.

pub mod detail;
pub mod findings;
pub mod history;
pub mod intrusions;
pub mod overview;
pub mod pair;
pub mod projects;
pub mod server;
pub mod settings;
