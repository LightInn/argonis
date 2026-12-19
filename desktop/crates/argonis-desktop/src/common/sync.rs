//! Verrous partagés entre l'interface et ses fils de travail.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// Prend le verrou, même si un fil a paniqué en le tenant : l'état gardé (une connexion, un
/// statut) reste lisible, et l'interface ne doit pas tomber avec lui.
pub fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
