package store

// ResetDerivedCache vide le cache du classement des textes : un processus qui démarre.
func ResetDerivedCache() { derived = derivedCache{} }

// DerivedComputed : le nombre de passages des règles de texte depuis ResetDerivedCache.
func DerivedComputed() int64 { return derived.computed.Load() }
