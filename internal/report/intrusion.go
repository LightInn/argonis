package report

import "time"

// Intrusion est un passage du contrôle d'intrusion d'un secondaire, tel qu'il l'envoie au
// principal : ce que chaque contrôle a observé, et ce que le passage a pu faire. Le principal
// le range comme un passage de sa propre machine (référence, signaux, alertes). Un principal
// plus ancien ne connaît pas ce point d'entrée : le secondaire garde alors son contrôle pour lui.
type Intrusion struct {
	Version    string    `json:"version"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Ran : contrôles terminés, et pour chacun si la disparition d'un élément est un changement.
	Ran map[string]bool `json:"ran"`
	// Scopes : le périmètre de chaque contrôle (intrusion.Check.Scope).
	Scopes       map[string]int    `json:"scopes,omitempty"`
	Unreadable   map[string]string `json:"unreadable,omitempty"`
	Unavailable  map[string]string `json:"unavailable,omitempty"`
	Skipped      []string          `json:"skipped,omitempty"`
	Incomplete   bool              `json:"incomplete,omitempty"`
	Files        int64             `json:"files"`
	Bytes        int64             `json:"bytes"`
	CPUms        int64             `json:"cpu_ms"`
	Observations []IntrusionObs    `json:"observations"`
	// Retry : un contrôle n'a pas abouti pour une cause passagère (machine trop chargée) : le
	// passage est à refaire bientôt. Pour la machine qui l'a fait, jamais envoyé.
	Retry bool `json:"-"`
}

// IntrusionObs : une observation (voir intrusion.Observation).
type IntrusionObs struct {
	Check       string    `json:"check"`
	Key         string    `json:"key"`
	Kind        string    `json:"kind"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Path        string    `json:"path,omitempty"`
	Size        int64     `json:"size,omitempty"`
	ModTime     time.Time `json:"mtime,omitzero"`
	Expected    bool      `json:"expected,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Package     string    `json:"package,omitempty"`
	Program     string    `json:"program,omitempty"` // ajouté : absent d'un secondaire plus ancien
	Settles     string    `json:"settles,omitempty"` // ajouté : la règle que cet état règle (intrusion.Observation)
	Inert       bool      `json:"inert,omitempty"`
	Since       int       `json:"since,omitempty"`
}
