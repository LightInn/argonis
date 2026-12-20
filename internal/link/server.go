package link

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Limites des corps de requête.
const (
	maxCompressed   = 64 << 20
	maxUncompressed = 512 << 20
)

// Server reçoit les secondaires. Il tourne dans le processus du dashboard (sans
// privilèges), sur un port distinct.
type Server struct {
	Store   *store.Store
	Version string           // version du principal, annoncée aux secondaires
	Now     func() time.Time // remplaçable dans les tests
}

// JoinRequest est la demande d'enregistrement d'un secondaire.
type JoinRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Secret    string `json:"secret"`
	Version   string `json:"version"`
}

// ReportResponse répond à un envoi d'inventaire. PrimaryVersion n'est pas un ordre : le
// secondaire ne l'utilise que pour savoir qu'une version plus récente que la sienne
// existe, et ne télécharge alors que la release officielle de GitHub, vérifiée par SHA-256.
type ReportResponse struct {
	Status         string `json:"status"`
	PrimaryVersion string `json:"primary_version,omitempty"`
}

// StatusRequest signale au principal qu'un tour du secondaire a échoué, et pourquoi.
type StatusRequest struct {
	Error   string `json:"error"`
	Version string `json:"version"`
}

// TasksRequest : le secondaire vient chercher ses tâches (chaque minute).
type TasksRequest struct {
	Version string `json:"version"`
}

// Task est une tâche de la liste fermée (store.TaskKinds) : jamais une commande libre.
type Task struct {
	ID   int64  `json:"id"`
	Kind string `json:"kind"`
}

// TasksResponse donne au plus une tâche à faire.
type TasksResponse struct {
	Task           *Task  `json:"task,omitempty"`
	PrimaryVersion string `json:"primary_version,omitempty"`
}

// TaskDoneRequest rapporte l'issue d'une tâche.
type TaskDoneRequest struct {
	ID      int64  `json:"id"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// MissingRequest demande quelles images analyser.
type MissingRequest struct {
	ImageIDs []string `json:"image_ids"`
}

// MissingResponse liste les images que le principal n'a pas.
type MissingResponse struct {
	Missing []string `json:"missing"`
}

// Handler renvoie les routes du lien.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", s.join)
	mux.HandleFunc("POST /v1/images/missing", s.signed(s.missing))
	mux.HandleFunc("POST /v1/report", s.signed(s.report))
	mux.HandleFunc("POST /v1/status", s.signed(s.status))
	mux.HandleFunc("POST /v1/tasks", s.signed(s.tasks))
	mux.HandleFunc("POST /v1/tasks/done", s.signed(s.taskDone))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	return mux
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	writeJSON(w, map[string]string{"error": msg})
}

// writeJSON envoie une réponse JSON ; un secondaire parti entre-temps n'a plus rien à recevoir.
func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("réponse non envoyée", "erreur", err)
	}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, maxCompressed))
}

func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r)
	if err != nil {
		httpError(w, http.StatusRequestEntityTooLarge, "requête trop grande")
		return
	}
	var req JoinRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "requête illisible")
		return
	}
	if !ingest.ValidNodeName(req.Name) {
		httpError(w, http.StatusBadRequest, "nom de machine invalide (lettres, chiffres, . _ -)")
		return
	}
	if !ValidPublicKey(req.PublicKey) {
		httpError(w, http.StatusBadRequest, "clé publique invalide")
		return
	}
	err = s.Store.JoinNode(r.Context(), req.Secret, req.Name, req.PublicKey, req.Version)
	switch {
	case errors.Is(err, store.ErrBadToken):
		slog.Warn("enregistrement refusé : jeton invalide", "machine", req.Name, "adresse", r.RemoteAddr)
		// Ralentit qui tente de deviner un jeton.
		time.Sleep(time.Second)
		httpError(w, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, store.ErrNameTaken):
		httpError(w, http.StatusConflict, err.Error()+" : choisissez un autre nom (--name) ou révoquez l'ancienne")
		return
	case err != nil:
		slog.Error("enregistrement", "erreur", err)
		httpError(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	slog.Info("machine enregistrée", "machine", req.Name, "adresse", r.RemoteAddr)
	writeJSON(w, map[string]string{"node": req.Name})
}

type signedHandler func(ctx context.Context, w http.ResponseWriter, node string, body []byte)

// signed vérifie l'identité du secondaire avant de traiter la requête.
func (s *Server) signed(next signedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := readBody(w, r)
		if err != nil {
			httpError(w, http.StatusRequestEntityTooLarge, "requête trop grande")
			return
		}
		node := r.Header.Get(HeaderNode)
		if code, msg := s.authenticate(r, node, body); code != 0 {
			httpError(w, code, msg)
			return
		}
		if r.Header.Get("Content-Encoding") == "gzip" {
			if body, err = gunzip(body); err != nil {
				httpError(w, gzipStatus(err), err.Error())
				return
			}
		}
		next(r.Context(), w, node, body)
	}
}

// authenticate vérifie que la requête est signée par la clé de la machine node ; en cas de
// refus, il renvoie le statut HTTP et le message à répondre (code 0 : acceptée).
func (s *Server) authenticate(r *http.Request, node string, body []byte) (code int, msg string) {
	key, ok, err := s.Store.NodeKey(r.Context(), node)
	if err != nil {
		return http.StatusInternalServerError, "erreur interne"
	}
	if !ok {
		return http.StatusUnauthorized, "machine inconnue ou révoquée"
	}
	if err := Verify(key, r.Method, r.URL.Path, node, r.Header.Get(HeaderTime), r.Header.Get(HeaderSignature), body, s.now()); err != nil {
		slog.Warn("requête refusée", "machine", node, "adresse", r.RemoteAddr, "raison", err)
		return http.StatusUnauthorized, err.Error()
	}
	return 0, ""
}

// Refus d'un corps compressé.
var (
	errBadGzip  = errors.New("gzip illisible")
	errTooLarge = errors.New("inventaire trop grand")
)

// gunzip décompresse un corps signé, borné à maxUncompressed.
func gunzip(body []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, errBadGzip
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxUncompressed+1))
	if err != nil || len(out) > maxUncompressed {
		return nil, errTooLarge
	}
	return out, nil
}

// gzipStatus : le statut HTTP d'un refus de gunzip.
func gzipStatus(err error) int {
	if errors.Is(err, errBadGzip) {
		return http.StatusBadRequest
	}
	return http.StatusRequestEntityTooLarge
}

func (s *Server) missing(ctx context.Context, w http.ResponseWriter, node string, body []byte) {
	var req MissingRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "requête illisible")
		return
	}
	missing, err := ingest.MissingImages(ctx, s.Store, node, req.ImageIDs)
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, MissingResponse{Missing: missing})
}

func (s *Server) report(ctx context.Context, w http.ResponseWriter, node string, body []byte) {
	var rep report.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		httpError(w, http.StatusBadRequest, "inventaire illisible")
		return
	}
	if err := ingest.Apply(ctx, s.Store, node, store.RoleSecondary, rep); err != nil {
		slog.Warn("inventaire refusé", "machine", node, "erreur", err)
		_ = s.Store.NoteNodeError(ctx, node, rep.Version, "inventaire refusé par le principal : "+err.Error())
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Le collecteur croisera les nouveaux paquets avec OSV sous 10 s.
	if err := s.Store.RequestScan(ctx, "match"); err != nil {
		slog.Error("demande de correspondance", "erreur", err)
	}
	slog.Info("inventaire reçu", "machine", node, "conteneurs", len(rep.Containers), "images analysées", len(rep.Images))
	writeJSON(w, ReportResponse{Status: "ok", PrimaryVersion: s.Version})
}

// status enregistre l'échec signalé par un secondaire : le dashboard dit pourquoi il se tait.
func (s *Server) status(ctx context.Context, w http.ResponseWriter, node string, body []byte) {
	var req StatusRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "requête illisible")
		return
	}
	if len(req.Version) > 64 {
		req.Version = req.Version[:64]
	}
	if err := s.Store.NoteNodeError(ctx, node, req.Version, req.Error); err != nil {
		httpError(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	slog.Warn("un secondaire signale un échec", "machine", node, "erreur", req.Error)
	writeJSON(w, map[string]string{"status": "ok"})
}

// tasks remet au secondaire sa prochaine tâche, demandée depuis le dashboard.
func (s *Server) tasks(ctx context.Context, w http.ResponseWriter, node string, body []byte) {
	var req TasksRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "requête illisible")
		return
	}
	if len(req.Version) > 64 {
		req.Version = req.Version[:64]
	}
	t, ok, err := s.Store.TakeNodeTask(ctx, node, req.Version)
	if err != nil {
		slog.Error("tâches d'un secondaire", "machine", node, "erreur", err)
		httpError(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	resp := TasksResponse{PrimaryVersion: s.Version}
	if ok {
		resp.Task = &Task{ID: t.ID, Kind: t.Kind}
		slog.Info("tâche remise à un secondaire", "machine", node, "tâche", t.Kind)
	}
	writeJSON(w, resp)
}

// taskDone enregistre l'issue d'une tâche.
func (s *Server) taskDone(ctx context.Context, w http.ResponseWriter, node string, body []byte) {
	var req TaskDoneRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpError(w, http.StatusBadRequest, "requête illisible")
		return
	}
	err := s.Store.FinishNodeTask(ctx, node, req.ID, req.OK, req.Message)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "tâche inconnue")
		return
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}
