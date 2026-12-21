package web

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"time"

	template "github.com/LightInn/argonis/internal/tmpl/html"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
)

type devicesData struct {
	API     APIInfo
	Devices []store.Device
	Pending bool // un appareil attend sa confirmation
	Watch   bool // un QR code est affiché : attendre l'arrivée de l'appareil
	// ClosePair demande de vider le panneau d'appairage (appareil arrivé ou fermeture).
	ClosePair bool
	OOB       bool // fragment renvoyé en échange hors bande (htmx)
	Now       time.Time
	Pair      *pairData
	Folders   []store.Folder // pour un appareil limité à un dossier (lecture seule)
}

type pairData struct {
	Link    string
	QR      template.URL //nolint:forbidigo // image PNG en data URI, fabriquée dans pairDevice
	Expires time.Time
}

func (s *Server) devicesData(r *http.Request) (devicesData, error) {
	ds, err := s.Store.Devices(r.Context())
	if err != nil {
		return devicesData{}, err
	}
	folders, err := s.Store.Folders(r.Context(), store.ScopeOf(r.Context()))
	if err != nil {
		return devicesData{}, err
	}
	d := devicesData{API: s.API, Devices: ds, Now: time.Now(), Folders: folders}
	for _, dev := range ds {
		if dev.Status == store.DevicePending {
			d.Pending = true
		}
	}
	return d, nil
}

func (s *Server) devicesFragment(w http.ResponseWriter, r *http.Request) {
	d, err := s.devicesData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Tant que le QR code est affiché on attend l'appareil ; dès qu'il arrive, le code
	// à usage unique est consommé et le panneau se referme tout seul.
	if r.URL.Query().Get("watch") == "1" {
		if d.Pending {
			d.ClosePair = true
		} else {
			d.Watch = true
		}
	}
	s.render(w, "partials", "devicelist", d)
}

func (s *Server) closePair(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	d, err := s.devicesData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.ClosePair = true
	s.render(w, "partials", "devicelist", d)
}

func (s *Server) pairDevice(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if !s.API.Enabled {
		http.Error(w, "API des appareils désactivée", http.StatusConflict)
		return
	}
	folder := r.FormValue("dossier")
	if ok, err := s.knownFolder(r.Context(), folder); err != nil || !ok {
		http.Error(w, "dossier inconnu", http.StatusBadRequest)
		return
	}
	code, exp, err := s.Store.CreatePairCodeFor(r.Context(), folder)
	if err != nil {
		s.fail(w, err)
		return
	}
	link := remote.PairLink(s.API.URL, s.API.Pin, code, s.API.Instance)
	png, err := qrcode.Encode(link, qrcode.Medium, 320)
	if err != nil {
		s.fail(w, err)
		return
	}
	d, err := s.devicesData(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Pair = &pairData{Link: link, QR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), Expires: exp} //nolint:forbidigo // URL data: fabriquée ici, du base64 seul
	d.Watch, d.OOB = true, true                                                                                                       // le panneau va dans #pair-slot, la liste surveille l'arrivée
	s.render(w, "partials", "pairresponse", d)
}

func (s *Server) deviceAction(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	status := map[string]string{"approve": store.DeviceApproved, "reject": store.DeviceRejected, "revoke": store.DeviceRevoked}[r.PathValue("action")]
	if status == "" {
		http.NotFound(w, r)
		return
	}
	if err := s.Store.SetDeviceStatus(r.Context(), r.PathValue("id"), status); err != nil {
		slog.Warn("appareil", "action", status, "erreur", err)
	} else {
		slog.Info("appareil", "id", r.PathValue("id"), "statut", status)
	}
	s.devicesFragment(w, r)
}
