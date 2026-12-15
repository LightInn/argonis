package web

import (
	"encoding/base64"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
)

type devicesData struct {
	API     APIInfo
	Devices []store.Device
	Pending bool
	Now     time.Time
	Pair    *pairData
}

type pairData struct {
	Link    string
	QR      template.URL // image PNG en data URI
	Expires time.Time
}

func (s *Server) devicesData(r *http.Request) (devicesData, error) {
	ds, err := s.Store.Devices(r.Context())
	if err != nil {
		return devicesData{}, err
	}
	d := devicesData{API: s.API, Devices: ds, Now: time.Now()}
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
	s.render(w, "partials", "devices", d)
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
	code, exp, err := s.Store.CreatePairCode(r.Context())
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
	d.Pair = &pairData{Link: link, QR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), Expires: exp}
	d.Pending = true // surveille l'arrivée de la demande
	s.render(w, "partials", "devices", d)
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
