// Package web serves trew's embedded HTTPS administration panel.
package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
)

//go:embed assets/*
var assets embed.FS

type Operations struct {
	Overview func() (any, error)
	Nodes    func() (any, error)
	Network  func() (any, error)
	DNS      func() (any, error)
	Backup   func() ([]byte, error)
	Update   func() error
}

func Handler(password string, ops Operations) http.Handler {
	files, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	routes := http.NewServeMux()
	routes.Handle("GET /", http.FileServerFS(files))
	endpoints := map[string]func() (any, error){
		"overview": ops.Overview, "nodes": ops.Nodes, "network": ops.Network, "dns": ops.DNS,
	}
	for name, load := range endpoints {
		routes.HandleFunc("GET /api/"+name, func(w http.ResponseWriter, r *http.Request) {
			data, err := load()
			if err != nil {
				http.Error(w, "Data unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(data)
		})
	}
	routes.HandleFunc("GET /api/backup", func(w http.ResponseWriter, r *http.Request) {
		data, err := ops.Backup()
		if err != nil {
			http.Error(w, "Backup unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="trew-config.json"`)
		_, _ = w.Write(data)
	})
	updateGate := make(chan struct{}, 1)
	routes.HandleFunc("POST /api/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trew-Action") != "update" || r.Header.Get("Origin") != "https://"+r.Host {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		select {
		case updateGate <- struct{}{}:
			defer func() { <-updateGate }()
		default:
			http.Error(w, "Update already running", http.StatusConflict)
			return
		}
		if err := ops.Update(); err != nil {
			http.Error(w, "Update failed", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	expected := sha256.Sum256([]byte(password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		user, pass, ok := r.BasicAuth()
		actual := sha256.Sum256([]byte(pass))
		if !ok || user != "admin" || subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="trew", charset="UTF-8"`)
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		routes.ServeHTTP(w, r)
	})
}
