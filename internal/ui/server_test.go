package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"v6_4each/internal/core"
	"v6_4each/internal/diagtest"
	"v6_4each/internal/games"
	"v6_4each/internal/obs"
)

func TestUIServerRoutesAndEmbeddedAssets(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	repo, err := games.NewRepo()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := core.NewEngine(core.EngineDeps{Obs: hub, Games: repo})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(eng, hub, repo)
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v6_4Each") {
		t.Fatalf("unexpected index response: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "gameMismatchNotice") || !strings.Contains(rec.Body.String(), "btnExitDryRun") {
		t.Fatalf("expected embedded index.html to expose rule-mismatch & exit-dry-run controls")
	}

	jsReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	jsRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Body.String(), "renderGameMismatch") || !strings.Contains(jsRec.Body.String(), "restartEngineWithCurrentConfig") {
		t.Fatalf("expected embedded app.js to include game mismatch sync and dry-run restart handlers")
	}

	reqGames := httptest.NewRequest(http.MethodGet, "/api/games", nil)
	recGames := httptest.NewRecorder()
	srv.mux.ServeHTTP(recGames, reqGames)
	var out struct {
		Games []core.GameProfile `json:"games"`
	}
	if err := json.Unmarshal(recGames.Body.Bytes(), &out); err != nil || len(out.Games) != 5 {
		t.Fatalf("expected 5 embedded games (including open_world and generic_lan), got %d (err=%v)", len(out.Games), err)
	}

	// Custom generic game rule configuration
	customReq := httptest.NewRequest(http.MethodPost, "/api/game/custom", bytes.NewBufferString(`{"broadcast_all_ports":false,"ports_spec":"7777, 2302-2400"}`))
	customRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(customRec, customReq)
	if customRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on custom generic rule, got %d: %s", customRec.Code, customRec.Body.String())
	}

	// Start loopback connectivity test server -> probe -> stop
	tsReq := httptest.NewRequest(http.MethodPost, "/api/testserver/start", bytes.NewBufferString(`{"loopback":true,"port":0}`))
	tsRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(tsRec, tsReq)
	if tsRec.Code != http.StatusOK {
		t.Fatalf("testserver start failed: %d %s", tsRec.Code, tsRec.Body.String())
	}
	var tsResp struct {
		TestServer diagtest.ServerStatus `json:"test_server"`
	}
	if err := json.Unmarshal(tsRec.Body.Bytes(), &tsResp); err != nil || !tsResp.TestServer.Running {
		t.Fatalf("unexpected testserver response: %s", tsRec.Body.String())
	}

	probeBody := fmt.Sprintf(`{"target":"[::1]:%d","count":3}`, tsResp.TestServer.Port)
	prReq := httptest.NewRequest(http.MethodPost, "/api/testserver/probe", bytes.NewBufferString(probeBody))
	prRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(prRec, prReq)
	if prRec.Code != http.StatusOK {
		t.Fatalf("testserver probe failed: %d %s", prRec.Code, prRec.Body.String())
	}
	var prResp struct {
		Report diagtest.ProbeReport `json:"report"`
	}
	if err := json.Unmarshal(prRec.Body.Bytes(), &prResp); err != nil || !prResp.Report.TCPOK || prResp.Report.UDPReceived != 3 {
		t.Fatalf("expected loopback TCP+UDP probe pass, got %+v", prResp.Report)
	}
}
