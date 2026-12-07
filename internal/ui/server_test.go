package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	if !strings.Contains(rec.Body.String(), "topologySvg") || !strings.Contains(rec.Body.String(), "btnShutdownApp") || !strings.Contains(rec.Body.String(), "btnSaveRouting") {
		t.Fatalf("expected embedded index.html to expose topologySvg, btnShutdownApp, and btnSaveRouting")
	}
	if strings.Contains(rec.Body.String(), "https://") || strings.Contains(rec.Body.String(), "http://") {
		t.Fatalf("embedded index.html must have zero external CDN references")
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

	// Verify default routing config has RelayRateLimitKbps == 0 (disabled/unlimited by default)
	if def := eng.Status().Routing; def.RelayRateLimitKbps != 0 || !def.AllowRelay || def.AutoBypassDegraded || def.MaxRelayHops != 2 {
		t.Fatalf("unexpected default routing config: %+v", def)
	}

	// Verify /api/mesh/topology
	topoReq := httptest.NewRequest(http.MethodGet, "/api/mesh/topology", nil)
	topoRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(topoRec, topoReq)
	if topoRec.Code != http.StatusOK || !strings.Contains(topoRec.Body.String(), `"topology"`) {
		t.Fatalf("unexpected /api/mesh/topology response: %d %s", topoRec.Code, topoRec.Body.String())
	}

	// Verify /api/routing/config update & readback
	rtReq := httptest.NewRequest(http.MethodPost, "/api/routing/config",
		bytes.NewBufferString(`{"allow_relay":true,"auto_bypass_degraded":true,"max_relay_hops":3,"relay_rate_limit_kbps":8192}`))
	rtRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rtRec, rtReq)
	if rtRec.Code != http.StatusOK {
		t.Fatalf("routing config POST failed: %d %s", rtRec.Code, rtRec.Body.String())
	}
	var rtResp struct {
		OK      bool                       `json:"ok"`
		Routing core.ResolvedRoutingConfig `json:"routing"`
	}
	if err := json.Unmarshal(rtRec.Body.Bytes(), &rtResp); err != nil || !rtResp.OK || rtResp.Routing.MaxRelayHops != 3 || !rtResp.Routing.AutoBypassDegraded || rtResp.Routing.RelayRateLimitKbps != 8192 {
		t.Fatalf("unexpected routing config response: %+v", rtResp)
	}

	// Verify /api/games/select alias
	aliasReq := httptest.NewRequest(http.MethodPost, "/api/games/select", bytes.NewBufferString(`{"game_id":"war3_124e"}`))
	aliasRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(aliasRec, aliasReq)
	if aliasRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/games/select alias, got %d %s", aliasRec.Code, aliasRec.Body.String())
	}

	// Verify /api/ui/focus
	focReq := httptest.NewRequest(http.MethodPost, "/api/ui/focus", nil)
	focRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(focRec, focReq)
	if focRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/ui/focus, got %d", focRec.Code)
	}

	// Verify /api/shutdown invokes callback cleanly
	var shutFired atomic.Bool
	srv.SetOnShutdown(func() { shutFired.Store(true) })
	shReq := httptest.NewRequest(http.MethodPost, "/api/shutdown", nil)
	shRec := httptest.NewRecorder()
	srv.mux.ServeHTTP(shRec, shReq)
	if shRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/shutdown, got %d", shRec.Code)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for !shutFired.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !shutFired.Load() {
		t.Fatal("expected /api/shutdown to trigger onShutdown callback")
	}
}
