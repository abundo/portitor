// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
)

const maxBody = 8 << 20

// maxConfirmTimeout caps how long a change may wait for confirmation.
const maxConfirmTimeout = 30 * time.Minute

// Handler returns the management API.
func (a *Agent) Handler() http.Handler {
	routes := a.routes()
	api := a.authMiddleware(routes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An external witness asks for the quorum and votes with the
		// pair's witness secret, from another host.
		if ((r.Method == http.MethodGet && r.URL.Path == "/v1/ha") || (r.Method == http.MethodPost && r.URL.Path == "/v1/ha/vote")) &&
			a.ha.witnessAuth(r) {
			routes.ServeHTTP(w, r)
			return
		}
		// The HA peer's heartbeat, certificate copy and DHCP leases have
		// the pair's secret, not the token, and pass allow_from: the peer
		// is another host. The pair runs the same configuration, so its
		// secret may have the certificates' keys.
		if r.URL.Path == "/v1/ha/heartbeat" || r.URL.Path == "/v1/ha/handover" || r.URL.Path == "/v1/ha/certificates" || r.URL.Path == "/v1/ha/dhcp" {
			method := http.MethodPost
			if r.URL.Path == "/v1/ha/certificates" {
				method = http.MethodGet
			}
			if r.Method != method || !a.ha.heartbeatAuth(r) {
				writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
				return
			}
			if r.URL.Path == "/v1/ha/dhcp" {
				var req agentapi.HADHCPRequest
				if !decode(w, r, &req) {
					return
				}
				rep, err := a.takeDHCPLeases(r.Context(), req)
				if err != nil {
					writeError(w, http.StatusConflict, err)
					return
				}
				writeJSONResponse(w, http.StatusOK, rep)
				return
			}
			if r.URL.Path == "/v1/ha/certificates" {
				certs := a.certs.haCertificates()
				if len(certs) > 0 {
					slog.Debug("ha: certificates sent to the peer", "remote", r.RemoteAddr, "certificates", len(certs))
				}
				writeJSONResponse(w, http.StatusOK, certs)
				return
			}
			var req agentapi.HAHeartbeatRequest
			if !decode(w, r, &req) {
				return
			}
			if r.URL.Path == "/v1/ha/handover" {
				if err := a.ha.takeHandover(req); err != nil {
					writeError(w, http.StatusConflict, err)
					return
				}
				writeJSONResponse(w, http.StatusOK, struct{}{})
				return
			}
			writeJSONResponse(w, http.StatusOK, a.ha.answer(req))
			return
		}
		api.ServeHTTP(w, r)
	})
}

func (a *Agent) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.Status(r.Context()))
	})
	mux.HandleFunc("GET /v1/leases", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, agentapi.LeasesResponse{Client: clientLeases(a.dhcp.Leases(), a.dhcp6.Leases()), Server: a.ServerLeases()})
	})
	mux.HandleFunc("GET /v1/neighbours", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.Neighbours(r.Context()))
	})
	mux.HandleFunc("GET /v1/routing-table", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.RoutingTable(r.Context()))
	})
	mux.HandleFunc("GET /v1/bgp", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.BGP(r.Context()))
	})
	mux.HandleFunc("GET /v1/bgp/routes", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res, err := a.BGPNeighborRoutes(r.Context(), q.Get("instance"), q.Get("vrf"), q.Get("neighbor"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /v1/bgp/neighbor", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res, err := a.BGPNeighborDetail(r.Context(), q.Get("instance"), q.Get("vrf"), q.Get("neighbor"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /v1/ospf", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.OSPF(r.Context()))
	})
	mux.HandleFunc("GET /v1/isis", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.ISIS(r.Context()))
	})
	mux.HandleFunc("GET /v1/vrrp", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.VRRP(r.Context()))
	})
	mux.HandleFunc("GET /v1/ntp", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.NTP(r.Context()))
	})
	mux.HandleFunc("GET /v1/syslog", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.Syslog(r.Context()))
	})
	mux.HandleFunc("GET /v1/integrity", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.Integrity())
	})
	mux.HandleFunc("POST /v1/integrity/reapply", func(w http.ResponseWriter, r *http.Request) {
		if err := a.ReapplyIntegrity(context.WithoutCancel(r.Context())); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, a.Integrity())
	})
	mux.HandleFunc("POST /v1/integrity/acknowledge", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.IntegrityAcknowledge
		if !decode(w, r, &req) {
			return
		}
		if req.User == "" {
			req.User = r.RemoteAddr
		}
		if err := a.IntegrityAcknowledge(req); err != nil {
			status := http.StatusConflict
			var nf errNotFound
			if errors.As(err, &nf) {
				status = http.StatusNotFound
			}
			writeError(w, status, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, a.Integrity())
	})
	mux.HandleFunc("POST /v1/integrity/update-begin", func(w http.ResponseWriter, r *http.Request) {
		a.IntegrityUpdateBegin(r.Context())
		writeJSONResponse(w, http.StatusOK, a.Integrity())
	})
	mux.HandleFunc("POST /v1/integrity/update-end", func(w http.ResponseWriter, r *http.Request) {
		a.IntegrityUpdateEnd(r.Context())
		writeJSONResponse(w, http.StatusOK, a.Integrity())
	})
	mux.HandleFunc("GET /v1/nat64", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.NAT64(r.Context()))
	})
	mux.HandleFunc("GET /v1/ipsec", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.IPsec(r.Context()))
	})
	mux.HandleFunc("GET /v1/openvpn", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.OpenVPN(r.Context()))
	})
	mux.HandleFunc("GET /v1/directory/logins", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		writeJSONResponse(w, http.StatusOK, a.DirectoryLogins(after))
	})
	// Without the interface: the instance's first server (portitor-config
	// before several servers).
	mux.HandleFunc("GET /v1/openvpn/{instance}/ca", func(w http.ResponseWriter, r *http.Request) {
		ca, err := a.OpenVPNCA(r.PathValue("instance"), "")
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, ca)
	})
	mux.HandleFunc("GET /v1/openvpn/{instance}/{interface}/ca", func(w http.ResponseWriter, r *http.Request) {
		ca, err := a.OpenVPNCA(r.PathValue("instance"), r.PathValue("interface"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, ca)
	})
	mux.HandleFunc("GET /v1/ipsec/{instance}/{interface}/ca", func(w http.ResponseWriter, r *http.Request) {
		ca, err := a.IPsecCA(r.PathValue("instance"), r.PathValue("interface"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, ca)
	})
	mux.HandleFunc("GET /v1/bfd", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.BFD(r.Context()))
	})
	mux.HandleFunc("GET /v1/rule-counters", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.RuleCounters(r.Context()))
	})
	mux.HandleFunc("GET /v1/rate-limits", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.RateLimits(r.Context()))
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		qs := r.URL.Query()
		res, err := a.Events(r.Context(), eventQuery(qs.Get, func(k string) []string { return qs[k] }))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.EventPost
		if !decode(w, r, &req) {
			return
		}
		if err := a.PostEvent(req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/alarms", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, agentapi.AlarmsResponse{Alarms: a.events.Alarms()})
	})
	for _, act := range []struct {
		path string
		do   func(agentapi.AlarmAction) error
	}{{"/v1/alarms/ack", a.AckAlarm}, {"/v1/alarms/clear", a.ClearAlarm}} {
		mux.HandleFunc("POST "+act.path, func(w http.ResponseWriter, r *http.Request) {
			var req agentapi.AlarmAction
			if !decode(w, r, &req) {
				return
			}
			if req.User == "" {
				req.User = r.RemoteAddr
			}
			if err := act.do(req); err != nil {
				status := http.StatusConflict
				var nf errNotFound
				if errors.As(err, &nf) {
					status = http.StatusNotFound
				}
				writeError(w, status, err)
				return
			}
			writeJSONResponse(w, http.StatusOK, agentapi.AlarmsResponse{Alarms: a.events.Alarms()})
		})
	}
	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		writeJSONResponse(w, http.StatusOK, agentapi.LogsResponse{Entries: Logs.After(after)})
	})
	mux.HandleFunc("GET /v1/dns-query-log", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		writeJSONResponse(w, http.StatusOK, agentapi.DNSQueryLogResponse{Entries: a.dnsq.After(after)})
	})
	mux.HandleFunc("GET /v1/ids/alerts", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		writeJSONResponse(w, http.StatusOK, agentapi.IDSAlertsResponse{Entries: a.idsLog.After(after)})
	})
	mux.HandleFunc("POST /v1/ids/ruleset/refresh", func(w http.ResponseWriter, r *http.Request) {
		writeStarted(w, "ids ruleset", a.StartIDSRuleset())
	})
	mux.HandleFunc("GET /v1/packet-log", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		writeJSONResponse(w, http.StatusOK, agentapi.PacketLogResponse{Entries: a.pkts.After(after)})
	})
	mux.HandleFunc("POST /v1/render", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.RenderRequest
		if !decode(w, r, &req) {
			return
		}
		res, err := a.Render(req.Document)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/nftables/parse", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.ParseNftablesRequest
		if !decode(w, r, &req) {
			return
		}
		res, err := a.ParseNftables(r.Context(), req.Text)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/apply", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.ApplyRequest
		if !decode(w, r, &req) {
			return
		}
		timeout := time.Duration(req.ConfirmTimeoutSeconds) * time.Second
		if timeout < 0 || timeout > maxConfirmTimeout {
			writeError(w, http.StatusBadRequest, errors.New("confirm_timeout_seconds out of range"))
			return
		}
		// A document from before the pair's last promotion is a stale
		// portitor-config's.
		if h := req.Document.HA; h != nil && h.Epoch < a.ha.epoch() {
			writeError(w, http.StatusConflict, fmt.Errorf("the firewall cluster was promoted since (epoch %d, this configuration's %d): its configuration is the new primary's", a.ha.epoch(), h.Epoch))
			return
		}
		// Apply must finish even if the client goes away (its own rules
		// may be what cut the connection).
		res, err := a.Apply(context.WithoutCancel(r.Context()), req.Document, timeout)
		if err != nil {
			status := http.StatusInternalServerError
			var ve *fwconfig.ValidationError
			if errors.As(err, &ve) {
				status = http.StatusUnprocessableEntity
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(struct {
				agentapi.ErrorResponse
				Result *agentapi.ApplyResult `json:"result,omitempty"`
			}{errorBody(err), res})
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/confirm", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.ConfirmRequest
		if !decode(w, r, &req) {
			return
		}
		if err := a.Confirm(req.Generation); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]any{"confirmed": req.Generation})
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		res, err := a.Rollback(context.WithoutCancel(r.Context()))
		if err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/tasks/run", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.RunRequest
		if decode(w, r, &req) {
			writeStarted(w, req.Name, a.tasks.RunNow(req.Name))
		}
	})
	mux.HandleFunc("POST /v1/iplists/refresh", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.RunRequest
		if decode(w, r, &req) {
			writeStarted(w, req.Name, a.RefreshIPList(req.Name))
		}
	})
	mux.HandleFunc("POST /v1/dns/blocklists/refresh", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.DNSBlocklistRequest
		if decode(w, r, &req) {
			writeStarted(w, req.Name, a.RefreshDNSBlocklist(req.Instance, req.Name))
		}
	})
	mux.HandleFunc("POST /v1/ipsec/reset", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.IPsecResetRequest
		if decode(w, r, &req) {
			slog.Info("api: ipsec reset", "instance", req.Instance, "interface", req.Interface, "user", req.User, "remote", r.RemoteAddr)
			n, err := a.ResetIPsec(r.Context(), req.Instance, req.Interface, req.User)
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			writeJSONResponse(w, http.StatusOK, agentapi.IPsecResetResponse{Ended: n})
		}
	})
	mux.HandleFunc("POST /v1/certificates/renew", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.CertificateRequest
		if decode(w, r, &req) {
			slog.Info("api: certificate renewal", "instance", req.Instance, "certificate", req.Name, "remote", r.RemoteAddr)
			writeStarted(w, req.Name, a.certs.Renew(req.Instance, req.Name))
		}
	})
	mux.HandleFunc("POST /v1/dhcp/renew", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.DHCPRenewRequest
		if !decode(w, r, &req) {
			return
		}
		var ok bool
		switch req.Family {
		case "":
			ok = a.dhcp.Renew(req.Instance, req.Interface)
		case "ipv6":
			ok = a.dhcp6.Renew(req.Instance, req.Interface)
		default:
			writeError(w, http.StatusBadRequest, fmt.Errorf("unknown family %q", req.Family))
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, fmt.Errorf("no DHCP client on %s in %s", req.Interface, req.Instance))
			return
		}
		slog.Info("api: dhcp renew", "instance", req.Instance, "interface", req.Interface, "family", req.Family, "remote", r.RemoteAddr)
		writeJSONResponse(w, http.StatusOK, map[string]any{"renewing": req.Interface})
	})
	mux.HandleFunc("GET /v1/ha", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.haStatus())
	})
	mux.HandleFunc("POST /v1/ha/vote", a.handleHAVote)
	mux.HandleFunc("POST /v1/ha/switchover", func(w http.ResponseWriter, r *http.Request) {
		if err := a.ha.switchover(); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, a.ha.status())
	})
	mux.HandleFunc("GET /v1/ha/peer-config", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.ha.peerConfig())
	})
	mux.HandleFunc("GET /v1/system", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, a.sys.Status(r.Context()))
	})
	mux.HandleFunc("POST /v1/system/jobs", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.SystemJobRequest
		if !decode(w, r, &req) {
			return
		}
		slog.Info("api: update job", "job", req.Job, "release", req.Release, "remote", r.RemoteAddr)
		err := a.sys.Start(r.Context(), req)
		var busy errBusy
		if err != nil && !errors.As(err, &busy) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeStarted(w, req.Job, err)
	})
	mux.HandleFunc("GET /v1/nics/names", func(w http.ResponseWriter, r *http.Request) {
		names, err := LoadNICNames(a.cfg.Paths.StateDir)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, agentapi.NICNamesResponse{Names: nonNilNames(names)})
	})
	mux.HandleFunc("POST /v1/nics/rename", func(w http.ResponseWriter, r *http.Request) {
		var req agentapi.NICRenameRequest
		if !decode(w, r, &req) {
			return
		}
		slog.Info("api: nic rename", "mac", req.MAC, "from", req.From, "name", req.Name, "remote", r.RemoteAddr)
		names, err := a.RenameNIC(req.MAC, req.From, req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, agentapi.NICNamesResponse{Names: nonNilNames(names)})
	})
	mux.HandleFunc("POST /v1/system/reboot", func(w http.ResponseWriter, r *http.Request) {
		slog.Warn("api: reboot requested", "remote", r.RemoteAddr)
		a.sys.Reboot()
		writeJSONResponse(w, http.StatusAccepted, map[string]any{"rebooting": true})
	})
	mux.HandleFunc("GET /v1/certificates/{instance}/{name}", a.handleCertificate)
	mux.HandleFunc("GET /v1/console", a.handleConsole)
	mux.HandleFunc("POST /v1/capture", a.handleCapture)
	mux.HandleFunc("POST /v1/trace", a.handleTrace)
	mux.HandleFunc("POST /v1/probe", a.handleProbe)
	mux.HandleFunc("POST /v1/iperf", a.handleIperf)
	mux.HandleFunc("POST /v1/servicelog", a.handleServiceLog)
	mux.HandleFunc("POST /v1/journal", a.handleJournal)
	mux.HandleFunc("POST /v1/connections", a.handleConnections)
	mux.HandleFunc("POST /v1/connections/flush", a.handleConnectionsFlush)
	return mux
}

func (a *Agent) authMiddleware(next http.Handler) http.Handler {
	var allow []netip.Prefix
	for _, s := range a.cfg.AllowFrom {
		if p, err := netip.ParsePrefix(s); err == nil {
			allow = append(allow, p.Masked())
		}
	}
	want := []byte("Bearer " + a.cfg.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allow) > 0 {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			addr, err := netip.ParseAddr(host)
			ok := false
			if err == nil {
				addr = addr.Unmap()
				// portitor-config on this host, whatever allow_from says.
				ok = addr.IsLoopback()
				for _, p := range allow {
					if p.Contains(addr) {
						ok = true
						break
					}
				}
			}
			if !ok {
				slog.Warn("api: client not in allow_from", "remote", r.RemoteAddr)
				writeError(w, http.StatusForbidden, fmt.Errorf("%s is not in allow_from", remoteHost(r.RemoteAddr)))
				return
			}
		}
		got := []byte(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			slog.Warn("api: bad token", "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, errors.New("wrong token"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

// Serve runs the API until ctx is cancelled.
func (a *Agent) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              a.cfg.Listen,
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Apply can take a while (dnsmgr2, service restarts).
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  2 * time.Minute,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS13},
	}
	errc := make(chan error, 2)
	if a.cfg.DryRun {
		// A dev agent runs unprivileged; the socket is for the firewall.
	} else if ln, err := listenSocket(a.SocketPath()); err != nil {
		slog.Warn("local socket not available", "err", err)
	} else {
		local := &http.Server{Handler: localHandler(a.routes()), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		go func() { errc <- local.Serve(ln) }()
		defer local.Close()
	}
	go func() {
		slog.Info("portitor-agent API listening", "addr", a.cfg.Listen, "tls", a.cfg.TLSCert != "", "dry_run", a.cfg.DryRun)
		if a.cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(a.cfg.TLSCert, a.cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// SocketPath is the local API socket the portitor command talks to.
func (a *Agent) SocketPath() string {
	return filepath.Join(a.cfg.Paths.RunDir, SocketName)
}

// SocketName is the local socket's name in run_dir.
const SocketName = "agent.sock"

// listenSocket listens on a Unix socket only root can connect to: the
// file mode is the socket's authentication.
func listenSocket(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// localWrites are the POST routes the local socket serves: actions for
// the console when portitor-config can't reach the firewall, none of which
// changes the configuration.
var localWrites = map[string]bool{
	"/v1/confirm":                true,
	"/v1/rollback":               true,
	"/v1/dhcp/renew":             true,
	"/v1/iplists/refresh":        true,
	"/v1/dns/blocklists/refresh": true,
	"/v1/ids/ruleset/refresh":    true,
	"/v1/connections/flush":      true,
	"/v1/ha/vote":                true,
	"/v1/ha/switchover":          true,
	// install.py, around an update run from the shell.
	"/v1/integrity/update-begin": true,
	"/v1/integrity/update-end":   true,
}

// localHandler serves the API's GET routes and localWrites, without the
// token: the socket's permissions already limit it to root.
// Configuration changes go through portitor-config.
func localHandler(api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && !(r.Method == http.MethodPost && localWrites[r.URL.Path]) {
			writeError(w, http.StatusMethodNotAllowed, errors.New("not served on the local socket"))
			return
		}
		if r.Method == http.MethodPost {
			r.RemoteAddr = "local socket"
		}
		api.ServeHTTP(w, r)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

// writeStarted answers a request to start a task or download: 202, or
// why it could not start.
func writeStarted(w http.ResponseWriter, name string, err error) {
	var nf errNotFound
	var busy errBusy
	switch {
	case errors.As(err, &nf):
		writeError(w, http.StatusNotFound, err)
	case errors.As(err, &busy):
		writeError(w, http.StatusConflict, err)
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
	default:
		writeJSONResponse(w, http.StatusAccepted, map[string]any{"started": name})
	}
}

func errorBody(err error) agentapi.ErrorResponse {
	body := agentapi.ErrorResponse{Error: err.Error()}
	var ve *fwconfig.ValidationError
	if errors.As(err, &ve) {
		body.Problems = ve.Problems
	}
	return body
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSONResponse(w, status, errorBody(err))
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handleCertificate hands out a stored certificate and its key, for
// portitor-config's tls_certificate. Only a complete one (acme.Load).
func (a *Agent) handleCertificate(w http.ResponseWriter, r *http.Request) {
	inst, name := r.PathValue("instance"), r.PathValue("name")
	if !fwconfig.ValidDefaultInstanceName(inst) || !fwconfig.ValidFileName(name) {
		writeError(w, http.StatusBadRequest, errors.New("bad instance or certificate name"))
		return
	}
	dir := a.cfg.Paths.CertificateDir(inst, name)
	if acme.Load(dir) == nil {
		writeError(w, http.StatusNotFound, fmt.Errorf("no certificate %s/%s yet", inst, name))
		return
	}
	chain, err := os.ReadFile(filepath.Join(dir, acme.FullChainFile))
	if err == nil {
		var key []byte
		if key, err = os.ReadFile(filepath.Join(dir, acme.PrivKeyFile)); err == nil {
			writeJSONResponse(w, http.StatusOK, agentapi.CertificateFiles{FullChain: string(chain), PrivKey: string(key)})
			return
		}
	}
	writeError(w, http.StatusInternalServerError, err)
}

// remoteHost is the address of a request's remote end, without the port.
func remoteHost(remote string) string {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().String()
	}
	return remote
}
