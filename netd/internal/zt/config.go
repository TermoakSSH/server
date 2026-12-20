// Package zt joins ZeroTier networks in user space by spawning one isolated
// termoak-zt-worker child process (linked against libzt) per network.
//
// Because libzt maintains a single ZeroTier node per OS process, running one
// worker process per network guarantees strict per-user and per-network
// isolation (separate identity, lwIP stack, routes and memory space), while
// keeping termoak-netd itself pure Go (CGO_ENABLED=0).
//
// Optional ZeroTier Central (or self-hosted controller) API tokens are used
// over HTTPS in pure Go to auto-authorize the server's node, list network
// members for "Import hosts", resolve member names when dialling, and clean
// up the member when the network is deleted.
package zt

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/TermoakSSH/server/netd/internal/proto"
)

// DefaultCentralURL is ZeroTier Central's API base URL.
const DefaultCentralURL = "https://api.zerotier.com"

// DefaultMaxZerotier caps concurrent ZeroTier worker processes by default.
// Each termoak-zt-worker runs an isolated libzt + lwIP process (~6-15 MiB).
const DefaultMaxZerotier = 16

// Config is Network.zerotier (the non-secret part).
type Config struct {
	// NetworkID is the 16-hex-digit ZeroTier network ID.
	NetworkID string `json:"network_id"`
	// CentralURL is an optional ZeroTier Central or self-hosted controller
	// base URL (default: https://api.zerotier.com). Only used with an API token.
	CentralURL *string `json:"central_url"`
}

// Secret is NetworkSecret (the ZeroTier field).
type Secret struct {
	// APIToken is an optional ZeroTier Central API token (or self-hosted
	// controller auth token) used to authorize the server's node and list
	// members.
	APIToken string `json:"api_token"`
}

// plan is a parsed, validated ZeroTier network configuration.
type plan struct {
	id         string
	nodeName   string
	networkID  string // 16 lowercase hex digits
	centralURL string // normalized base URL (never empty)
	apiToken   string // optional
}

var nwidPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// DefaultNodeName names the server's ZeroTier member in Central:
// termoak-<last 8 hex digits of the Termoak network UUID>.
func DefaultNodeName(id string) string {
	var hex []rune
	for _, r := range strings.ToLower(id) {
		if unicode.IsDigit(r) || (r >= 'a' && r <= 'z') {
			hex = append(hex, r)
		}
	}
	if len(hex) > 8 {
		hex = hex[len(hex)-8:]
	}
	if len(hex) == 0 {
		return "termoak"
	}
	return "termoak-" + string(hex)
}

// ValidateNetworkID checks and normalizes a 16-hex-digit ZeroTier network ID.
func ValidateNetworkID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	if !nwidPattern.MatchString(id) {
		return "", errors.New("a ZeroTier network ID has 16 hexadecimal digits")
	}
	return id, nil
}

// ValidateCentralURL checks an optional ZeroTier Central / controller URL.
func ValidateCentralURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid ZeroTier Central URL %q (expected https://api.zerotier.com)", raw)
	}
	if u.User != nil {
		return "", errors.New("the ZeroTier Central URL cannot carry a user or password")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the ZeroTier Central URL cannot have a query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

// ValidateAPIToken checks the shape of an API token (printable ASCII without spaces).
func ValidateAPIToken(token string) error {
	if len(token) > 1024 {
		return errors.New("the ZeroTier API token is too long")
	}
	for _, r := range token {
		if r <= ' ' || r > '~' {
			return errors.New("the ZeroTier API token has spaces or characters that are not printable ASCII")
		}
	}
	return nil
}

// parse validates spec without ever echoing the API token.
func parse(spec *proto.Spec) (*plan, error) {
	var cfg Config
	if len(spec.Config) > 0 && string(spec.Config) != "null" {
		if err := json.Unmarshal(spec.Config, &cfg); err != nil {
			return nil, fmt.Errorf("invalid ZeroTier configuration: %w", err)
		}
	}
	var sec Secret
	if len(spec.Secret) > 0 && string(spec.Secret) != "null" {
		if err := json.Unmarshal(spec.Secret, &sec); err != nil {
			return nil, errors.New("invalid ZeroTier secret")
		}
	}
	nwid, err := ValidateNetworkID(cfg.NetworkID)
	if err != nil {
		return nil, err
	}
	central := DefaultCentralURL
	if cfg.CentralURL != nil {
		u, err := ValidateCentralURL(*cfg.CentralURL)
		if err != nil {
			return nil, err
		}
		if u != "" {
			central = u
		}
	}
	token := strings.TrimSpace(sec.APIToken)
	if token != "" {
		if err := ValidateAPIToken(token); err != nil {
			return nil, err
		}
	}
	return &plan{
		id:         spec.ID,
		nodeName:   DefaultNodeName(spec.ID),
		networkID:  nwid,
		centralURL: central,
		apiToken:   token,
	}, nil
}

// workerStatus is the JSON response of termoak-zt-worker's {"op":"status"}.
type workerStatus struct {
	OK             bool     `json:"ok"`
	NodeOnline     bool     `json:"node_online"`
	NodeID         string   `json:"node_id"`
	NetStatus      string   `json:"net_status"`
	TransportReady bool     `json:"transport_ready"`
	NetName        string   `json:"net_name"`
	Addresses      []string `json:"addresses"`
	Routes         []string `json:"routes"`
	RxBytes        uint64   `json:"rx_bytes"`
	TxBytes        uint64   `json:"tx_bytes"`
	Fatal          bool     `json:"fatal"`
	Error          string   `json:"error"`
}

type mapped struct {
	state   string
	auth    string
	message string
}

// mapState turns the worker's ZeroTier status into netd's Status state.
func mapState(ws workerStatus, nwid string, hasToken bool, authErr string) mapped {
	if ws.Fatal {
		msg := ws.Error
		if msg == "" {
			msg = "the ZeroTier node encountered a fatal error"
		}
		return mapped{state: proto.StateError, message: msg}
	}
	switch ws.NetStatus {
	case "OK":
		if ws.TransportReady && len(ws.Addresses) > 0 {
			return mapped{state: proto.StateUp}
		}
		if ws.TransportReady {
			return mapped{state: proto.StateUp}
		}
		return mapped{state: proto.StateStarting, message: "waiting for ZeroTier IP address assignment"}
	case "ACCESS_DENIED":
		msg := fmt.Sprintf("authorize node %s on ZeroTier network %s", ws.NodeID, nwid)
		if ws.NodeID == "" {
			msg = fmt.Sprintf("authorize this server's node on ZeroTier network %s", nwid)
		}
		if hasToken && authErr != "" {
			msg = fmt.Sprintf("automatic authorization failed (%s): %s", authErr, msg)
		}
		return mapped{state: proto.StateNeedsAuth, auth: proto.AuthApproval, message: msg}
	case "NOT_FOUND":
		return mapped{state: proto.StateError, message: fmt.Sprintf("ZeroTier network %s was not found: check the 16-digit network ID", nwid)}
	case "PORT_ERROR":
		return mapped{state: proto.StateError, message: "ZeroTier worker encountered a local port error"}
	case "CLIENT_TOO_OLD":
		return mapped{state: proto.StateError, message: "the ZeroTier controller requires a newer client version"}
	}
	if !ws.NodeOnline {
		return mapped{state: proto.StateStarting, message: "connecting to ZeroTier root servers"}
	}
	return mapped{state: proto.StateStarting, message: fmt.Sprintf("joining ZeroTier network %s", nwid)}
}
