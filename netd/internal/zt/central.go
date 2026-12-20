package zt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/TermoakSSH/server/netd/internal/proto"
)

const (
	centralTimeout = 10 * time.Second
	maxCentralBody = 4 << 20 // 4 MiB
)

// centralClient talks to ZeroTier Central API v1 (https://api.zerotier.com)
// or a self-hosted ZeroTier controller (when baseURL ends with /controller,
// using X-ZT1-Auth; otherwise ZeroTier Central's /api/v1 with Authorization: token).
type centralClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newCentralClient(baseURL, token string, hc *http.Client) *centralClient {
	if hc == nil {
		hc = &http.Client{
			Timeout: centralTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return fmt.Errorf("too many redirects")
				}
				// Never leak the API token across hosts.
				if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					req.Header.Del("Authorization")
					req.Header.Del("X-ZT1-Auth")
				}
				return nil
			},
		}
	}
	return &centralClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    hc,
	}
}

func (c *centralClient) isSelfHostedController() bool {
	return strings.HasSuffix(c.baseURL, "/controller")
}

func (c *centralClient) membersURL(nwid string) string {
	if c.isSelfHostedController() {
		return fmt.Sprintf("%s/network/%s/member", c.baseURL, nwid)
	}
	return fmt.Sprintf("%s/api/v1/network/%s/member", c.baseURL, nwid)
}

func (c *centralClient) memberURL(nwid, nodeID string) string {
	return c.membersURL(nwid) + "/" + nodeID
}

func (c *centralClient) setAuth(req *http.Request) {
	if c.isSelfHostedController() {
		req.Header.Set("X-ZT1-Auth", c.token)
	} else {
		req.Header.Set("Authorization", "token "+c.token)
	}
}

func (c *centralClient) do(ctx context.Context, method, rawURL string, payload any) ([]byte, int, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, 0, err
	}
	c.setAuth(req)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCentralBody))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return data, resp.StatusCode, nil
}

// AuthorizeMember authorizes nodeID on nwid (and sets its member name in Central).
func (c *centralClient) AuthorizeMember(ctx context.Context, nwid, nodeID, name string) error {
	var payload any
	if c.isSelfHostedController() {
		payload = map[string]any{"authorized": true}
	} else {
		payload = map[string]any{
			"name":        name,
			"description": "Termoak server node",
			"config":      map[string]any{"authorized": true},
		}
	}
	_, status, err := c.do(ctx, http.MethodPost, c.memberURL(nwid, nodeID), payload)
	if err != nil {
		return fmt.Errorf("could not reach ZeroTier API: %w", err)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("the ZeroTier API rejected the API token (HTTP %d)", status)
	}
	if status == http.StatusNotFound {
		return fmt.Errorf("ZeroTier network %s was not found in the API (HTTP 404)", nwid)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("ZeroTier API returned HTTP %d", status)
	}
	return nil
}

// DeleteMember removes (or deauthorizes) our server node from the network on forget.
func (c *centralClient) DeleteMember(ctx context.Context, nwid, nodeID string) error {
	if nodeID == "" {
		return nil
	}
	_, status, err := c.do(ctx, http.MethodDelete, c.memberURL(nwid, nodeID), nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || (status >= 200 && status < 300) {
		return nil
	}
	return fmt.Errorf("ZeroTier API delete returned HTTP %d", status)
}

type centralMember struct {
	NodeID        string `json:"nodeId"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Online        *bool  `json:"online"`
	LastOnline    int64  `json:"lastOnline"`
	LastSeen      int64  `json:"lastSeen"`
	Hidden        bool   `json:"hidden"`
	ClientVersion string `json:"clientVersion"`
	Config        struct {
		Authorized    bool     `json:"authorized"`
		IPAssignments []string `json:"ipAssignments"`
	} `json:"config"`
}

type controllerMember struct {
	ID            string   `json:"id"`
	Address       string   `json:"address"`
	Authorized    bool     `json:"authorized"`
	IPAssignments []string `json:"ipAssignments"`
}

// ListMembers lists authorized members of nwid (excluding selfNodeID).
func (c *centralClient) ListMembers(ctx context.Context, nwid, selfNodeID string) ([]proto.Peer, error) {
	data, status, err := c.do(ctx, http.MethodGet, c.membersURL(nwid), nil)
	if err != nil {
		return nil, fmt.Errorf("could not reach ZeroTier API: %w", err)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return nil, fmt.Errorf("the ZeroTier API rejected the API token (HTTP %d)", status)
	}
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("ZeroTier network %s was not found in the API (HTTP 404)", nwid)
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("ZeroTier API returned HTTP %d", status)
	}

	selfLower := strings.ToLower(strings.TrimSpace(selfNodeID))

	if c.isSelfHostedController() {
		// Standard ZeroTier One controller returns { "<nodeId>": <rev>, ... };
		// fetch each member's details.
		var ids map[string]any
		if err := json.Unmarshal(data, &ids); err != nil {
			return nil, fmt.Errorf("unexpected ZeroTier controller response: %w", err)
		}
		out := make([]proto.Peer, 0, len(ids))
		for id := range ids {
			if strings.EqualFold(id, selfLower) {
				continue
			}
			mdata, mstatus, merr := c.do(ctx, http.MethodGet, c.memberURL(nwid, id), nil)
			if merr != nil || mstatus < 200 || mstatus >= 300 {
				continue
			}
			var cm controllerMember
			if err := json.Unmarshal(mdata, &cm); err != nil || !cm.Authorized {
				continue
			}
			mid := cm.ID
			if mid == "" {
				mid = id
			}
			out = append(out, proto.Peer{
				ID:        mid,
				Name:      mid,
				Addresses: cleanIPs(cm.IPAssignments),
			})
		}
		sortPeers(out)
		return out, nil
	}

	var members []centralMember
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, fmt.Errorf("unexpected ZeroTier Central response: %w", err)
	}
	out := make([]proto.Peer, 0, len(members))
	for _, m := range members {
		if m.Hidden || !m.Config.Authorized {
			continue
		}
		if selfLower != "" && strings.EqualFold(m.NodeID, selfLower) {
			continue
		}
		name := strings.TrimSpace(m.Name)
		if name == "" {
			name = m.NodeID
		}
		lastSeen := m.LastOnline
		if lastSeen == 0 {
			lastSeen = m.LastSeen
		}
		// Central reports lastOnline in ms; convert seconds if a controller uses s.
		if lastSeen > 0 && lastSeen < 1_000_000_000_000 {
			lastSeen *= 1000
		}
		var online *bool
		if m.Online != nil {
			v := *m.Online
			online = &v
		} else if lastSeen > 0 {
			v := time.Since(time.UnixMilli(lastSeen)) < 3*time.Minute
			online = &v
		}
		p := proto.Peer{
			ID:        m.NodeID,
			Name:      name,
			Addresses: cleanIPs(m.Config.IPAssignments),
			Online:    online,
			LastSeen:  lastSeen,
		}
		if m.ClientVersion != "" {
			p.OS = "ZeroTier " + m.ClientVersion
		}
		out = append(out, p)
	}
	sortPeers(out)
	return out, nil
}

func cleanIPs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		ip := strings.TrimSpace(raw)
		if idx := strings.IndexByte(ip, '/'); idx > 0 {
			ip = ip[:idx]
		}
		if ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

func sortPeers(out []proto.Peer) {
	sort.Slice(out, func(i, j int) bool {
		oi := out[i].Online != nil && *out[i].Online
		oj := out[j].Online != nil && *out[j].Online
		if oi != oj {
			return oi
		}
		ni, nj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out[i].ID < out[j].ID
	})
}
