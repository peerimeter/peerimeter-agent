package serviceapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

type EndpointCandidate struct {
	Endpoint          string    `json:"endpoint"`
	WireGuardEndpoint string    `json:"wireguard_endpoint,omitempty"`
	Source            string    `json:"source"`
	ObservedAt        time.Time `json:"observed_at"`
}

type RecoveryOffer struct {
	AttemptID         string    `json:"attempt_id"`
	PeerID            string    `json:"peer_id"`
	OwnRevision       string    `json:"endpoint_revision"`
	PeerRevision      string    `json:"peer_endpoint_revision"`
	PeerEndpoint      string    `json:"peer_endpoint"`
	StartsAt          time.Time `json:"starts_at"`
	EndsAt            time.Time `json:"ends_at"`
	PreviousAttemptID string    `json:"previous_attempt_id"`
	DelayedAttemptID  string    `json:"delayed_attempt_id"`
	CompletedAt       time.Time `json:"previous_completed_at"`
	DelayedEndpoint   string    `json:"delayed_endpoint"`
}

type RecoveryPlan struct {
	Version    int             `json:"version"`
	ServerTime time.Time       `json:"server_time"`
	Offers     []RecoveryOffer `json:"offers"`
	History    []RecoveryOffer `json:"revalidation_offers"`
}

func (c *Client) RecoveryPlan(ctx context.Context, networkID, nodeID string) (RecoveryPlan, error) {
	return c.readRecoveryPlan(ctx, networkID, nodeID, "")
}

func (c *Client) PreviousRecoveryPlan(ctx context.Context, networkID, nodeID string) (RecoveryPlan, error) {
	return c.readRecoveryPlan(ctx, networkID, nodeID, "?history=1")
}

func (c *Client) readRecoveryPlan(ctx context.Context, networkID, nodeID, query string) (RecoveryPlan, error) {
	path, err := nodeResource(networkID, nodeID, "endpoint-recovery")
	if err != nil {
		return RecoveryPlan{}, err
	}
	data, err := c.request(ctx, http.MethodGet, path+query, nil)
	if err != nil {
		return RecoveryPlan{}, err
	}
	var plan RecoveryPlan
	invalid := errors.New("service returned an invalid endpoint recovery plan")
	if err := json.Unmarshal(data, &plan); err != nil {
		return RecoveryPlan{}, diagnostic.WithResource(invalid, path+query, err.Error())
	}
	switch {
	case plan.Version != 1:
		return RecoveryPlan{}, diagnostic.WithResource(invalid, path+query, "unsupported recovery plan version")
	case plan.ServerTime.IsZero():
		return RecoveryPlan{}, diagnostic.WithResource(invalid, path+query, "missing server_time")
	case len(plan.Offers) > 1023:
		return RecoveryPlan{}, diagnostic.WithResource(invalid, path+query, "excessive offers count")
	case len(plan.History) > 1023:
		return RecoveryPlan{}, diagnostic.WithResource(invalid, path+query, "excessive revalidation_offers count")
	}
	return plan, nil
}

type PeerHealthReport struct {
	Version    int              `json:"version"`
	PublicKey  string           `json:"public_key"`
	ObservedAt time.Time        `json:"observed_at"`
	Paths      []PeerPathReport `json:"paths"`
}

type PeerPathReport struct {
	PeerID                string    `json:"peer_id"`
	PublicKey             string    `json:"peer_public_key"`
	State                 string    `json:"state"`
	Evidence              string    `json:"evidence"`
	LastVerifiedHandshake time.Time `json:"last_verified_handshake,omitzero"`
	ObservedEndpoint      string    `json:"observed_endpoint,omitempty"`
}

func (c *Client) ReportPeerHealth(ctx context.Context, networkID, nodeID string, report PeerHealthReport) error {
	path, err := nodeResource(networkID, nodeID, "peer-health")
	if err != nil {
		return err
	}
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = c.request(ctx, http.MethodPut, path, body)
	return err
}

func nodeResource(networkID, nodeID, resource string) (string, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return "", errors.New("network or node ID is invalid")
	}
	return "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/" + resource, nil
}
