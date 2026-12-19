// Package bft implements a simplified PBFT (Castro and Liskov) replicated storage for
// telemetry readings: signed pre-prepare / prepare / commit, a simplified view change,
// checkpoints with state transfer, snapshot reads, and a client library that accepts a
// result once f + 1 replicas agree. See docs/design_bft.md.
package bft

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ReplicaInfo describes one member of the static replica set.
type ReplicaInfo struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	PublicKey string `json:"public_key"` // base64 (standard encoding) Ed25519 public key
}

// ClientInfo describes a client allowed to submit write requests.
type ClientInfo struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}

// Config is the static BFT membership: replica IDs, URLs and public keys, plus the
// public keys of authorized clients. Membership is never taken from the registry.
type Config struct {
	N        int           `json:"n"`
	F        int           `json:"f"`
	Replicas []ReplicaInfo `json:"replicas"`
	Clients  []ClientInfo  `json:"clients"`

	replicaKeys map[string]ed25519.PublicKey
	clientKeys  map[string]ed25519.PublicKey
	replicaURLs map[string]string
}

// ParseConfig parses and validates a JSON configuration.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid BFT config JSON: %w", err)
	}
	if err := cfg.init(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadConfig reads and validates the configuration file at path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read BFT config %q: %w", path, err)
	}
	return ParseConfig(data)
}

func (c *Config) init() error {
	if c.N == 0 {
		c.N = len(c.Replicas)
	}
	if c.N != len(c.Replicas) {
		return fmt.Errorf("BFT config declares n=%d but lists %d replicas", c.N, len(c.Replicas))
	}
	if c.N < 1 {
		return fmt.Errorf("BFT config must list at least one replica")
	}
	maxF := (c.N - 1) / 3
	if c.F == 0 {
		c.F = maxF
	}
	if c.F < 0 || c.F > maxF {
		return fmt.Errorf("BFT config f=%d is invalid for n=%d (requires n >= 3f + 1)", c.F, c.N)
	}

	c.replicaKeys = make(map[string]ed25519.PublicKey, c.N)
	c.replicaURLs = make(map[string]string, c.N)
	for _, r := range c.Replicas {
		if r.ID == "" || r.URL == "" {
			return fmt.Errorf("BFT replica entries require id and url")
		}
		if _, dup := c.replicaKeys[r.ID]; dup {
			return fmt.Errorf("duplicate BFT replica id %q", r.ID)
		}
		key, err := decodePublicKey(r.PublicKey)
		if err != nil {
			return fmt.Errorf("replica %q: %w", r.ID, err)
		}
		c.replicaKeys[r.ID] = key
		c.replicaURLs[r.ID] = strings.TrimSuffix(r.URL, "/")
	}

	c.clientKeys = make(map[string]ed25519.PublicKey, len(c.Clients))
	for _, cl := range c.Clients {
		if cl.ID == "" {
			return fmt.Errorf("BFT client entries require an id")
		}
		key, err := decodePublicKey(cl.PublicKey)
		if err != nil {
			return fmt.Errorf("client %q: %w", cl.ID, err)
		}
		c.clientKeys[cl.ID] = key
	}
	return nil
}

// Quorum is the 2f + 1 quorum used for prepared, committed, view-change and checkpoint certificates.
func (c *Config) Quorum() int { return 2*c.F + 1 }

// ReplyQuorum is the f + 1 matching replies a client needs before accepting a result.
func (c *Config) ReplyQuorum() int { return c.F + 1 }

// Primary returns the ID of the primary replica of view v (v mod n).
func (c *Config) Primary(view uint64) string {
	return c.Replicas[view%uint64(c.N)].ID
}

// ReplicaKey returns the public key of a replica.
func (c *Config) ReplicaKey(id string) (ed25519.PublicKey, bool) {
	k, ok := c.replicaKeys[id]
	return k, ok
}

// ClientKey returns the public key of an authorized client.
func (c *Config) ClientKey(id string) (ed25519.PublicKey, bool) {
	k, ok := c.clientKeys[id]
	return k, ok
}

// ReplicaURL returns the base URL of a replica.
func (c *Config) ReplicaURL(id string) string { return c.replicaURLs[id] }

// IsReplica reports whether id is a member of the replica set.
func (c *Config) IsReplica(id string) bool {
	_, ok := c.replicaKeys[id]
	return ok
}

// Marshal returns the indented JSON form of the configuration.
func (c *Config) Marshal() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// EncodePublicKey returns the base64 form of a public key.
func EncodePublicKey(k ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k)
}

// EncodePrivateKey returns the base64 form of a private key, as stored in key files.
func EncodePrivateKey(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k)
}

// ParsePublicKey decodes a base64 Ed25519 public key, as written in bft_config.json and in
// public key files.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	return decodePublicKey(s)
}

func decodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key has %d bytes, expected %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKey decodes a base64 Ed25519 private key (64 bytes) or seed (32 bytes).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("private key is not valid base64: %w", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("private key has %d bytes, expected %d or %d", len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// LoadPrivateKey reads a base64 Ed25519 private key file.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key %q: %w", path, err)
	}
	return ParsePrivateKey(string(data))
}

// Deployment is a freshly generated configuration with the private keys of every member.
type Deployment struct {
	Config      *Config
	ReplicaKeys map[string]ed25519.PrivateKey
	ClientKeys  map[string]ed25519.PrivateKey
}

// GenerateDeployment creates keys for len(urls) replicas named r1..rn and for the given clients.
func GenerateDeployment(urls []string, clientIDs []string) (*Deployment, error) {
	dep := &Deployment{
		ReplicaKeys: make(map[string]ed25519.PrivateKey),
		ClientKeys:  make(map[string]ed25519.PrivateKey),
	}
	cfg := &Config{N: len(urls)}
	for i, u := range urls {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		id := fmt.Sprintf("r%d", i+1)
		cfg.Replicas = append(cfg.Replicas, ReplicaInfo{ID: id, URL: u, PublicKey: EncodePublicKey(pub)})
		dep.ReplicaKeys[id] = priv
	}
	for _, cid := range clientIDs {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		cfg.Clients = append(cfg.Clients, ClientInfo{ID: cid, PublicKey: EncodePublicKey(pub)})
		dep.ClientKeys[cid] = priv
	}
	if err := cfg.init(); err != nil {
		return nil, err
	}
	dep.Config = cfg
	return dep, nil
}
