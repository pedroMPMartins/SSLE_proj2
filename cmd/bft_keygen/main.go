// Command bft_keygen generates the static BFT membership: one Ed25519 keypair per storage
// replica and per client, and bft_config.json holding the replica IDs, URLs and public keys.
// Private keys are written as <id>.key (mode 0600), one file per member, so that each key
// can be pushed only to its own container.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"simple_soa/internal/bft"
	"strings"
)

func main() {
	urlsFlag := flag.String("urls", "", "Comma-separated replica base URLs, in order r1..rn (required)")
	clientsFlag := flag.String("clients", "ingestion", "Comma-separated client IDs allowed to submit writes")
	outDir := flag.String("out", "./bft_keys", "Output directory for bft_config.json and the private key files")
	flag.Parse()

	var urls []string
	for _, u := range strings.Split(*urlsFlag, ",") {
		if u = strings.TrimSpace(u); u != "" {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		log.Fatalf("-urls is required (e.g. -urls http://127.0.0.1:5011,http://127.0.0.1:5012,http://127.0.0.1:5013,http://127.0.0.1:5014)")
	}
	var clients []string
	for _, c := range strings.Split(*clientsFlag, ",") {
		if c = strings.TrimSpace(c); c != "" {
			clients = append(clients, c)
		}
	}

	dep, err := bft.GenerateDeployment(urls, clients)
	if err != nil {
		log.Fatalf("Failed to generate BFT deployment: %v", err)
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		log.Fatalf("Failed to create output directory: %v", err)
	}

	cfgJSON, err := dep.Config.Marshal()
	if err != nil {
		log.Fatalf("Failed to encode config: %v", err)
	}
	cfgPath := filepath.Join(*outDir, "bft_config.json")
	if err := os.WriteFile(cfgPath, append(cfgJSON, '\n'), 0o644); err != nil {
		log.Fatalf("Failed to write %s: %v", cfgPath, err)
	}

	writeKey := func(id string, encoded string) {
		path := filepath.Join(*outDir, id+".key")
		if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
			log.Fatalf("Failed to write %s: %v", path, err)
		}
	}
	for _, r := range dep.Config.Replicas {
		writeKey(r.ID, bft.EncodePrivateKey(dep.ReplicaKeys[r.ID]))
	}
	for _, c := range clients {
		writeKey(c, bft.EncodePrivateKey(dep.ClientKeys[c]))
	}

	fmt.Printf("Generated BFT membership: n=%d, f=%d (quorum %d, reply quorum %d)\n",
		dep.Config.N, dep.Config.F, dep.Config.Quorum(), dep.Config.ReplyQuorum())
	for _, r := range dep.Config.Replicas {
		fmt.Printf("  replica %-4s %s\n", r.ID, r.URL)
	}
	for _, c := range clients {
		fmt.Printf("  client  %s\n", c)
	}
	fmt.Printf("Config: %s\nKeys:   %s/<id>.key\n", cfgPath, *outDir)
}
