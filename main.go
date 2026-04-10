package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	gcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
	gnat "github.com/ethereum/go-ethereum/p2p/nat"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/golang/snappy"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	lcrypto "github.com/libp2p/go-libp2p/core/crypto"
	lhost "github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	pb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/multiformats/go-multiaddr"
)

// opStackENR is the "opstack" ENR field used by OP Stack nodes to advertise chain membership.
// Encoding: uvarint(chainID) + uvarint(version), RLP-wrapped as a byte string.
// Must match op-node's OpStackENRData encoding exactly.
type opStackENR struct {
	ChainID uint64
	Version uint64
}

func (o opStackENR) ENRKey() string { return "opstack" }

func (o opStackENR) EncodeRLP(w io.Writer) error {
	buf := make([]byte, 2*binary.MaxVarintLen64)
	n := binary.PutUvarint(buf, o.ChainID)
	n += binary.PutUvarint(buf[n:], o.Version)
	return rlp.Encode(w, buf[:n])
}

func (o *opStackENR) DecodeRLP(s *rlp.Stream) error {
	b, err := s.Bytes()
	if err != nil {
		return err
	}
	r := bytes.NewReader(b)
	o.ChainID, err = binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	o.Version, err = binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	return nil
}

// Default bootnodes from op-node source. Shared across all OP Stack chains —
// nodes self-identify via the "opstack" ENR field.
// Source: github.com/ethereum-optimism/optimism/op-node/p2p/config.go
var defaultBootnodes = []string{
	// OP Labs
	"enode://869d07b5932f17e8490990f75a3f94195e9504ddb6b85f7189e5a9c0a8fff8b00aecf6f3ac450ecba6cdabdb5858788a94bde2b613e0f2d82e9b395355f76d1a@34.65.67.101:30305",
	"enode://2d4e7e9d48f4dd4efe9342706dd1b0024681bd4c3300d021f86fc75eab7865d4e0cbec6fbc883f011cfd6a57423e7e2f6e104baad2b744c3cafaec6bc7dc92c1@34.65.43.171:30305",
	// Base
	"enr:-J24QNz9lbrKbN4iSmmjtnr7SjUMk4zB7f1krHZcTZx-JRKZd0kA2gjufUROD6T3sOWDVDnFJRvqBBo62zuF-hYCohOGAYiOoEyEgmlkgnY0gmlwhAPniryHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQKNVFlCxh_B-716tTs-h1vMzZkSs1FTu_OYTNjgufplG4N0Y3CCJAaDdWRwgiQG",
	"enr:-J24QH-f1wt99sfpHy4c0QJM-NfmsIfmlLAMMcgZCUEgKG_BBYFc6FwYgaMJMQN5dsRBJApIok0jFn-9CS842lGpLmqGAYiOoDRAgmlkgnY0gmlwhLhIgb2Hb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJ9FTIv8B9myn1MWaC_2lJ-sMoeCDkusCsk4BYHjjCq04N0Y3CCJAaDdWRwgiQG",
	"enr:-J24QDXyyxvQYsd0yfsN0cRr1lZ1N11zGTplMNlW4xNEc7LkPXh0NAJ9iSOVdRO95GPYAIc6xmyoCCG6_0JxdL3a0zaGAYiOoAjFgmlkgnY0gmlwhAPckbGHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQJwoS7tzwxqXSyFL7g0JM-KWVbgvjfB8JA__T7yY_cYboN0Y3CCJAaDdWRwgiQG",
	"enr:-J24QHmGyBwUZXIcsGYMaUqGGSl4CFdx9Tozu-vQCn5bHIQbR7On7dZbU61vYvfrJr30t0iahSqhc64J46MnUO2JvQaGAYiOoCKKgmlkgnY0gmlwhAPnCzSHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQINc4fSijfbNIiGhcgvwjsjxVFJHUstK9L1T8OTKUjgloN0Y3CCJAaDdWRwgiQG",
	"enr:-J24QG3ypT4xSu0gjb5PABCmVxZqBjVw9ca7pvsI8jl4KATYAnxBmfkaIuEqy9sKvDHKuNCsy57WwK9wTt2aQgcaDDyGAYiOoGAXgmlkgnY0gmlwhDbGmZaHb3BzdGFja4OFQgCJc2VjcDI1NmsxoQIeAK_--tcLEiu7HvoUlbV52MspE0uCocsx1f_rYvRenIN0Y3CCJAaDdWRwgiQG",
	// Conduit
	"enode://d25ce99435982b04d60c4b41ba256b84b888626db7bee45a9419382300fbe907359ae5ef250346785bff8d3b9d07cd3e017a27e2ee3cfda3bcbb0ba762ac9674@bootnode.conduit.xyz:0?discport=30301",
	"enode://2d4e7e9d48f4dd4efe9342706dd1b0024681bd4c3300d021f86fc75eab7865d4e0cbec6fbc883f011cfd6a57423e7e2f6e104baad2b744c3cafaec6bc7dc92c1@34.65.43.171:0?discport=30305",
	"enode://9d7a3efefe442351217e73b3a593bcb8efffb55b4807699972145324eab5e6b382152f8d24f6301baebbfb5ecd4127bd3faab2842c04cd432bdf50ba092f6645@34.65.109.126:0?discport=30305",
	// Uniswap Labs
	"enode://010800c668896c100e8d64abc388ac5a22a8134a96fb0107c5d0c56d79ba7225c12d9e9e012d3cc0ee2701d7f63dd45f8abf0bbcf6f3c541f91742b1d7a99355@3.134.214.169:9222",
	"enode://b97abcc7011d06299c4bc44742be4a0e631a1a2925a2992adcfe80ed86bec5ff0ddf1b90d015f2dbb5e305560e12c9873b2dad72d84d131ac4be9f2a4c74b763@52.14.30.39:9222",
	"enode://760230a662610620d6d2e4ad846a6dccbceaa4556872dfacf9cdca7c2f5b49e4c66e822ed2e8813debb5fb7391f0519b8d075e565a2a89c79a9e4092e81b3e5b@3.148.100.173:9222",
}

var (
	chainIDFlag  = flag.Uint64("chain", 10, "OP Stack chain ID (10=OP, 8453=Base)")
	bootnodeFlag = flag.String("bootnodes", "", "comma-separated bootnode ENR/enode strings (overrides defaults)")
	tcpPort      = flag.Int("port", 9876, "TCP listen port for libp2p")
	udpPort      = flag.Int("udp-port", 9877, "UDP port for discv5")
	natFlag      = flag.String("nat", "any", "NAT traversal: any, natpmp, upnp, extip:<ip>, none")
	verbose      = flag.Bool("v", false, "verbose logging")
	vlog         *log.Logger // initialized in main
)

// msgIDFn matches op-node's message ID computation:
// sha256(snappy_domain ++ topic_len ++ topic ++ payload)[:20]
func msgIDFn(pmsg *pb.Message) string {
	h := sha256.New()
	topic := pmsg.GetTopic()
	data := pmsg.GetData()

	// Check if payload is valid snappy
	var domain [4]byte
	if _, err := snappy.Decode(nil, data); err == nil {
		domain = [4]byte{1, 0, 0, 0} // valid snappy
	}
	// else domain stays [4]byte{0,0,0,0} = invalid snappy

	h.Write(domain[:])
	var topicLen [8]byte
	binary.LittleEndian.PutUint64(topicLen[:], uint64(len(topic)))
	h.Write(topicLen[:])
	h.Write([]byte(topic))
	h.Write(data)
	id := h.Sum(nil)[:20]
	return string(id)
}

func main() {
	flag.Parse()
	log.SetFlags(log.Ltime)
	if *verbose {
		vlog = log.New(os.Stderr, "", log.Ltime)
	} else {
		vlog = log.New(io.Discard, "", 0)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	// NAT traversal
	var natIface gnat.Interface
	if *natFlag != "none" {
		var err error
		natIface, err = gnat.Parse(*natFlag)
		if err != nil {
			log.Fatalf("bad --nat value: %v", err)
		}
	}

	// Single secp256k1 key shared between discv5 and libp2p
	ecdsaKey, err := gcrypto.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	libp2pKey, err := lcrypto.UnmarshalSecp256k1PrivateKey(gcrypto.FromECDSA(ecdsaKey))
	if err != nil {
		log.Fatal(err)
	}

	// libp2p host — NATPortMap handles TCP port forwarding via UPnP/NAT-PMP
	opts := []libp2p.Option{
		libp2p.Identity(libp2pKey),
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", *tcpPort)),
		libp2p.Security(noise.ID, noise.New),
	}
	if natIface != nil {
		opts = append(opts, libp2p.NATPortMap())
	}
	h, err := libp2p.New(opts...)
	if err != nil {
		log.Fatal(err)
	}
	defer h.Close()
	vlog.Printf("peer ID: %s", h.ID())

	// GossipSub — match op-node settings exactly
	gossipParams := pubsub.DefaultGossipSubParams()
	gossipParams.D = 8
	gossipParams.Dlo = 6
	gossipParams.Dhi = 12
	gossipParams.Dlazy = 6
	gossipParams.HeartbeatInterval = 500 * time.Millisecond
	gossipParams.FanoutTTL = 24 * time.Second
	gossipParams.HistoryLength = 12
	gossipParams.HistoryGossip = 3

	gs, err := pubsub.NewGossipSub(ctx, h,
		pubsub.WithMessageSignaturePolicy(pubsub.StrictNoSign),
		pubsub.WithNoAuthor(),
		pubsub.WithMaxMessageSize(10<<20),
		pubsub.WithFloodPublish(true),
		pubsub.WithGossipSubParams(gossipParams),
		pubsub.WithMessageIdFn(msgIDFn),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Subscribe to multiple topic versions to find the active one
	type topicSub struct {
		version int
		sub     *pubsub.Subscription
	}
	var subs []topicSub
	for v := 0; v <= 4; v++ {
		topicStr := fmt.Sprintf("/optimism/%d/%d/blocks", *chainIDFlag, v)
		t, err := gs.Join(topicStr)
		if err != nil {
			vlog.Printf("join %s: %v", topicStr, err)
			continue
		}
		sub, err := t.Subscribe()
		if err != nil {
			vlog.Printf("subscribe %s: %v", topicStr, err)
			continue
		}
		subs = append(subs, topicSub{v, sub})
		vlog.Printf("subscribed: %s", topicStr)
	}

	// Start discv5 peer discovery
	go runDiscovery(ctx, ecdsaKey, h, *chainIDFlag, natIface)

	// Periodic mesh status
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var meshInfo []string
				for v := 0; v <= 4; v++ {
					topicStr := fmt.Sprintf("/optimism/%d/%d/blocks", *chainIDFlag, v)
					peers := gs.ListPeers(topicStr)
					if len(peers) > 0 {
						meshInfo = append(meshInfo, fmt.Sprintf("v%d=%d", v, len(peers)))
					}
				}
				vlog.Printf("libp2p peers=%d  mesh: %s",
					len(h.Network().Peers()), strings.Join(meshInfo, " "))
			}
		}
	}()

	log.Println("waiting for blocks... (Ctrl+C to stop)")

	// Fan-in from all topic subscriptions
	type blockMsg struct {
		version int
		data    []byte
	}
	ch := make(chan blockMsg, 16)
	for _, s := range subs {
		go func(ts topicSub) {
			for {
				msg, err := ts.sub.Next(ctx)
				if err != nil {
					return
				}
				ch <- blockMsg{ts.version, msg.Data}
			}
		}(s)
	}
	for {
		select {
		case <-ctx.Done():
			fmt.Println()
			return
		case bm := <-ch:
			decodeBlock(bm.version, bm.data)
		}
	}
}

func runDiscovery(ctx context.Context, key *ecdsa.PrivateKey, h lhost.Host, chainID uint64, natIface gnat.Interface) {
	// Parse bootnodes
	var bnStrs []string
	if *bootnodeFlag != "" {
		bnStrs = strings.Split(*bootnodeFlag, ",")
	} else {
		bnStrs = defaultBootnodes
	}

	var bootnodes []*enode.Node
	for _, s := range bnStrs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		node, err := enode.Parse(enode.ValidSchemes, s)
		if err != nil {
			log.Printf("bad bootnode: %v", err)
			continue
		}
		bootnodes = append(bootnodes, node)
	}
	vlog.Printf("parsed %d bootnodes", len(bootnodes))
	for _, bn := range bootnodes {
		var entry opStackENR
		hasOS := bn.Load(&entry) == nil
		vlog.Printf("  %s @ %s tcp=%d udp=%d opstack=%v chain=%d",
			bn.ID().TerminalString(), bn.IP(), bn.TCP(), bn.UDP(), hasOS, entry.ChainID)
	}

	// Local node with opstack ENR field so other nodes recognize our chain
	db, err := enode.OpenDB("")
	if err != nil {
		log.Printf("enode db: %v", err)
		return
	}
	localNode := enode.NewLocalNode(db, key)
	localNode.SetFallbackIP(net.IPv4(127, 0, 0, 1))
	localNode.SetFallbackUDP(*udpPort)
	localNode.Set(&opStackENR{ChainID: chainID, Version: 0})

	// NAT: map UDP port and discover external IP
	if natIface != nil {
		go mapNATPort(ctx, natIface, localNode)
	}

	// UDP listener for discv5
	udpAddr, _ := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", *udpPort))
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Printf("UDP listen: %v", err)
		return
	}

	disc, err := discover.ListenV5(conn, localNode, discover.Config{
		PrivateKey: key,
		Bootnodes: bootnodes,
	})
	if err != nil {
		log.Printf("discv5: %v", err)
		return
	}
	defer disc.Close()
	vlog.Printf("discv5 listening on UDP :%d", *udpPort)

	// Explicit lookup to kickstart discovery and diagnose reachability
	go func() {
		time.Sleep(2 * time.Second)
		vlog.Println("discv5: running initial lookup...")
		results := disc.Lookup(localNode.ID())
		vlog.Printf("discv5: lookup returned %d nodes", len(results))
		for _, n := range results {
			var entry opStackENR
			hasOS := n.Load(&entry) == nil
			vlog.Printf("  %s @ %s tcp=%d udp=%d opstack=%v chain=%d",
				n.ID().TerminalString(), n.IP(), n.TCP(), n.UDP(), hasOS, entry.ChainID)
		}
		if len(results) == 0 {
			log.Println("discv5: no nodes found — bootnodes may be unreachable (UDP blocked?)")
		}
	}()

	// Iterate discovered nodes, filter by chain, connect via libp2p
	seen := make(map[enode.ID]bool)
	iter := disc.RandomNodes()
	defer iter.Close()

	for iter.Next() {
		if ctx.Err() != nil {
			return
		}
		node := iter.Node()

		if seen[node.ID()] {
			continue
		}
		seen[node.ID()] = true

		var entry opStackENR
		hasOS := node.Load(&entry) == nil

		vlog.Printf("discovered: %s @ %s tcp=%d udp=%d opstack=%v chain=%d",
			node.ID().TerminalString(), node.IP(), node.TCP(), node.UDP(), hasOS, entry.ChainID)

		if !hasOS {
			continue
		}
		if entry.ChainID != chainID {
			vlog.Printf("  skip: chain %d (want %d)", entry.ChainID, chainID)
			continue
		}

		pi, err := enodeToPeerInfo(node)
		if err != nil {
			vlog.Printf("  skip: %v", err)
			continue
		}

		vlog.Printf("found peer: %s @ %s:%d (chain=%d)", pi.ID.ShortString(), node.IP(), node.TCP(), entry.ChainID)

		go func(n *enode.Node) {
			connCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := h.Connect(connCtx, *pi); err != nil {
				vlog.Printf("  dial %s: %v", pi.ID.ShortString(), err)
			} else {
				vlog.Printf("  connected: %s (%s:%d)", pi.ID.ShortString(), n.IP(), n.TCP())
			}
		}(node)
	}
}

// mapNATPort maps the discv5 UDP port via NAT-PMP/UPnP, discovers the
// external IP, and refreshes the mapping before it expires.
func mapNATPort(ctx context.Context, natIface gnat.Interface, localNode *enode.LocalNode) {
	const lifetime = 10 * time.Minute

	extIP, err := natIface.ExternalIP()
	if err != nil {
		vlog.Printf("NAT: external IP discovery failed: %v", err)
	} else {
		vlog.Printf("NAT: external IP %s", extIP)
		localNode.SetStaticIP(extIP)
	}

	if extPort, err := natIface.AddMapping("udp", *udpPort, *udpPort, "op-gossip discv5", lifetime); err != nil {
		vlog.Printf("NAT: UDP :%d map failed: %v", *udpPort, err)
	} else {
		vlog.Printf("NAT: mapped UDP :%d -> :%d", *udpPort, extPort)
	}

	ticker := time.NewTicker(lifetime / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			natIface.DeleteMapping("udp", *udpPort, *udpPort)
			return
		case <-ticker.C:
			natIface.AddMapping("udp", *udpPort, *udpPort, "op-gossip discv5", lifetime) //nolint:errcheck
			// Re-check external IP in case it changed
			if ip, err := natIface.ExternalIP(); err == nil {
				localNode.SetStaticIP(ip)
			}
		}
	}
}

// enodeToPeerInfo converts a discv5 enode to a libp2p peer.AddrInfo
// by deriving the libp2p peer ID from the secp256k1 public key.
func enodeToPeerInfo(node *enode.Node) (*peer.AddrInfo, error) {
	pubkey := node.Pubkey()
	if pubkey == nil {
		return nil, fmt.Errorf("no pubkey")
	}

	compressed := gcrypto.CompressPubkey(pubkey)
	libp2pPub, err := lcrypto.UnmarshalSecp256k1PublicKey(compressed)
	if err != nil {
		return nil, err
	}

	peerID, err := peer.IDFromPublicKey(libp2pPub)
	if err != nil {
		return nil, err
	}

	ip := node.IP()
	port := node.TCP()
	if ip == nil || port == 0 {
		return nil, fmt.Errorf("no TCP endpoint")
	}

	ma, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%d", ip, port))
	if err != nil {
		return nil, err
	}

	return &peer.AddrInfo{
		ID:    peerID,
		Addrs: []multiaddr.Multiaddr{ma},
	}, nil
}

func decodeBlock(topicVer int, raw []byte) {
	dec, err := snappy.Decode(nil, raw)
	if err != nil {
		log.Printf("[snappy error: %v, %d bytes]", err, len(raw))
		return
	}

	const sigLen = 65
	if len(dec) < sigLen {
		log.Printf("[too short: %d bytes]", len(dec))
		return
	}
	payload := dec[sigLen:]

	// v3/v4: payload is ExecutionPayloadEnvelope SSZ
	//   bytes 0-31:  ParentBeaconBlockRoot (32 bytes)
	//   bytes 32-35: offset to ExecutionPayload (uint32 LE)
	//   bytes [offset..]: ExecutionPayload SSZ
	// v1/v2: payload is raw ExecutionPayload SSZ
	if topicVer >= 2 {
		if len(payload) < 36 {
			log.Printf("[v%d envelope too short: %d bytes]", topicVer, len(payload))
			return
		}
		// Envelope layout: ParentBeaconBlockRoot (32 bytes) | ExecutionPayload SSZ
		payload = payload[32:]
	}

	// ExecutionPayload SSZ fixed-field layout (post-Cancun):
	//   404: block_number  uint64
	//   412: gas_limit     uint64
	//   420: gas_used      uint64
	//   428: timestamp     uint64
	//   472: block_hash    [32]byte
	//   504: txs_offset    uint32
	//   508: wd_offset     uint32
	//   --- 528 bytes fixed ---

	const fixedLen = 528
	if len(payload) < fixedLen {
		log.Printf("[payload too short: %d bytes]", len(payload))
		return
	}

	blockNum := binary.LittleEndian.Uint64(payload[404:412])
	gasLimit := binary.LittleEndian.Uint64(payload[412:420])
	gasUsed := binary.LittleEndian.Uint64(payload[420:428])
	timestamp := binary.LittleEndian.Uint64(payload[428:436])
	blockHash := hex.EncodeToString(payload[472:504])

	txCount := 0
	txsOff := binary.LittleEndian.Uint32(payload[504:508])
	wdOff := binary.LittleEndian.Uint32(payload[508:512])
	if wdOff > txsOff && int(wdOff) <= len(payload) {
		txRegion := payload[txsOff:wdOff]
		if len(txRegion) >= 4 {
			firstOff := binary.LittleEndian.Uint32(txRegion[:4])
			if firstOff > 0 {
				txCount = int(firstOff) / 4
			}
		}
	}

	t := time.Unix(int64(timestamp), 0).UTC()
	gasPct := float64(gasUsed) / float64(gasLimit) * 100

	log.Printf("v%d #%-10d %s  0x%s…%s  txs=%-4d gas=%d/%d (%.0f%%)  %dB",
		topicVer,
		blockNum,
		t.Format("15:04:05"),
		blockHash[:8], blockHash[56:],
		txCount,
		gasUsed, gasLimit, gasPct,
		len(dec),
	)
}
