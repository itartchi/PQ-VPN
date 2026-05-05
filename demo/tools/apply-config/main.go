package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Interface InterfaceConfig `toml:"interface"`
	Peers     []PeerConfig    `toml:"peer"`
}

type InterfaceConfig struct {
	Name                    string `toml:"name"`
	Address                 string `toml:"address"`
	ListenPort              int    `toml:"listen_port"`
	MTU                     int    `toml:"mtu"`
	KyberPrivateKeyFile     string `toml:"kyber_private_key_file"`
	DilithiumPrivateKeyFile string `toml:"dilithium_private_key_file"`
}

type PeerConfig struct {
	Name                   string   `toml:"name"`
	KyberPublicKeyFile     string   `toml:"kyber_public_key_file"`
	DilithiumPublicKeyFile string   `toml:"dilithium_public_key_file"`
	AllowedIPs             []string `toml:"allowed_ips"`
	Endpoint               string   `toml:"endpoint"`
	PersistentKeepalive    int      `toml:"persistent_keepalive"`
}

func cleanHex(val string, length int) string {
	var sb strings.Builder
	for _, ch := range val {
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			sb.WriteRune(ch)
		}
	}
	hexStr := sb.String()
	if len(hexStr) > length {
		hexStr = hexStr[:length]
	} else if len(hexStr) < length {
		hexStr = hexStr + strings.Repeat("0", length-len(hexStr))
	}
	return hexStr
}

func readKeyFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read key file '%s': %v", path, err)
	}
	return string(b), nil
}

func main() {
	configPath := flag.String("config", "pqc-vpn.toml", "Path to the configuration file")
	dryRun := flag.Bool("dry-run", false, "Print UAPI config without applying it")
	flag.Parse()

	var conf Config
	if _, err := toml.DecodeFile(*configPath, &conf); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing config file: %v\n", err)
		os.Exit(1)
	}

	if conf.Interface.Name == "" {
		fmt.Fprintln(os.Stderr, "Error: interface name is required in config")
		os.Exit(1)
	}

	var uapi strings.Builder
	uapi.WriteString("set=1\n")

	// Apply Interface Config
	if conf.Interface.KyberPrivateKeyFile != "" {
		val, err := readKeyFile(conf.Interface.KyberPrivateKeyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		uapi.WriteString(fmt.Sprintf("private_key=%s\n", cleanHex(val, 4800)))
	}

	if conf.Interface.DilithiumPrivateKeyFile != "" {
		val, err := readKeyFile(conf.Interface.DilithiumPrivateKeyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		uapi.WriteString(fmt.Sprintf("dilithium_private_key=%s\n", cleanHex(val, 5056)))
	}

	if conf.Interface.ListenPort > 0 {
		uapi.WriteString(fmt.Sprintf("listen_port=%d\n", conf.Interface.ListenPort))
	}

	// Apply Peers Config
	for _, peer := range conf.Peers {
		// WireGuard protocol expects public_key first to demarcate a new peer
		if peer.KyberPublicKeyFile != "" {
			val, err := readKeyFile(peer.KyberPublicKeyFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			uapi.WriteString(fmt.Sprintf("public_key=%s\n", cleanHex(val, 2368)))
		}

		if peer.DilithiumPublicKeyFile != "" {
			val, err := readKeyFile(peer.DilithiumPublicKeyFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			uapi.WriteString(fmt.Sprintf("dilithium_public_key=%s\n", cleanHex(val, 2624)))
		}

		if peer.Endpoint != "" {
			uapi.WriteString(fmt.Sprintf("endpoint=%s\n", peer.Endpoint))
		}

		if peer.PersistentKeepalive > 0 {
			uapi.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", peer.PersistentKeepalive))
		}

		for _, ip := range peer.AllowedIPs {
			uapi.WriteString(fmt.Sprintf("allowed_ip=%s\n", ip))
		}
	}

	uapi.WriteString("\n") // Ensures UAPI ends with double newline

	if *dryRun {
		fmt.Print(uapi.String())
		fmt.Printf("Summary:\nInterface Config: %s (Port: %d)\nPeers added: %d\n", conf.Interface.Name, conf.Interface.ListenPort, len(conf.Peers))
		return
	}

	socketPath := fmt.Sprintf("/var/run/wireguard/%s.sock", conf.Interface.Name)
	c, err := net.Dial("unix", socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error connecting to UAPI socket %s: %v\n", socketPath, err)
		os.Exit(1)
	}
	defer c.Close()

	if _, err := io.Copy(c, strings.NewReader(uapi.String())); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing to UAPI socket: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[+] Applied configuration to %s\n", conf.Interface.Name)
	fmt.Printf("Summary:\nInterface Config: %s (Port: %d)\nPeers added: %d\n", conf.Interface.Name, conf.Interface.ListenPort, len(conf.Peers))
}
