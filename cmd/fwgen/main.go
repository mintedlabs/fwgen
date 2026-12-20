// Command fwgen renders a host's nftables ruleset from its firewall.toml (see package
// firewall) and prints it, or writes it to the file -o names.
//
//	fwgen [-o FILE] HOST.toml
//	fwgen -version
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mintedlabs/fwgen/firewall"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "fwgen:", err)
		}
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("fwgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "write the ruleset to `FILE`, mode 0600, instead of stdout")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: fwgen [-o FILE] HOST.toml")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	host, err := firewall.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}
	text, err := firewall.Render(host)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err := io.WriteString(stdout, text)
		return err
	}
	if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
		return err
	}
	// WriteFile keeps the mode of a file that already exists, so set it explicitly.
	return os.Chmod(*out, 0o600)
}
