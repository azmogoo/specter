package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/azmogoo/specter/internal/analyze"
	"github.com/azmogoo/specter/internal/report"
)

func run(args []string) error {
	fs := flag.NewFlagSet("specter", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return fmt.Errorf("usage: specter <file.pcap>")
	}
	path := rest[0]
	res, err := analyze.Run(path, analyze.DefaultOptions())
	if err != nil {
		return err
	}
	return report.WriteText(os.Stdout, res)
}
