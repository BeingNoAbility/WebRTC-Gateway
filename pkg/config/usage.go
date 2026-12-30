package config

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

// FlagGroup defines a named section in grouped CLI `-h` usage output.
type FlagGroup struct {
	Title string
	Flags []string
}

// PrintGroupedFlagUsage renders a FlagSet's help output organized into logical groups.
// Any flag registered on fs but omitted from groups is rendered in a trailing "Other" group
// so no CLI flag can ever silently disappear from `-h` output.
func PrintGroupedFlagUsage(out io.Writer, header string, fs *flag.FlagSet, groups []FlagGroup) {
	if header != "" {
		_, _ = fmt.Fprintln(out, header)
	}
	printed := make(map[string]bool)
	printFlag := func(f *flag.Flag) {
		if f == nil || printed[f.Name] {
			return
		}
		printed[f.Name] = true
		name, usage := flag.UnquoteUsage(f)
		line := "  -" + f.Name
		if len(name) > 0 {
			line += " " + name
		}
		if len(line) <= 4 {
			line += "\t"
		} else {
			line += "\n    \t"
		}
		line += strings.ReplaceAll(usage, "\n", "\n    \t")
		if !isZeroFlagDefault(f) {
			if _, isStr := f.Value.(interface{ String() string }); isStr && name == "string" {
				line += fmt.Sprintf(" (default %q)", f.DefValue)
			} else {
				line += fmt.Sprintf(" (default %v)", f.DefValue)
			}
		}
		_, _ = fmt.Fprintln(out, line)
	}

	for _, g := range groups {
		var present []*flag.Flag
		for _, fn := range g.Flags {
			if f := fs.Lookup(fn); f != nil && !printed[f.Name] {
				present = append(present, f)
			}
		}
		if len(present) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(out, "\n%s:\n", g.Title)
		for _, f := range present {
			printFlag(f)
		}
	}

	var leftover []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) {
		if !printed[f.Name] {
			leftover = append(leftover, f)
		}
	})
	if len(leftover) > 0 {
		_, _ = fmt.Fprintln(out, "\nOther:")
		for _, f := range leftover {
			printFlag(f)
		}
	}
}

func isZeroFlagDefault(f *flag.Flag) bool {
	switch f.DefValue {
	case "", "false", "0":
		return true
	default:
		return false
	}
}
