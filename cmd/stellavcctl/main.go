// Command stellavcctl is the local privileged administration CLI. It talks to a
// running stellavc-server over the local control channel (Unix socket restricted to
// the service user / root on Linux, named pipe restricted to Administrators
// and SYSTEM on Windows). It never accepts remote connections.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"stellavc/internal/control"
)

const version = "1.0.0"

var stateDir string
var assumeYes bool

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stellavcctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	// Global flags may appear before the command.
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "--state-dir":
			if len(args) < 2 {
				return errors.New("--state-dir needs a value")
			}
			stateDir = args[1]
			args = args[2:]
		case "--yes", "-y":
			assumeYes = true
			args = args[1:]
		case "--help", "-h":
			usage()
			return nil
		default:
			return fmt.Errorf("unknown flag %q", args[0])
		}
	}
	if stateDir == "" {
		stateDir = "state"
	}
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	cmd := args[0]
	args = args[1:]
	switch cmd {
	case "status":
		return call("status", nil)
	case "admin":
		return cmdAdmin(args)
	case "auth":
		return cmdAuth(args)
	case "sessions":
		return cmdSessions(args)
	case "device":
		return cmdDevice(args)
	case "sub":
		return cmdSub(args)
	case "audit":
		return cmdAudit(args)
	case "version", "--version", "-v":
		fmt.Printf("stellavcctl %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `stellavcctl - local administration for stellavc-server

Usage: stellavcctl [--state-dir DIR] [--yes] <command>

  status
  admin init <username>            create admin + print one-time bootstrap URL
  admin list
  admin disable <username>
  admin enable <username>
  auth show <username>             show factors (never secrets)
  auth reset-totp <username>
  auth reset-passkeys <username>
  auth reset-all <username>
  sessions revoke [username]       revoke admin sessions (all users if omitted)
  device create --user U --name N [--ttl-hours H]
  device list
  device revoke <device-id>
  sub rotate <device-id>
  sub revoke --device <id> | --subscription <id>
  audit verify
  audit tail [--limit N]

Every mutating command is audited (no secrets) and asks for confirmation
unless --yes is given.
`)
}

func cmdAdmin(args []string) error {
	if len(args) == 0 {
		return errors.New("admin: missing subcommand (init|list|disable|enable)")
	}
	switch args[0] {
	case "init":
		if len(args) < 2 {
			return errors.New("admin init: username required")
		}
		return call("admin.init", map[string]string{"username": args[1]})
	case "list":
		return call("admin.list", nil)
	case "disable":
		if len(args) < 2 {
			return errors.New("admin disable: username required")
		}
		if err := confirm("disable administrator " + args[1] + " and revoke all their sessions"); err != nil {
			return err
		}
		return call("admin.disable", map[string]string{"username": args[1]})
	case "enable":
		if len(args) < 2 {
			return errors.New("admin enable: username required")
		}
		return call("admin.enable", map[string]string{"username": args[1]})
	default:
		return fmt.Errorf("admin: unknown subcommand %q", args[0])
	}
}

func cmdAuth(args []string) error {
	if len(args) < 2 {
		return errors.New("auth: usage: auth <show|reset-totp|reset-passkeys|reset-all> <username>")
	}
	sub, user := args[0], args[1]
	switch sub {
	case "show":
		return call("auth.show", map[string]string{"username": user})
	case "reset-totp":
		if err := confirm("clear TOTP for " + user + " and revoke their admin sessions"); err != nil {
			return err
		}
		return call("auth.reset-totp", map[string]string{"username": user})
	case "reset-passkeys":
		if err := confirm("delete all Passkeys for " + user + " and revoke their admin sessions"); err != nil {
			return err
		}
		return call("auth.reset-passkeys", map[string]string{"username": user})
	case "reset-all":
		if err := confirmDanger("clear password, TOTP and Passkeys for " + user); err != nil {
			return err
		}
		return call("auth.reset-all", map[string]string{"username": user})
	default:
		return fmt.Errorf("auth: unknown subcommand %q", sub)
	}
}

func cmdSessions(args []string) error {
	if len(args) == 0 || args[0] != "revoke" {
		return errors.New("sessions: usage: sessions revoke [username]")
	}
	var uname string
	if len(args) > 1 {
		uname = args[1]
	}
	if err := confirm("revoke admin sessions for " + orAll(uname)); err != nil {
		return err
	}
	return call("sessions.revoke", map[string]string{"username": uname})
}

func cmdDevice(args []string) error {
	if len(args) == 0 {
		return errors.New("device: missing subcommand (create|list|revoke)")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("device create", flag.ContinueOnError)
		user := fs.String("user", "", "owner username")
		name := fs.String("name", "", "device name")
		ttl := fs.Int("ttl-hours", 2160, "certificate lifetime in hours")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *user == "" || *name == "" {
			return errors.New("device create: --user and --name are required")
		}
		return call("device.create", map[string]any{"username": *user, "name": *name, "ttl_hours": *ttl})
	case "list":
		return call("device.list", nil)
	case "revoke":
		if len(args) < 2 {
			return errors.New("device revoke: device id required")
		}
		if err := confirm("revoke device " + args[1] + ", close its VPN sessions and revoke its subscriptions"); err != nil {
			return err
		}
		return call("device.revoke", map[string]string{"device_id": args[1]})
	default:
		return fmt.Errorf("device: unknown subcommand %q", args[0])
	}
}

func cmdSub(args []string) error {
	if len(args) == 0 {
		return errors.New("sub: missing subcommand (rotate|revoke)")
	}
	switch args[0] {
	case "rotate":
		if len(args) < 2 {
			return errors.New("sub rotate: device id required")
		}
		return call("sub.rotate", map[string]string{"device_id": args[1]})
	case "revoke":
		fs := flag.NewFlagSet("sub revoke", flag.ContinueOnError)
		device := fs.String("device", "", "revoke every token of this device")
		subID := fs.String("subscription", "", "revoke one subscription id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *device == "" && *subID == "" {
			return errors.New("sub revoke: --device or --subscription required")
		}
		if err := confirm("revoke subscription token(s) immediately"); err != nil {
			return err
		}
		return call("sub.revoke", map[string]string{"device_id": *device, "subscription_id": *subID})
	default:
		return fmt.Errorf("sub: unknown subcommand %q", args[0])
	}
}

func cmdAudit(args []string) error {
	if len(args) == 0 {
		return errors.New("audit: missing subcommand (verify|tail)")
	}
	switch args[0] {
	case "verify":
		return call("audit.verify", nil)
	case "tail":
		fs := flag.NewFlagSet("audit tail", flag.ContinueOnError)
		limit := fs.Int("limit", 100, "number of entries")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return call("audit.tail", map[string]int{"limit": *limit})
	default:
		return fmt.Errorf("audit: unknown subcommand %q", args[0])
	}
}

func call(cmd string, args any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out json.RawMessage
	if err := control.Call(ctx, control.Endpoint(stateDir), cmd, args, &out); err != nil {
		if errors.Is(err, control.ErrNotRunning) {
			return fmt.Errorf("%w (is stellavc-server running? state dir %q)", err, stateDir)
		}
		return err
	}
	if len(out) == 0 {
		return nil
	}
	var pretty any
	if err := json.Unmarshal(out, &pretty); err != nil {
		fmt.Println(string(out))
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(pretty)
}

func confirm(action string) error {
	if assumeYes {
		return nil
	}
	return ask("About to " + action + ". Continue? [y/N]: ")
}

func confirmDanger(action string) error {
	if assumeYes {
		return nil
	}
	fmt.Printf("DANGEROUS: %s.\n", action)
	fmt.Printf("This invalidates all existing credentials and sessions.\n")
	fmt.Printf("Type the word RESET to continue: ")
	line, err := readLine()
	if err != nil {
		return err
	}
	if line != "RESET" {
		return errors.New("aborted")
	}
	return nil
}

func ask(prompt string) error {
	fmt.Print(prompt)
	line, err := readLine()
	if err != nil {
		return err
	}
	switch strings.ToLower(line) {
	case "y", "yes":
		return nil
	default:
		return errors.New("aborted")
	}
}

func readLine() (string, error) {
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", errors.New("no input")
	}
	return strings.TrimSpace(sc.Text()), nil
}

func orAll(s string) string {
	if s == "" {
		return "all administrators"
	}
	return s
}
