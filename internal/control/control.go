// Package control implements the local privileged control channel used by
// stellavcctl. On Linux it is a Unix domain socket restricted to the service user
// (and root); on Windows it is a named pipe whose DACL only admits
// Administrators and SYSTEM.
//
// The channel is local-only by construction: it cannot be reached over the
// network, and every request is authenticated by the operating system's
// peer identity, never by a bearer token.
package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// Request is one control command.
type Request struct {
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response is the reply to a Request.
type Response struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// HandlerFunc executes a command.
type HandlerFunc func(ctx context.Context, args json.RawMessage) (any, error)

// Router dispatches commands.
type Router struct {
	handlers map[string]HandlerFunc
}

// NewRouter returns an empty router.
func NewRouter() *Router { return &Router{handlers: make(map[string]HandlerFunc)} }

// Handle registers a command.
func (r *Router) Handle(cmd string, fn HandlerFunc) { r.handlers[cmd] = fn }

// Dispatch executes cmd.
func (r *Router) Dispatch(ctx context.Context, req Request) Response {
	fn, ok := r.handlers[req.Cmd]
	if !ok {
		return Response{Error: "unknown command: " + req.Cmd}
	}
	// Bound every command so a stuck handler cannot pin the CLI.
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	v, err := fn(cctx, req.Args)
	if err != nil {
		return Response{Error: err.Error()}
	}
	var raw json.RawMessage
	if v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			return Response{Error: "encode response: " + err.Error()}
		}
		raw = b
	}
	return Response{OK: true, Data: raw}
}

// Serve accepts connections until ctx is cancelled.
func Serve(ctx context.Context, ln net.Listener, router *Router) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleConn(ctx, conn, router)
	}
}

func handleConn(ctx context.Context, conn net.Conn, router *Router) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	dec := json.NewDecoder(br)
	enc := json.NewEncoder(conn)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			return
		}
		resp := router.Dispatch(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

// Call sends one command to a running server and returns the decoded result.
func Call(ctx context.Context, endpoint string, cmd string, args any, out any) error {
	conn, err := Dial(ctx, endpoint)
	if err != nil {
		return err
	}
	defer conn.Close()
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return err
		}
		raw = b
	}
	req := Request{Cmd: cmd, Args: raw}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return err
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return err
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "control: request failed"
		}
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return err
		}
	}
	return nil
}

// ErrNotRunning is returned when the control socket is absent.
var ErrNotRunning = errors.New("control: server is not running (control endpoint unavailable)")

// Endpoint describes where the control listener lives.
func Endpoint(stateDir string) string {
	if ep := platformEndpoint(stateDir); ep != "" {
		return ep
	}
	return fmt.Sprintf("unix:%s/control.sock", stateDir)
}
