package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// ToolHandler executes one tool invocation. The payload is serialized as
// JSON text inside the tools/call result content. A returned error becomes a
// transport-level tool failure (isError:true); validation failures should be
// encoded in the payload with isError:false semantics instead.
type ToolHandler func(ctx context.Context, args json.RawMessage) (payload any, err error)

// Tool is one registered MCP tool.
type Tool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	Handler     ToolHandler
}

// Descriptor renders the tool for a tools/list response.
func (t Tool) Descriptor() toolDescriptor {
	return toolDescriptor{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema}
}

// Registry holds the set of tools exposed over MCP. It is safe for
// concurrent use and immutable after construction via Register calls made
// before the server starts serving.
type Registry struct {
	mu    sync.RWMutex
	order []string
	tools map[string]Tool
}

// NewRegistry creates an empty tool registry.
func NewRegistry() *Registry {
	return &Registry{tools: map[string]Tool{}}
}

// Register adds a tool. Registering the same name twice is a programming
// error and panics so wiring bugs surface at startup.
func (r *Registry) Register(t Tool) {
	if t.Name == "" || t.Handler == nil {
		panic("mcp: tool must have a name and handler")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.tools[t.Name]; dup {
		panic("mcp: duplicate tool registration: " + t.Name)
	}
	r.tools[t.Name] = t
	r.order = append(r.order, t.Name)
}

// List returns descriptors for all registered tools in registration order.
func (r *Registry) List() []toolDescriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]toolDescriptor, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, r.tools[name].Descriptor())
	}
	return out
}

// Call looks up a tool by name and runs its handler.
func (r *Registry) Call(ctx context.Context, name string, args json.RawMessage) (payload any, err error) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownTool, name)
	}
	return t.Handler(ctx, args)
}

// ErrUnknownTool is returned by Call when no tool with the given name is
// registered; the server maps it to a JSON-RPC invalid-params error.
var ErrUnknownTool = errors.New("unknown tool")
