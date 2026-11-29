package review

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type piModelsFile struct {
	Providers map[string]piProviderConfig `json:"providers"`
}

type piProviderConfig struct {
	BaseURL    string            `json:"baseUrl"`
	API        string            `json:"api"`
	APIKey     string            `json:"apiKey"`
	AuthHeader bool              `json:"authHeader,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Models     []piModelConfig   `json:"models"`
}

type piModelConfig struct {
	ID            string        `json:"id"`
	Name          string        `json:"name,omitempty"`
	ContextWindow int           `json:"contextWindow,omitempty"`
	MaxTokens     int           `json:"maxTokens,omitempty"`
	Compat        piModelCompat `json:"compat"`
}

type piModelCompat struct {
	SupportsStore         bool   `json:"supportsStore"`
	SupportsDeveloperRole bool   `json:"supportsDeveloperRole"`
	SupportsStrictMode    bool   `json:"supportsStrictMode"`
	MaxTokensField        string `json:"maxTokensField,omitempty"`
}

func providerName(cfg Config) string {
	if p := strings.TrimSpace(cfg.Provider); p != "" {
		return p
	}
	return "gateway"
}

func attributionHeaderName(cfg Config, key, fallback string) string {
	if cfg.Attribution != nil {
		if custom := strings.TrimSpace(cfg.Attribution[key]); custom != "" {
			return custom
		}
	}
	return fallback
}

// writePiConfigDir creates a per-run $PI_CODING_AGENT_DIR containing the
// assembled AGENTS.md and a models.json routing pi through gatewayEndpoint.
// logOut (if non-nil) receives warnings for fail-open configuration gaps,
// such as an MCP server AuthTokenEnv whose runtime value is empty.
func writePiConfigDir(cfg Config, req Request, agentsMD, gatewayToken, sessionID, sessionKind, sessionName string, logOut io.Writer) (string, error) {
	dir, err := os.MkdirTemp("", "agentrunner-pi-*")
	if err != nil {
		return "", fmt.Errorf("creating pi config dir: %w", err)
	}

	if strings.TrimSpace(agentsMD) != "" {
		if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agentsMD+"\n"), 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("writing AGENTS.md: %w", err)
		}
	}

	model := effectiveModel(cfg, req)
	if cfg.GatewayEndpoint != "" && model != "" {
		gatewayToken = strings.TrimSpace(gatewayToken)
		apiKey := "local"
		authHeader := false
		headers := map[string]string{}
		if gatewayToken != "" {
			apiKey = gatewayToken
			authHeader = true
			headers["Authorization"] = "Bearer " + gatewayToken
		}

		if sessionID != "" {
			headers[attributionHeaderName(cfg, "sessionId", "x-session-id")] = sessionID
		}
		if sessionKind != "" {
			headers[attributionHeaderName(cfg, "sessionKind", "x-session-kind")] = sessionKind
		}
		if sessionName != "" {
			headers[attributionHeaderName(cfg, "sessionName", "x-session-name")] = sessionName
		}
		if req.Repo != "" {
			headers[attributionHeaderName(cfg, "repo", "x-github-repo")] = req.Repo
		}
		if req.RunID != "" {
			headers[attributionHeaderName(cfg, "runId", "x-github-run-id")] = req.RunID
		}
		if req.PRNumber > 0 {
			headers[attributionHeaderName(cfg, "pr", "x-github-pr")] = strconv.Itoa(req.PRNumber)
		}

		modelsDoc := piModelsFile{
			Providers: map[string]piProviderConfig{
				providerName(cfg): {
					BaseURL:    cfg.GatewayEndpoint,
					API:        "openai-completions",
					APIKey:     apiKey,
					AuthHeader: authHeader,
					Headers:    headers,
					Models: []piModelConfig{
						{
							ID:            model,
							Name:          model,
							ContextWindow: cfg.Limits.ContextWindow,
							MaxTokens:     cfg.Limits.MaxTokens,
							Compat: piModelCompat{
								SupportsStore:         false,
								SupportsDeveloperRole: false,
								SupportsStrictMode:    false,
								MaxTokensField:        "max_tokens",
							},
						},
					},
				},
			},
		}

		raw, err := json.MarshalIndent(modelsDoc, "", "  ")
		if err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("marshaling models.json: %w", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "models.json"), append(raw, '\n'), 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return "", fmt.Errorf("writing models.json: %w", err)
		}
	}

	if len(cfg.MCPServers) > 0 {
		mcpMap := make(map[string]map[string]any, len(cfg.MCPServers))
		for _, srv := range cfg.MCPServers {
			name := strings.TrimSpace(srv.Name)
			if name == "" {
				continue
			}
			entry := map[string]any{}
			if u := strings.TrimSpace(srv.URL); u != "" {
				entry["url"] = u
				hdrs := make(map[string]string, len(srv.Headers)+1)
				for k, v := range srv.Headers {
					hdrs[k] = v
				}
				if envName := strings.TrimSpace(srv.AuthTokenEnv); envName != "" {
					if tok := strings.TrimSpace(os.Getenv(envName)); tok != "" {
						hdrs["Authorization"] = "Bearer " + tok
					} else if logOut != nil {
						_, _ = fmt.Fprintf(logOut, "agentrunner: warning: MCP server %q has AuthTokenEnv %q but the environment variable is unset or empty; omitting Authorization header\n", name, envName)
					}
				}
				if len(hdrs) > 0 {
					entry["headers"] = hdrs
				}
			} else if cmd := strings.TrimSpace(srv.Command); cmd != "" {
				entry["command"] = cmd
				if len(srv.Args) > 0 {
					entry["args"] = srv.Args
				}
			}
			mcpMap[name] = entry
		}
		if len(mcpMap) > 0 {
			raw, err := json.MarshalIndent(map[string]any{"mcpServers": mcpMap}, "", "  ")
			if err != nil {
				_ = os.RemoveAll(dir)
				return "", fmt.Errorf("marshaling mcp.json: %w", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "mcp.json"), append(raw, '\n'), 0o600); err != nil {
				_ = os.RemoveAll(dir)
				return "", fmt.Errorf("writing mcp.json: %w", err)
			}
		}
	}

	return dir, nil
}
