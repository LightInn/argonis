package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LightInn/argonis/internal/remote"
)

// IntrusionInput filtre l'état des contrôles d'intrusion.
type IntrusionInput struct {
	Node   string `json:"node,omitempty" jsonschema:"une machine (nom vu dans argonis_summary) ; vide : toutes"`
	Closed bool   `json:"closed,omitempty" jsonschema:"inclure aussi les signaux clos"`
}

// intrusion est en lecture seule, par choix : valider une référence ou trier un signal est un
// geste humain (dashboard ou application), jamais celui d'un assistant.
func (h handlers) intrusion(ctx context.Context, _ *mcp.CallToolRequest, in IntrusionInput) (*mcp.CallToolResult, remote.IntrusionReport, error) {
	out, err := remote.BuildIntrusion(ctx, h.st, in.Node, in.Closed)
	return nil, out, err
}
