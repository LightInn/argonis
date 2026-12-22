package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LightInn/argonis/internal/remote"
)

// IntrusionInput filtre l'état des contrôles d'intrusion.
type IntrusionInput struct {
	Node     string `json:"node,omitempty" jsonschema:"une machine (nom vu dans argonis_summary) ; vide : toutes"`
	Closed   bool   `json:"closed,omitempty" jsonschema:"inclure aussi les signaux clos"`
	Expected bool   `json:"expected,omitempty" jsonschema:"détailler aussi les éléments en attente démontrablement d'origine (sinon seulement comptés dans pending_expected)"`
}

// intrusion est en lecture seule, par choix : valider une référence ou trier un signal est un
// geste humain (dashboard ou application), jamais celui d'un assistant.
func (h handlers) intrusion(ctx context.Context, _ *mcp.CallToolRequest, in IntrusionInput) (*mcp.CallToolResult, remote.IntrusionReport, error) {
	out, err := remote.BuildIntrusion(ctx, h.st, in.Node, in.Closed)
	// Un signal clos n'attend plus de geste : ses étapes « ce n'est pas moi » ne feraient que du volume.
	for i := range out.Signals {
		if out.Signals[i].Closed {
			out.Signals[i].NotMe = nil
		}
	}
	if err != nil || in.Expected {
		return nil, out, err
	}
	// Par défaut, la référence en attente se résume à ce qui mérite un regard ; les éléments
	// d'origine sont comptés. L'empreinte, qui couvre la liste entière, n'a alors plus de sens.
	for i := range out.Nodes {
		n := &out.Nodes[i]
		if n.PendingExpected == 0 {
			continue
		}
		n.PendingEntries = n.PendingEntries[:n.PendingReview]
		n.PendingDigest = ""
	}
	return nil, out, nil
}
